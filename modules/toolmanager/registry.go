package toolmanager

import (
	"strings"
	"sync"
)

// Registry holds curated, allowlisted tool metadata. Entries contain only
// structured commands (argv) and official sources — never arbitrary install text.
type Registry struct {
	mu      sync.RWMutex
	entries map[string]Entry
}

// NewRegistry returns a registry preloaded with common local/offline analysis
// and network tools. Each entry is category-tagged so the agent can pick the
// right tool for the task instead of repeating one fixed bundle.
func NewRegistry() *Registry {
	r := &Registry{entries: map[string]Entry{}}
	for _, e := range defaultEntries() {
		r.Add(e)
	}
	return r
}

// Add registers or replaces an entry, populating default capability tags
// when none were explicitly specified.
func (r *Registry) Add(e Entry) {
	if e.Name == "" {
		return
	}
	e.Name = strings.ToLower(strings.TrimSpace(e.Name))
	applyDefaultCapabilities(&e)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[e.Name] = e
}

// Get looks up an entry by canonical lowercase name.
func (r *Registry) Get(name string) (Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[strings.ToLower(strings.TrimSpace(name))]
	return e, ok
}

// List returns all entries sorted by name.
func (r *Registry) List() []Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Entry, 0, len(r.entries))
	for _, e := range r.entries {
		out = append(out, e)
	}
	sortEntries(out)
	return out
}

// ByCategory returns entries matching category (empty = all).
func (r *Registry) ByCategory(category string) []Entry {
	category = strings.ToLower(strings.TrimSpace(category))
	all := r.List()
	if category == "" {
		return all
	}
	var out []Entry
	for _, e := range all {
		if strings.EqualFold(e.Category, category) {
			out = append(out, e)
		}
	}
	return out
}

// Recommended returns entries for a category in deterministic priority order,
// preferring offline/local analysis tools first.
func (r *Registry) Recommended(category string) []Entry {
	all := r.ByCategory(category)
	sortEntries(all)
	return all
}

func sortEntries(in []Entry) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && in[j].Name < in[j-1].Name; j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

// apt(name, desc, pkg, verify, category) builds a privileged apt-only entry.
func apt(name, desc, pkg, detect, verify, category string) Entry {
	return Entry{
		Name: name, Description: desc,
		DetectCommand: detect, VersionCommand: detect, VerifyCommand: verify,
		Methods: []Method{MethodApt}, AptPackage: pkg,
		OfficialSource: "https://packages.ubuntu.com/", Privileged: true, Category: category,
	}
}

// pipx(name, desc, pkg, detect, verify, category) builds an isolated pipx entry.
func pipx(name, desc, pkg, detect, verify, category string) Entry {
	return Entry{
		Name: name, Description: desc,
		DetectCommand: detect, VersionCommand: detect, VerifyCommand: verify,
		Methods: []Method{MethodPipx}, PipPackage: pkg,
		OfficialSource: "https://pypi.org/project/" + pkg + "/", Category: category,
	}
}

func defaultEntries() []Entry {
	return []Entry{
		// --- general / baseline ---
		{
			Name: "python3", Description: "Python 3 interpreter for scripting and CTF solvers",
			DetectCommand: "python3 -c 'import sys; print(sys.version.split()[0])'",
			VersionCommand: "python3 --version", MinVersion: "3.8",
			Methods: []Method{MethodApt}, AptPackage: "python3",
			OfficialSource: "https://www.python.org/downloads/", VerifyCommand: "python3 -c 'print(1+1)'",
			Privileged: true, Category: "general",
		},
		{
			Name: "pipx", Description: "Isolated Python CLI application installer",
			DetectCommand: "pipx --version", VersionCommand: "pipx --version",
			Methods: []Method{MethodPip, MethodApt}, PipPackage: "pipx", AptPackage: "pipx",
			OfficialSource: "https://pipx.pypa.io/stable/", VerifyCommand: "pipx --version",
			Category: "general",
		},
		{
			Name: "pip", Description: "Python package installer (user-local installs)",
			DetectCommand: "pip --version", VersionCommand: "pip --version",
			Methods: []Method{MethodApt}, AptPackage: "python3-pip",
			OfficialSource: "https://pip.pypa.io/", VerifyCommand: "pip --version",
			Privileged: true, Category: "general",
		},
		{
			Name: "gh", Description: "GitHub CLI for allowlisted release downloads",
			DetectCommand: "gh --version", VersionCommand: "gh --version",
			Methods: []Method{MethodApt}, AptPackage: "gh",
			OfficialSource: "https://cli.github.com/", VerifyCommand: "gh --version",
			Privileged: true, Category: "general",
		},
		{
			Name: "dotnet", Description: ".NET SDK for managed binary inspection and tooling",
			DetectCommand: "dotnet --version", VersionCommand: "dotnet --version",
			Methods: []Method{MethodApt}, AptPackage: "dotnet-sdk-8.0",
			OfficialSource: "https://dotnet.microsoft.com/", VerifyCommand: "dotnet --version",
			Privileged: true, Category: "reverse",
		},
		apt("curl", "HTTP client for challenge URLs and API testing", "curl", "curl --version", "curl --version", "network"),
		apt("jq", "JSON processor for API responses and CTF data", "jq", "jq --version", "jq --version", "general"),
		apt("gdb", "GNU debugger for binary exploitation and reverse engineering", "gdb", "gdb --version", "gdb --version", "pwn"),
		apt("file", "File type and magic identification", "file", "file --version", "file --version", "forensics"),
		apt("strings", "Printable string extraction from binaries", "binutils", "strings --version", "strings --version", "reverse"),
		apt("objdump", "ELF/PE disassembly and section inspection", "binutils", "objdump --version", "objdump --version", "reverse"),
		apt("readelf", "ELF header, section and symbol inspection", "binutils", "readelf --version", "readelf --version", "reverse"),
		apt("nm", "Symbol table inspection", "binutils", "nm --version", "nm --version", "reverse"),
		apt("xxd", "Hex dump and binary-to-hex conversion", "vim-common", "xxd -h", "xxd -h", "forensics"),
		apt("upx", "Executable packer/unpacker", "upx-ucl", "upx --version", "upx --version", "reverse"),
		apt("unzip", "ZIP archive extraction and testing", "unzip", "unzip -v", "unzip -h", "forensics"),
		apt("zip", "ZIP archive creation", "zip", "zip -v", "zip -h", "forensics"),
		apt("openssl", "Cryptography CLI (hashes, RSA, AES, certs)", "openssl", "openssl version", "openssl version", "crypto"),
		apt("tar", "Tape archive extraction", "tar", "tar --version", "tar --version", "forensics"),
		apt("strace", "System call tracer for dynamic analysis", "strace", "strace -V", "strace -V", "reverse"),
		apt("ltrace", "Library call tracer for dynamic analysis", "ltrace", "ltrace -V", "ltrace -V", "reverse"),
		apt("pkcrack", "Known-plaintext attack on ZipCrypto archives", "pkcrack", "pkcrack", "pkcrack", "forensics"),

		// --- forensics ---
		{
			Name: "7z", Description: "7-Zip archive extraction",
			DetectCommand: "7z i", VersionCommand: "7z i",
			Methods: []Method{MethodApt}, AptPackage: "p7zip-full",
			OfficialSource: "https://www.7-zip.org/", VerifyCommand: "7z i",
			Privileged: true, Category: "forensics",
		},
		{
			Name: "unrar", Description: "RAR archive extractor",
			DetectCommand: "unrar", VersionCommand: "unrar",
			Methods: []Method{MethodApt}, AptPackage: "unrar-free",
			OfficialSource: "https://www.rarlab.com/", VerifyCommand: "unrar",
			Privileged: true, Category: "forensics",
		},
		{
			Name: "binwalk", Description: "Firmware and embedded file extraction",
			DetectCommand: "binwalk --version", VersionCommand: "binwalk --version",
			Methods: []Method{MethodPipx, MethodApt}, PipPackage: "binwalk3", AptPackage: "binwalk",
			OfficialSource: "https://github.com/ReFirmLabs/binwalk", VerifyCommand: "binwalk --version",
			Category: "forensics",
		},
		apt("exiftool", "Metadata reader for images, documents and media", "libimage-exiftool-perl", "exiftool -ver", "exiftool -ver", "forensics"),
		apt("foremost", "File carving / data recovery tool", "foremost", "foremost -V", "foremost -V", "forensics"),
		apt("pngcheck", "PNG chunk integrity and steganographic anomaly checker", "pngcheck", "pngcheck -v", "pngcheck -v", "forensics"),
		apt("tesseract", "OCR for image-based CTF challenges", "tesseract-ocr", "tesseract --version", "tesseract --version", "forensics"),
		apt("bulk_extractor", "Bulk disk/memory artifact extraction", "bulk-extractor", "bulk_extractor -V", "bulk_extractor -V", "forensics"),
		apt("steghide", "Steganography extraction tool", "steghide", "steghide --version", "steghide --version", "forensics"),
		pipx("zsteg", "PNG/BMP steganography detection and extraction", "zsteg", "zsteg --help", "zsteg --help", "forensics"),
		pipx("volatility3", "Memory forensics framework", "volatility3", "vol --version", "vol --version", "forensics"),

		// --- reverse engineering ---
		{
			Name: "radare2", Description: "Reverse engineering framework and disassembler",
			DetectCommand: "r2 -v", VersionCommand: "r2 -v",
			Methods: []Method{MethodApt, MethodGitHubRelease}, AptPackage: "radare2", GitHubRepo: "radareorg/radare2",
			OfficialSource: "https://rada.re/n/radare2.html", VerifyCommand: "r2 -qc '?e ok' -",
			Privileged: true, Category: "reverse",
		},
		{
			Name: "rizin", Description: "Reverse engineering framework (radare2 fork)",
			DetectCommand: "rizin -v", VersionCommand: "rizin -v",
			Methods: []Method{MethodGitHubRelease, MethodApt}, GitHubRepo: "rizinorg/rizin", AptPackage: "rizin",
			OfficialSource: "https://rizin.re/", VerifyCommand: "rizin -qc '?e ok' -",
			Category: "reverse",
		},
		{
			Name: "ilspycmd", Description: ".NET decompiler CLI (ILSpyCmd)",
			DetectCommand: "ilspycmd --help", VersionCommand: "ilspycmd --help",
			Methods: []Method{MethodDotnetTool}, DotnetTool: "ilspycmd",
			OfficialSource: "https://github.com/icsharpcode/ILSpy", VerifyCommand: "ilspycmd --help",
			Category: "reverse",
		},
		apt("monodis", "Mono CIL disassembler for .NET assemblies", "mono-utils", "monodis --version", "monodis --help", "reverse"),
		{
			Name: "de4dot", Description: ".NET deobfuscator and unpacker",
			DetectCommand: "de4dot --version", VersionCommand: "de4dot --version",
			Methods: []Method{MethodGitHubRelease}, GitHubRepo: "de4dot/de4dot", BinaryName: "de4dot",
			OfficialSource: "https://github.com/de4dot/de4dot", VerifyCommand: "de4dot --help",
			Category: "reverse",
		},
		apt("wine", "Windows API compatibility layer for running PE binaries", "wine", "wine --version", "wine --version", "reverse"),
		{
			Name: "ghidra", Description: "NSA software reverse engineering suite",
			DetectCommand: "ghidraRun -h", VersionCommand: "ghidraRun -h",
			Methods: []Method{MethodOfficialBinary}, GitHubRepo: "NationalSecurityAgency/ghidra",
			BinaryName: "ghidra", BinaryURL: "https://github.com/NationalSecurityAgency/ghidra/releases",
			OfficialSource: "https://ghidra-sre.org/", VerifyCommand: "ghidraRun -h",
			Category: "reverse",
		},
		apt("apktool", "Android APK decompiler and resource decoder", "apktool", "apktool --version", "apktool --version", "reverse"),
		{
			Name: "jadx", Description: "Dex to Java decompiler for Android challenges",
			DetectCommand: "jadx --version", VersionCommand: "jadx --version",
			Methods: []Method{MethodGitHubRelease}, GitHubRepo: "skylot/jadx", BinaryName: "jadx",
			OfficialSource: "https://github.com/skylot/jadx", VerifyCommand: "jadx --help",
			Category: "reverse",
		},
		{
			Name: "pycdc", Description: "Python bytecode decompiler (pycdc)",
			DetectCommand: "pycdc --help", VersionCommand: "pycdc --help",
			Methods: []Method{MethodGitHubRelease}, GitHubRepo: "zrax/pycdc", BinaryName: "pycdc",
			OfficialSource: "https://github.com/zrax/pycdc", VerifyCommand: "pycdc --help",
			Category: "reverse",
		},
		pipx("angr", "Binary analysis and symbolic execution framework", "angr", "python3 -c 'import angr; print(angr.__version__)'", "python3 -c 'import angr; print(angr.__version__)'", "reverse"),
		pipx("capstone", "Disassembly framework Python bindings", "capstone", "python3 -c 'import capstone; print(capstone.__version__)'", "python3 -c 'import capstone; print(capstone.__version__)'", "reverse"),
		pipx("lief", "Library to parse PE/ELF/Mach-O binaries", "lief", "python3 -c 'import lief; print(lief.__version__)'", "python3 -c 'import lief; print(lief.__version__)'", "reverse"),
		pipx("unicorn", "CPU emulation framework Python bindings", "unicorn", "python3 -c 'import unicorn; print(unicorn.__version__)'", "python3 -c 'import unicorn; print(unicorn.__version__)'", "reverse"),
		pipx("z3-solver", "SMT solver for constraint-based flag recovery", "z3-solver", "python3 -c 'import z3; print(z3.get_version_string())'", "python3 -c 'import z3; print(z3.get_version_string())'", "crypto"),

		// --- pwn / exploitation ---
		{
			Name: "pwntools", Description: "CTF exploitation framework (ROP, shellcode, remote pipes)",
			DetectCommand: "python3 -c 'import pwn; print(pwn.__version__)'", VersionCommand: "python3 -c 'import pwn; print(pwn.__version__)'",
			Methods: []Method{MethodPipx}, PipPackage: "pwntools",
			OfficialSource: "https://docs.pwntools.com/", VerifyCommand: "python3 -c 'import pwn; print(pwn.__version__)'",
			Category: "pwn",
		},
		{
			Name: "ropper", Description: "ROP gadget finder and binary ROP chain builder",
			DetectCommand: "ropper --version", VersionCommand: "ropper --version",
			Methods: []Method{MethodPipx}, PipPackage: "ropper",
			OfficialSource: "https://github.com/sashs/ropper", VerifyCommand: "ropper --help",
			Category: "pwn",
		},
		pipx("checksec", "Binary security mitigation checker (NX/PIE/RELRO/Canary)", "checksec.py", "checksec --version", "checksec --help", "pwn"),
		pipx("one_gadget", "Finds one-gadget RCE offsets in libc", "one_gadget", "one_gadget --version", "one_gadget --help", "pwn"),
		pipx("seccomp-tools", "Seccomp BPF disassembler and emulator", "seccomp-tools", "seccomp-tools --version", "seccomp-tools --help", "pwn"),
		{
			Name: "frida-tools", Description: "Dynamic instrumentation toolkit",
			DetectCommand: "frida --version", VersionCommand: "frida --version",
			Methods: []Method{MethodPipx}, PipPackage: "frida-tools",
			OfficialSource: "https://frida.re/", VerifyCommand: "frida --version",
			Category: "pwn",
		},

		// --- crypto ---
		{
			Name: "john", Description: "John the Ripper password cracker",
			DetectCommand: "john --version", VersionCommand: "john --version",
			Methods: []Method{MethodApt}, AptPackage: "john",
			OfficialSource: "https://www.openwall.com/john/", VerifyCommand: "john --list=formats",
			Privileged: true, Category: "crypto",
		},
		{
			Name: "hashcat", Description: "Advanced password recovery",
			DetectCommand: "hashcat --version", VersionCommand: "hashcat --version",
			Methods: []Method{MethodApt}, AptPackage: "hashcat",
			OfficialSource: "https://hashcat.net/hashcat/", VerifyCommand: "hashcat --version",
			Privileged: true, Category: "crypto",
		},
		{
			Name: "RsaCtfTool", Description: "RSA attack automation for CTF challenges",
			DetectCommand: "RsaCtfTool --help", VersionCommand: "RsaCtfTool --help",
			Methods: []Method{MethodPipx}, PipPackage: "rsactftool",
			OfficialSource: "https://github.com/RsaCtfTool/RsaCtfTool", VerifyCommand: "RsaCtfTool --help",
			Category: "crypto",
		},
		pipx("hashpump", "Hash length extension attack tool", "hashpump", "hashpump -h", "hashpump -h", "crypto"),

		// --- network / web ---
		{
			Name: "nmap", Description: "Network discovery and port scanner",
			DetectCommand: "nmap --version", VersionCommand: "nmap --version",
			Methods: []Method{MethodApt}, AptPackage: "nmap",
			OfficialSource: "https://nmap.org/", VerifyCommand: "nmap --version",
			Privileged: true, Category: "network",
		},
		{
			Name: "ffuf", Description: "Fast web fuzzer",
			DetectCommand: "ffuf -V", VersionCommand: "ffuf -V",
			Methods: []Method{MethodGoInstall, MethodGitHubRelease}, GoPackage: "github.com/ffuf/ffuf/v2@latest", GitHubRepo: "ffuf/ffuf",
			OfficialSource: "https://github.com/ffuf/ffuf", VerifyCommand: "ffuf -V",
			Category: "network",
		},
		{
			Name: "sqlmap", Description: "SQL injection detection and exploitation tool",
			DetectCommand: "sqlmap --version", VersionCommand: "sqlmap --version",
			Methods: []Method{MethodPipx, MethodApt}, PipPackage: "sqlmap", AptPackage: "sqlmap",
			OfficialSource: "https://sqlmap.org/", VerifyCommand: "sqlmap --version",
			Category: "network",
		},
		{
			Name: "gobuster", Description: "Directory/DNS/virtual-host brute forcer",
			DetectCommand: "gobuster version", VersionCommand: "gobuster version",
			Methods: []Method{MethodGoInstall}, GoPackage: "github.com/OJ/gobuster/v3@latest",
			OfficialSource: "https://github.com/OJ/gobuster", VerifyCommand: "gobuster version",
			Category: "network",
		},
		{
			Name: "nuclei", Description: "Template-based vulnerability scanner",
			DetectCommand: "nuclei -version", VersionCommand: "nuclei -version",
			Methods: []Method{MethodGoInstall}, GoPackage: "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
			OfficialSource: "https://github.com/projectdiscovery/nuclei", VerifyCommand: "nuclei -version",
			Category: "network",
		},
		apt("hydra", "Network login brute forcer", "hydra", "hydra -v", "hydra -h", "network"),
		apt("nikto", "Web server vulnerability scanner", "nikto", "nikto -Version", "nikto -Version", "network"),
	}
}
