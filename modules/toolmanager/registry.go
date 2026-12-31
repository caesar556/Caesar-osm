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

// Add registers or replaces an entry.
func (r *Registry) Add(e Entry) {
	if e.Name == "" {
		return
	}
	e.Name = strings.ToLower(strings.TrimSpace(e.Name))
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

func sortEntries(in []Entry) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && in[j].Name < in[j-1].Name; j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

func defaultEntries() []Entry {
	return []Entry{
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
			Name: "7z", Description: "7-Zip archive extractor",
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
			Methods: []Method{MethodPipx, MethodApt}, PipPackage: "binwalk", AptPackage: "binwalk",
			OfficialSource: "https://github.com/ReFirmLabs/binwalk", VerifyCommand: "binwalk --version",
			Category: "forensics",
		},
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
			DetectCommand: "ilspycmd --version", VersionCommand: "ilspycmd --version",
			Methods: []Method{MethodGoInstall, MethodPipx}, GoPackage: "github.com/icsharpcode/ILSpy/ilspycmd@v8.2.0.7535",
			OfficialSource: "https://github.com/icsharpcode/ILSpy", VerifyCommand: "ilspycmd --help",
			Category: "reverse",
		},
		{
			Name: "monodis", Description: "Mono CIL disassembler for .NET assemblies",
			DetectCommand: "monodis --version", VersionCommand: "monodis --version",
			Methods: []Method{MethodApt}, AptPackage: "mono-utils",
			OfficialSource: "https://www.mono-project.com/", VerifyCommand: "monodis --help",
			Privileged: true, Category: "reverse",
		},
		{
			Name: "de4dot", Description: ".NET deobfuscator and unpacker",
			DetectCommand: "de4dot --version", VersionCommand: "de4dot --version",
			Methods: []Method{MethodGitHubRelease}, GitHubRepo: "de4dot/de4dot",
			OfficialSource: "https://github.com/de4dot/de4dot", VerifyCommand: "de4dot --help",
			Category: "reverse",
		},
		{
			Name: "wine", Description: "Windows API compatibility layer for running PE binaries",
			DetectCommand: "wine --version", VersionCommand: "wine --version",
			Methods: []Method{MethodApt}, AptPackage: "wine",
			OfficialSource: "https://www.winehq.org/", VerifyCommand: "wine --version",
			Privileged: true, Category: "reverse",
		},
		{
			Name: "ghidra", Description: "NSA software reverse engineering suite",
			DetectCommand: "ghidraRun -h", VersionCommand: "ghidraRun -h",
			Methods: []Method{MethodOfficialBinary}, BinaryName: "ghidra",
			OfficialSource: "https://ghidra-sre.org/", VerifyCommand: "ghidraRun -h",
			Category: "reverse",
		},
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
	}
}
