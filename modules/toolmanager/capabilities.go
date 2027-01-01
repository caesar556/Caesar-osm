package toolmanager

import (
	"slices"
	"strings"
)

// defaultCapabilities maps canonical tool names to capability tags so engines
// can resolve tools by capability instead of hardcoding binary names (§2.3).
var defaultCapabilities = map[string][]string{
	// profiling & inspection
	"file":    {"file-profiling", "binary-inspection"},
	"strings": {"file-profiling", "binary-inspection", "static-binary-analysis", "string-extraction"},
	"readelf": {"elf-inspection", "binary-inspection", "static-binary-analysis"},
	"objdump": {"elf-inspection", "pe-inspection", "disassembly", "static-binary-analysis"},
	"nm":      {"elf-inspection", "symbol-inspection", "static-binary-analysis"},
	"xxd":     {"hex-inspection", "binary-inspection"},
	"lief":    {"elf-inspection", "pe-inspection", "binary-inspection", "static-binary-analysis"},

	// static analysis & decompilation
	"radare2":  {"static-binary-analysis", "disassembly", "decompilation"},
	"rizin":    {"static-binary-analysis", "disassembly", "decompilation"},
	"ghidra":   {"static-binary-analysis", "disassembly", "decompilation"},
	"ilspycmd": {"dotnet-analysis", "dotnet-decompilation", "decompilation"},
	"monodis":  {"dotnet-analysis", "dotnet-disassembly"},
	"de4dot":   {"dotnet-analysis", "dotnet-deobfuscation", "unpacking"},
	"dotnet":   {"dotnet-analysis"},
	"apktool":  {"android-analysis", "java-analysis"},
	"jadx":     {"android-analysis", "java-analysis", "java-decompilation", "decompilation"},
	"pycdc":    {"python-decompilation", "decompilation"},
	"angr":     {"symbolic-execution", "static-binary-analysis"},
	"capstone": {"disassembly"},
	"unicorn":  {"emulation"},
	"upx":      {"unpacking", "upx-unpacking"},

	// dynamic analysis & exploitation
	"gdb":           {"dynamic-debugging", "linux-debugging", "binary-exploitation"},
	"strace":        {"runtime-tracing", "syscall-tracing"},
	"ltrace":        {"runtime-tracing", "library-tracing"},
	"wine":          {"windows-emulation"},
	"pwntools":      {"binary-exploitation", "exploit-development"},
	"ropper":        {"binary-exploitation", "rop-analysis"},
	"checksec":      {"binary-mitigations", "file-profiling"},
	"one_gadget":    {"binary-exploitation"},
	"seccomp-tools": {"binary-mitigations", "sandbox-analysis"},
	"frida-tools":   {"dynamic-instrumentation", "dynamic-debugging"},

	// crypto & constraint solving
	"openssl":    {"cryptography"},
	"z3-solver":  {"constraint-solving"},
	"john":       {"password-cracking"},
	"hashcat":    {"password-cracking"},
	"rsactftool": {"cryptography", "rsa-attack"},
	"hashpump":   {"cryptography"},

	// forensics & archives
	"unzip":          {"archive-extraction"},
	"zip":            {"archive-creation"},
	"tar":            {"archive-extraction"},
	"7z":             {"archive-extraction"},
	"unrar":          {"archive-extraction"},
	"pkcrack":        {"archive-extraction", "cryptography"},
	"binwalk":        {"firmware-analysis", "file-carving"},
	"exiftool":       {"metadata-extraction"},
	"foremost":       {"file-carving"},
	"pngcheck":       {"steganography", "image-forensics"},
	"tesseract":      {"ocr"},
	"bulk_extractor": {"disk-forensics"},
	"steghide":       {"steganography"},
	"zsteg":          {"steganography"},
	"volatility3":    {"memory-forensics"},

	// network & web
	"curl":     {"http-client", "http-probing"},
	"jq":       {"json-processing"},
	"nmap":     {"port-scanning", "network-enumeration", "service-discovery"},
	"ffuf":     {"web-fuzzing", "http-enumeration"},
	"gobuster": {"http-enumeration", "dns-enumeration"},
	"nuclei":   {"template-scanning", "vulnerability-scanning"},
	"sqlmap":   {"sql-injection", "web-exploitation"},
	"hydra":    {"credential-testing"},
	"nikto":    {"web-scanning", "http-enumeration"},
}

func applyDefaultCapabilities(e *Entry) {
	if e == nil || len(e.Capabilities) > 0 {
		return
	}
	if caps, ok := defaultCapabilities[strings.ToLower(strings.TrimSpace(e.Name))]; ok {
		e.Capabilities = append([]string(nil), caps...)
	}
}

// ByCapability returns all entries providing capability (case-insensitive),
// sorted by canonical name.
func (r *Registry) ByCapability(capability string) []Entry {
	want := strings.ToLower(strings.TrimSpace(capability))
	if want == "" {
		return nil
	}
	var out []Entry
	for _, e := range r.List() {
		if slices.ContainsFunc(e.Capabilities, func(c string) bool {
			return strings.EqualFold(c, want)
		}) {
			out = append(out, e)
		}
	}
	return out
}

// SupportsPlatform reports whether e supports the given GOOS/GOARCH pair.
// Empty Platforms or Architectures lists mean "any".
func (e Entry) SupportsPlatform(goos, goarch string) bool {
	if len(e.Platforms) > 0 && !slices.ContainsFunc(e.Platforms, func(p string) bool {
		return strings.EqualFold(p, goos)
	}) {
		return false
	}
	if len(e.Architectures) > 0 && !slices.ContainsFunc(e.Architectures, func(a string) bool {
		return strings.EqualFold(a, goarch)
	}) {
		return false
	}
	return true
}
