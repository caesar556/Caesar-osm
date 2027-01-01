// Package profiler performs deterministic binary and file identification using
// magic bytes, header parsing, entropy analysis, packer heuristics, and optional
// Runtime-backed tool enrichment (file, readelf, checksec).
package profiler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"strings"

	"caesar-osm/modules/runtime"
)

// Format identifies the detected container or executable format.
type Format string

const (
	FormatUnknown   Format = "unknown"
	FormatELF       Format = "elf"
	FormatPE        Format = "pe"
	FormatDotNet    Format = "dotnet"
	FormatJavaClass Format = "java_class"
	FormatJAR       Format = "jar"
	FormatAPK       Format = "apk"
	FormatMachO     Format = "macho"
	FormatScript    Format = "script"
	FormatArchive   Format = "archive"
)

// Protections records detected binary exploit mitigations.
type Protections struct {
	NX     string `json:"nx,omitempty"`
	PIE    string `json:"pie,omitempty"`
	RELRO  string `json:"relro,omitempty"`
	Canary string `json:"canary,omitempty"`
}

// Profile is the deterministic identification summary for a target artifact.
type Profile struct {
	Path                string            `json:"path,omitempty"`
	Size                int64             `json:"size"`
	SHA256              string            `json:"sha256,omitempty"`
	Format              Format            `json:"format"`
	Arch                string            `json:"arch,omitempty"`
	Bits                int               `json:"bits,omitempty"`
	Endian              string            `json:"endian,omitempty"`
	BinaryType          string            `json:"binary_type,omitempty"`
	EntryPoint          string            `json:"entry_point,omitempty"`
	Stripped            *bool             `json:"stripped,omitempty"`
	Symbols             int               `json:"symbols,omitempty"`
	Protections         Protections       `json:"protections,omitempty"`
	Entropy             float64           `json:"entropy"`
	HighEntropySections []string          `json:"high_entropy_sections,omitempty"`
	PackerHints         []string          `json:"packer_hints,omitempty"`
	LanguageHints       []string          `json:"language_hints,omitempty"`
	MagicHex            string            `json:"magic_hex,omitempty"`
	MIMEHint            string            `json:"mime_hint,omitempty"`
	ToolOutputs         map[string]string `json:"tool_outputs,omitempty"`
}

// InspectFile reads path and returns a deterministic Profile including SHA-256.
func InspectFile(path string) (Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Profile{}, fmt.Errorf("profiler: read %q: %w", path, err)
	}
	p := InspectBytes(data, path)
	return p, nil
}

// InspectBytes deterministically profiles raw file bytes without spawning any
// external subprocesses.
func InspectBytes(data []byte, path string) Profile {
	sum := sha256.Sum256(data)
	p := Profile{
		Path:   path,
		Size:   int64(len(data)),
		SHA256: hex.EncodeToString(sum[:]),
		Format: FormatUnknown,
	}
	if len(data) > 0 {
		n := min(len(data), 16)
		p.MagicHex = hex.EncodeToString(data[:n])
		p.Entropy = ShannonEntropy(data)
	}

	switch {
	case isELF(data):
		p.Format = FormatELF
		p.MIMEHint = "application/x-elf"
		parseELF(data, &p)
	case isPE(data):
		if isDotNetPE(data) {
			p.Format = FormatDotNet
			p.MIMEHint = "application/x-dosexec; dotnet"
			p.LanguageHints = appendUnique(p.LanguageHints, ".NET/CLR")
		} else {
			p.Format = FormatPE
			p.MIMEHint = "application/x-dosexec"
		}
		parsePE(data, &p)
	case isMachO(data):
		p.Format = FormatMachO
		p.MIMEHint = "application/x-mach-binary"
		parseMachO(data, &p)
	case isJavaClass(data):
		p.Format = FormatJavaClass
		p.MIMEHint = "application/java-vm"
		p.LanguageHints = appendUnique(p.LanguageHints, "Java bytecode")
	case isZIP(data):
		lower := strings.ToLower(path)
		switch {
		case strings.HasSuffix(lower, ".apk"):
			p.Format = FormatAPK
			p.MIMEHint = "application/vnd.android.package-archive"
			p.LanguageHints = appendUnique(p.LanguageHints, "Android/Dalvik")
		case strings.HasSuffix(lower, ".jar"):
			p.Format = FormatJAR
			p.MIMEHint = "application/java-archive"
			p.LanguageHints = appendUnique(p.LanguageHints, "Java")
		case bytes.Contains(data, []byte("AndroidManifest.xml")):
			p.Format = FormatAPK
			p.MIMEHint = "application/vnd.android.package-archive"
			p.LanguageHints = appendUnique(p.LanguageHints, "Android/Dalvik")
		case bytes.Contains(data, []byte("META-INF/MANIFEST.MF")):
			p.Format = FormatJAR
			p.MIMEHint = "application/java-archive"
			p.LanguageHints = appendUnique(p.LanguageHints, "Java")
		default:
			p.Format = FormatArchive
			p.MIMEHint = "application/zip"
		}
	case isArchive(data):
		p.Format = FormatArchive
		p.MIMEHint = "application/octet-stream"
	case isScript(data):
		p.Format = FormatScript
		p.MIMEHint = "text/x-script"
		detectScriptLanguage(data, &p)
	}

	p.PackerHints = detectPackerHints(data)
	detectLanguageHints(data, &p)
	return p
}

// EnrichWithRuntime optionally resolves file-profiling, elf-inspection, and
// binary-mitigations tools via Runtime and runs them safely to enrich p.
// Missing optional tools do not fail profiling; resolved tool names are returned.
func EnrichWithRuntime(ctx context.Context, rt runtime.Runtime, p *Profile) []string {
	if rt == nil || p == nil || strings.TrimSpace(p.Path) == "" {
		return nil
	}
	if p.ToolOutputs == nil {
		p.ToolOutputs = map[string]string{}
	}
	var used []string

	if h, err := rt.ResolveTool(ctx, "file-profiling"); err == nil && h.Available && h.Name == "file" {
		if res, err := rt.Exec(ctx, runtime.ExecRequest{
			Tool:    h.Name,
			Command: h.Name,
			Args:    []string{"-b", p.Path},
		}); err == nil && res.Ran {
			p.ToolOutputs["file"] = strings.TrimSpace(res.Stdout)
			used = append(used, h.Name)
		}
	}

	if p.Format == FormatELF {
		if h, err := rt.ResolveTool(ctx, "elf-inspection"); err == nil && h.Available && h.Name == "readelf" {
			if res, err := rt.Exec(ctx, runtime.ExecRequest{
				Tool:    h.Name,
				Command: h.Name,
				Args:    []string{"-h", p.Path},
			}); err == nil && res.Ran {
				p.ToolOutputs["readelf"] = strings.TrimSpace(res.Stdout)
				used = append(used, h.Name)
			}
		}
		if h, err := rt.ResolveTool(ctx, "binary-mitigations"); err == nil && h.Available {
			if res, err := rt.Exec(ctx, runtime.ExecRequest{
				Tool:    h.Name,
				Command: h.Name,
				Args:    []string{"--file=" + p.Path},
			}); err == nil && res.Ran {
				p.ToolOutputs[h.Name] = strings.TrimSpace(res.Stdout)
				used = append(used, h.Name)
			}
		}
	}
	return used
}

// ShannonEntropy computes the Shannon entropy in bits per byte [0, 8].
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	total := float64(len(data))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		prob := float64(c) / total
		ent -= prob * math.Log2(prob)
	}
	return ent
}

func isELF(d []byte) bool {
	return len(d) >= 4 && d[0] == 0x7f && d[1] == 'E' && d[2] == 'L' && d[3] == 'F'
}

func isPE(d []byte) bool {
	if len(d) < 0x40 || d[0] != 'M' || d[1] != 'Z' {
		return false
	}
	peOff := int(binary.LittleEndian.Uint32(d[0x3c:0x40]))
	return peOff >= 0 && peOff+4 <= len(d) &&
		d[peOff] == 'P' && d[peOff+1] == 'E' && d[peOff+2] == 0 && d[peOff+3] == 0
}

func isDotNetPE(d []byte) bool {
	if !isPE(d) {
		return false
	}
	peOff := int(binary.LittleEndian.Uint32(d[0x3c:0x40]))
	optOff := peOff + 24
	if optOff+2 > len(d) {
		return false
	}
	magic := binary.LittleEndian.Uint16(d[optOff : optOff+2])
	// DataDirectory[14] (COM Descriptor / CLR Runtime Header)
	var clrDirOff int
	switch magic {
	case 0x10b: // PE32
		clrDirOff = optOff + 96 + 14*8
	case 0x20b: // PE32+
		clrDirOff = optOff + 112 + 14*8
	default:
		return false
	}
	if clrDirOff+8 <= len(d) {
		rva := binary.LittleEndian.Uint32(d[clrDirOff : clrDirOff+4])
		size := binary.LittleEndian.Uint32(d[clrDirOff+4 : clrDirOff+8])
		if rva != 0 && size != 0 {
			return true
		}
	}
	return bytes.Contains(d, []byte("mscoree.dll")) || bytes.Contains(d, []byte("BSJB"))
}

func isMachO(d []byte) bool {
	if len(d) < 4 {
		return false
	}
	m := binary.BigEndian.Uint32(d[:4])
	switch m {
	case 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe:
		// Disambiguate Java class from Mach-O universal fat binary.
		if m == 0xcafebabe {
			if len(d) >= 8 {
				nfat := binary.BigEndian.Uint32(d[4:8])
				return nfat > 0 && nfat < 20
			}
			return false
		}
		return true
	}
	return false
}

func isJavaClass(d []byte) bool {
	if len(d) < 8 || binary.BigEndian.Uint32(d[:4]) != 0xcafebabe {
		return false
	}
	// Java class major version at offset 6..8 is typically >= 45 (JDK 1.1).
	major := binary.BigEndian.Uint16(d[6:8])
	return major >= 45
}

func isZIP(d []byte) bool {
	return len(d) >= 4 && d[0] == 'P' && d[1] == 'K' &&
		((d[2] == 3 && d[3] == 4) || (d[2] == 5 && d[3] == 6) || (d[2] == 7 && d[3] == 8))
}

func isArchive(d []byte) bool {
	switch {
	case len(d) >= 2 && d[0] == 0x1f && d[1] == 0x8b: // gzip
		return true
	case len(d) >= 3 && d[0] == 'B' && d[1] == 'Z' && d[2] == 'h': // bzip2
		return true
	case len(d) >= 6 && bytes.Equal(d[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}): // xz
		return true
	case len(d) >= 6 && bytes.Equal(d[:6], []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}): // 7z
		return true
	case len(d) >= 6 && bytes.Equal(d[:6], []byte("Rar!\x1a\x07")): // rar
		return true
	}
	return false
}

func isScript(d []byte) bool {
	return len(d) >= 2 && d[0] == '#' && d[1] == '!'
}

func detectScriptLanguage(d []byte, p *Profile) {
	firstLine, _, _ := bytes.Cut(d, []byte("\n"))
	line := strings.ToLower(string(firstLine))
	switch {
	case strings.Contains(line, "python"):
		p.LanguageHints = appendUnique(p.LanguageHints, "Python")
	case strings.Contains(line, "bash"), strings.Contains(line, "/sh"):
		p.LanguageHints = appendUnique(p.LanguageHints, "Shell")
	case strings.Contains(line, "perl"):
		p.LanguageHints = appendUnique(p.LanguageHints, "Perl")
	case strings.Contains(line, "node"):
		p.LanguageHints = appendUnique(p.LanguageHints, "JavaScript/Node")
	case strings.Contains(line, "ruby"):
		p.LanguageHints = appendUnique(p.LanguageHints, "Ruby")
	}
}

func parseELF(data []byte, p *Profile) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return
	}
	defer f.Close()

	switch f.Class {
	case elf.ELFCLASS32:
		p.Bits = 32
	case elf.ELFCLASS64:
		p.Bits = 64
	}
	switch f.Data {
	case elf.ELFDATA2LSB:
		p.Endian = "little"
	case elf.ELFDATA2MSB:
		p.Endian = "big"
	}
	p.Arch = f.Machine.String()
	p.BinaryType = f.Type.String()
	p.EntryPoint = fmt.Sprintf("0x%x", f.Entry)

	syms, err := f.Symbols()
	stripped := err != nil || len(syms) == 0
	p.Stripped = &stripped
	p.Symbols = len(syms)

	if f.Type == elf.ET_DYN {
		p.Protections.PIE = "enabled"
	} else {
		p.Protections.PIE = "disabled"
	}
	p.Protections.NX = "unknown"
	p.Protections.RELRO = "none"
	for _, prog := range f.Progs {
		if prog.Type == elf.PT_GNU_STACK {
			if prog.Flags&elf.PF_X == 0 {
				p.Protections.NX = "enabled"
			} else {
				p.Protections.NX = "disabled"
			}
		}
		if prog.Type == elf.PT_GNU_RELRO {
			p.Protections.RELRO = "partial"
		}
	}
	if p.Protections.RELRO == "partial" {
		if dyn, err := f.DynValue(elf.DT_BIND_NOW); err == nil && len(dyn) > 0 {
			p.Protections.RELRO = "full"
		} else if flags, err := f.DynValue(elf.DT_FLAGS); err == nil && len(flags) > 0 && flags[0]&uint64(elf.DF_BIND_NOW) != 0 {
			p.Protections.RELRO = "full"
		} else if flags1, err := f.DynValue(elf.DT_FLAGS_1); err == nil && len(flags1) > 0 && flags1[0]&uint64(elf.DF_1_NOW) != 0 {
			p.Protections.RELRO = "full"
		}
	}
	p.Protections.Canary = "absent"
	if dynsyms, err := f.DynamicSymbols(); err == nil {
		for _, s := range dynsyms {
			if strings.Contains(s.Name, "__stack_chk_fail") {
				p.Protections.Canary = "present"
				break
			}
		}
	}
	if p.Protections.Canary == "absent" {
		for _, s := range syms {
			if strings.Contains(s.Name, "__stack_chk_fail") {
				p.Protections.Canary = "present"
				break
			}
		}
	}

	for _, sec := range f.Sections {
		if sec == nil || sec.Type == elf.SHT_NOBITS || sec.Size == 0 {
			continue
		}
		sdata, err := sec.Data()
		if err != nil || len(sdata) < 64 {
			continue
		}
		if ShannonEntropy(sdata) >= 7.2 {
			p.HighEntropySections = append(p.HighEntropySections, sec.Name)
		}
	}
}

func parsePE(data []byte, p *Profile) {
	peOff := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if peOff+24 > len(data) {
		return
	}
	machine := binary.LittleEndian.Uint16(data[peOff+4 : peOff+6])
	switch machine {
	case 0x014c:
		p.Arch = "x86"
		p.Bits = 32
	case 0x8664:
		p.Arch = "x86_64"
		p.Bits = 64
	case 0x01c0, 0x01c4:
		p.Arch = "arm"
		p.Bits = 32
	case 0xaa64:
		p.Arch = "arm64"
		p.Bits = 64
	default:
		p.Arch = fmt.Sprintf("pe-machine-0x%x", machine)
	}
	p.Endian = "little"
	p.BinaryType = "PE"
}

func parseMachO(data []byte, p *Profile) {
	m := binary.BigEndian.Uint32(data[:4])
	switch m {
	case 0xfeedface:
		p.Bits, p.Endian = 32, "big"
	case 0xcefaedfe:
		p.Bits, p.Endian = 32, "little"
	case 0xfeedfacf:
		p.Bits, p.Endian = 64, "big"
	case 0xcffaedfe:
		p.Bits, p.Endian = 64, "little"
	case 0xcafebabe:
		p.BinaryType = "fat"
	}
}

func detectPackerHints(data []byte) []string {
	markers := []struct {
		sig  string
		name string
	}{
		{"UPX!", "UPX"},
		{"UPX0", "UPX"},
		{"UPX1", "UPX"},
		{"MPRESS", "MPRESS"},
		{"ASPack", "ASPack"},
		{"Themida", "Themida"},
		{"VMProtect", "VMProtect"},
		{"ConfuserEx", "ConfuserEx"},
		{"Obfuscar", "Obfuscar"},
		{"PyInstaller", "PyInstaller"},
	}
	var out []string
	for _, m := range markers {
		if bytes.Contains(data, []byte(m.sig)) {
			out = appendUnique(out, m.name)
		}
	}
	return out
}

func detectLanguageHints(data []byte, p *Profile) {
	if bytes.Contains(data, []byte("runtime.main")) || bytes.Contains(data, []byte("Go buildinf:")) {
		p.LanguageHints = appendUnique(p.LanguageHints, "Go")
	}
	if bytes.Contains(data, []byte("rustc")) || bytes.Contains(data, []byte("RUST_BACKTRACE")) {
		p.LanguageHints = appendUnique(p.LanguageHints, "Rust")
	}
	if bytes.Contains(data, []byte("Py_Main")) || bytes.Contains(data, []byte("PyInstaller")) {
		p.LanguageHints = appendUnique(p.LanguageHints, "Python")
	}
}

func appendUnique(in []string, v string) []string {
	for _, existing := range in {
		if existing == v {
			return in
		}
	}
	return append(in, v)
}
