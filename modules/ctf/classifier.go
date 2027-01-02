package ctf

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"caesar-osm/modules/reverse/profiler"
)

const (
	maxClassifyDepth = 4
	maxClassifyFiles = 64
	maxClassifySize  = 64 << 20 // 64 MiB
)

var urlStripRe = regexp.MustCompile(`https?://\S+`)

// Classify determines the ChallengeKind and target engines strictly from
// inspected artifacts, URLs, and generic metadata tags (never hardcoded
// challenge-name regexes).
func Classify(in ChallengeInput) ChallengeProfile {
	var hasWeb, hasBin, hasPwn, hasManaged bool
	var fp *profiler.Profile
	var reasons []string

	if u := strings.TrimSpace(in.TargetURL); strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
		hasWeb = true
		reasons = append(reasons, "HTTP/HTTPS target URL present")
	}

	if path := strings.TrimSpace(in.TargetPath); path != "" {
		hasBinaryFP := false
		for _, candidate := range collectArtifactPaths(path) {
			data, err := os.ReadFile(candidate)
			if err != nil {
				continue
			}
			p := profiler.InspectBytes(data, candidate)
			switch p.Format {
			case profiler.FormatELF, profiler.FormatPE, profiler.FormatMachO:
				hasBin = true
				if !hasBinaryFP {
					pc := p
					fp = &pc
					hasBinaryFP = true
				}
				reasons = append(reasons, "native binary format: "+string(p.Format))
			case profiler.FormatDotNet, profiler.FormatJavaClass, profiler.FormatJAR, profiler.FormatAPK:
				hasManaged = true
				if !hasBinaryFP {
					pc := p
					fp = &pc
					hasBinaryFP = true
				}
				reasons = append(reasons, "managed/bytecode format: "+string(p.Format))
			default:
				if fp == nil {
					pc := p
					fp = &pc
				}
			}
		}
	}

	// Inspect generic capability/category tags and notes (no challenge names).
	// Strip URLs from notes so reference links don't trigger web classification.
	cleanedNotes := urlStripRe.ReplaceAllString(in.Notes, " ")
	meta := strings.ToLower(strings.Join(append(append([]string(nil), in.Tags...), cleanedNotes), " "))
	if containsKeyword(meta, "pwn", "buffer overflow", "bof", "rop", "heap", "shellcode", "ret2libc", "format string") {
		hasPwn = true
		hasBin = true
		reasons = append(reasons, "binary exploitation indicators in task metadata")
	}
	if containsKeyword(meta, "web", "http", "sqli", "xss", "ssrf", "idor", "jwt", "cookie") {
		hasWeb = true
		reasons = append(reasons, "web security indicators in task metadata")
	}
	if containsKeyword(meta, ".net", "dotnet", "ilspy", "java", "apk", "jadx", "obfuscated") {
		hasManaged = true
		reasons = append(reasons, "managed/obfuscated bytecode indicators in task metadata")
	}

	switch {
	case (hasWeb && (hasBin || hasManaged)):
		engines := []string{"recon", "web", "reverse"}
		if hasPwn {
			engines = append(engines, "exploitation")
		}
		if hasManaged {
			engines = append(engines, "research")
		}
		return ChallengeProfile{
			Kind:        KindMultiStage,
			FileProfile: fp,
			Engines:     engines,
			Rationale:   strings.Join(reasons, "; "),
		}
	case hasPwn:
		return ChallengeProfile{
			Kind:        KindPwn,
			FileProfile: fp,
			Engines:     []string{"reverse", "exploitation"},
			Rationale:   strings.Join(reasons, "; "),
		}
	case hasManaged:
		return ChallengeProfile{
			Kind:        KindDotNetJava,
			FileProfile: fp,
			Engines:     []string{"reverse", "research"},
			Rationale:   strings.Join(reasons, "; "),
		}
	case hasBin:
		return ChallengeProfile{
			Kind:        KindCrackme,
			FileProfile: fp,
			Engines:     []string{"reverse"},
			Rationale:   strings.Join(reasons, "; "),
		}
	case hasWeb:
		return ChallengeProfile{
			Kind:        KindWeb,
			FileProfile: fp,
			Engines:     []string{"web"},
			Rationale:   strings.Join(reasons, "; "),
		}
	default:
		return ChallengeProfile{
			Kind:        KindUnknown,
			FileProfile: fp,
			Engines:     []string{"research"},
			Rationale:   "insufficient target artifacts to classify; start with research/triage",
		}
	}
}

func collectArtifactPaths(target string) []string {
	info, err := os.Stat(target)
	if err != nil {
		return nil
	}
	if !info.IsDir() {
		if info.Size() <= maxClassifySize {
			return []string{target}
		}
		return nil
	}
	var paths []string
	baseDepth := strings.Count(filepath.Clean(target), string(os.PathSeparator))
	_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		depth := strings.Count(filepath.Clean(p), string(os.PathSeparator)) - baseDepth
		if d.IsDir() {
			if depth >= maxClassifyDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if len(paths) >= maxClassifyFiles {
			return filepath.SkipAll
		}
		if fi, err := d.Info(); err == nil && fi.Mode().IsRegular() && fi.Size() > 0 && fi.Size() <= maxClassifySize {
			paths = append(paths, p)
		}
		return nil
	})
	return paths
}

func containsKeyword(s string, keywords ...string) bool {
	for _, kw := range keywords {
		pat := `\b` + regexp.QuoteMeta(kw) + `\b`
		if strings.HasPrefix(kw, ".") {
			pat = `(?:^|[^a-z0-9_])` + regexp.QuoteMeta(kw) + `\b`
		}
		if matched, _ := regexp.MatchString(pat, s); matched {
			return true
		}
	}
	return false
}
