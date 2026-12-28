package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strings"
)

func compactToolArgs(tool, raw string, maxLen int) string {
	if strings.HasPrefix(tool, "web_") {
		return compactWebToolArgs(tool, raw, maxLen)
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) == nil && len(m) > 0 {
		if cmd, ok := m["command"].(string); ok && cmd != "" {
			return truncateRunes(strings.ReplaceAll(cmd, "\n", " "), maxLen)
		}
		if u, ok := m["url"].(string); ok && u != "" {
			method, _ := m["method"].(string)
			if method != "" {
				return truncateRunes(method+" "+u, maxLen)
			}
			return truncateRunes(u, maxLen)
		}
	}
	return truncateRunes(strings.ReplaceAll(raw, "\n", " "), maxLen)
}

func compactWebToolArgs(tool, raw string, maxLen int) string {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil || m == nil {
		return truncateRunes(strings.ReplaceAll(raw, "\n", " "), maxLen)
	}
	str := func(k string) string {
		v, _ := m[k].(string)
		return strings.TrimSpace(v)
	}
	switch tool {
	case "web_search":
		if q := str("query"); q != "" {
			return fmt.Sprintf("Searching for %q", truncateRunes(q, max(20, maxLen-16)))
		}
	case "web_open":
		if u := str("url"); u != "" {
			return "Reading " + truncateRunes(u, max(20, maxLen-8))
		}
	case "web_research":
		for _, k := range []string{"question", "technology", "gap"} {
			if v := str(k); v != "" {
				return "Researching " + truncateRunes(v, max(20, maxLen-12))
			}
		}
	case "web_intel":
		return "Reading stored research"
	}
	return truncateRunes(strings.ReplaceAll(raw, "\n", " "), maxLen)
}

func formatToolPreview(tool, s string, maxLines, maxWidth int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(tool, "web_") {
		return formatWebToolPreview(s, maxWidth)
	}
	// If tool returned a JSON envelope (e.g. os_exec), extract human-readable fields.
	if strings.HasPrefix(s, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) == nil {
			var parts []string
			for _, k := range []string{"error", "stderr", "stdout", "message", "summary"} {
				if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
					parts = append(parts, strings.TrimSpace(v))
				}
			}
			if len(parts) > 0 {
				return previewOutput(strings.Join(parts, "\n"), maxLines, maxWidth)
			}
		}
	}
	return previewOutput(s, maxLines, maxWidth)
}

// formatWebToolPreview shows a short, human-readable research summary instead of
// dumping raw JSON search payloads into normal terminal output.
func formatWebToolPreview(s string, maxWidth int) string {
	var m map[string]any
	if json.Unmarshal([]byte(s), &m) != nil || m == nil {
		return ""
	}
	if m["status"] == "truncated" {
		return "Result truncated; enable debug mode for details."
	}
	str := func(k string) string {
		v, _ := m[k].(string)
		return strings.TrimSpace(v)
	}
	count := func(k string) int {
		switch v := m[k].(type) {
		case float64:
			return int(v)
		case []any:
			return len(v)
		}
		return 0
	}
	var lines []string
	if err := str("error"); err != "" {
		return "Failed: " + truncateRunes(err, maxWidth)
	}
	status := str("status")
	switch {
	case strings.Contains(s, `"hits"`):
		hits, _ := m["hits"].([]any)
		if status == "no_results" || len(hits) == 0 {
			lines = append(lines, "Completed (no results)")
		} else {
			lines = append(lines, fmt.Sprintf("Completed (%d results)", len(hits)))
			for i, item := range hits {
				if i >= 2 {
					break
				}
				hit, ok := item.(map[string]any)
				if !ok {
					continue
				}
				title, _ := hit["title"].(string)
				url, _ := hit["url"].(string)
				entry := cmp.Or(strings.TrimSpace(title), truncateRunes(url, maxWidth-8))
				if url != "" {
					entry += " — " + url
				}
				lines = append(lines, "  "+truncateRunes(entry, maxWidth))
			}
		}
	case strings.Contains(s, `"opened_docs"`):
		lines = append(lines, fmt.Sprintf("Completed (%d hits, %d sources)", count("hits_count"), count("opened_docs")))
	case strings.Contains(s, `"extracted_text"`):
		title := str("title")
		if title == "" {
			title = str("url")
		}
		lines = append(lines, "Completed ("+truncateRunes(title, maxWidth-12)+")")
	case strings.Contains(s, `"findings"`):
		lines = append(lines, fmt.Sprintf("Completed (%d findings, %d documents)", count("findings"), count("documents")))
	default:
		return ""
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n")
}

func formatBusyMessage(raw string, maxWidth int) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "{"); idx >= 0 {
		prefix := strings.TrimSpace(strings.TrimRight(s[:idx], ": "))
		// Extract wait duration if present (e.g. "asking again in 16s: model server: HTTP 429")
		var msg string
		var env struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(s[idx:]), &env) == nil {
			msg = cmpOr(env.Error.Message, env.Message)
		} else if mIdx := strings.Index(s[idx:], `"message":`); mIdx >= 0 {
			// Handle truncated JSON error bodies (e.g. %.300s from model.Client).
			rest := strings.TrimSpace(s[idx+mIdx+len(`"message":`):])
			rest = strings.TrimPrefix(rest, `"`)
			if end := strings.Index(rest, `"`); end >= 0 {
				msg = rest[:end]
			} else {
				msg = rest
			}
		}
		if msg != "" {
			if cut := strings.Index(msg, " Need more tokens?"); cut > 0 {
				msg = msg[:cut]
			}
			if idx := strings.Index(strings.ToLower(msg), "please try again in "); idx > 0 {
				msg = strings.TrimSpace(msg[:idx])
			}
			msg = stripOrgTierNoise(msg)
			if prefix != "" {
				s = prefix + " — " + msg
			} else {
				s = msg
			}
		}
	}
	return truncateRunes(strings.ReplaceAll(s, "\n", " "), maxWidth)
}

func stripOrgTierNoise(msg string) string {
	if i := strings.Index(msg, " in organization `"); i >= 0 {
		if j := strings.Index(msg[i:], " on tokens per minute"); j >= 0 {
			msg = msg[:i] + msg[i+j:]
		} else if j := strings.Index(msg[i:], " service tier "); j >= 0 {
			if k := strings.Index(msg[i+j:], "` "); k >= 0 {
				msg = msg[:i] + msg[i+j+k+1:]
			} else {
				msg = msg[:i]
			}
		}
	}
	return strings.TrimSpace(msg)
}

func cmpOr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func previewOutput(s string, maxLines, maxWidth int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	if len(lines) > maxLines {
		omitted := len(lines) - maxLines
		lines = append(lines[:maxLines], fmt.Sprintf("… (%d more lines)", omitted))
	}
	for i := range lines {
		lines[i] = truncateRunes(lines[i], maxWidth)
	}
	return strings.Join(lines, "\n")
}

func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return "…"
	}
	return string(r[:n-1]) + "…"
}
