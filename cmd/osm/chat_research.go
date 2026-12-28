package main

import (
	"encoding/json"
	"strings"
)

func compactChatResearchArgs(name, raw string) string {
	var args map[string]any
	if err := json.Unmarshal([]byte(raw), &args); err != nil || args == nil {
		return raw
	}
	switch name {
	case "web_search":
		args["limit"] = 3
	case "web_research":
		args["max_queries"], args["max_pages"] = 2, 2
	}
	b, err := json.Marshal(args)
	if err != nil {
		return raw
	}
	return string(b)
}

func compactChatResearchResult(name, raw string) string {
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return truncateChatText(raw, 2600)
	}
	switch name {
	case "web_search":
		if hits, ok := out["hits"].([]any); ok {
			deduped := make([]any, 0, min(len(hits), 3))
			seen := map[string]bool{}
			for _, item := range hits {
				hit, ok := item.(map[string]any)
				if !ok {
					continue
				}
				url, _ := hit["url"].(string)
				key := normalizeResearchURL(url)
				if key == "" || seen[key] {
					continue
				}
				seen[key] = true
				clean := map[string]any{"title": hit["title"], "url": url, "provider": hit["provider"]}
				if snippet, ok := hit["snippet"].(string); ok {
					clean["snippet"] = truncateChatText(snippet, 180)
				}
				deduped = append(deduped, clean)
				if len(deduped) >= 3 {
					break
				}
			}
			out["hits"] = deduped
		}
		delete(out, "query")
		delete(out, "note")
		if out["status"] == "ok" {
			delete(out, "providers")
		}
	case "web_open":
		for _, k := range []string{"artifact_path", "body_hash", "links", "warning", "question", "content_type"} {
			delete(out, k)
		}
		if text, ok := out["extracted_text"].(string); ok {
			out["extracted_text"] = truncateChatText(text, 1200)
		}
		if blocks, ok := out["code_blocks"].([]any); ok {
			if len(blocks) > 1 {
				blocks = blocks[:1]
			}
			for _, item := range blocks {
				if block, ok := item.(map[string]any); ok {
					if text, ok := block["content"].(string); ok {
						block["content"] = truncateChatText(text, 400)
					}
					if text, ok := block["context"].(string); ok {
						block["context"] = truncateChatText(text, 120)
					}
				}
			}
			out["code_blocks"] = blocks
		}
	case "web_research":
		delete(out, "correlations")
		for _, k := range []string{"question", "warning"} {
			delete(out, k)
		}
		for _, key := range []string{"queries", "documents", "findings"} {
			if items, ok := out[key].([]any); ok {
				if len(items) > 3 {
					items = items[:3]
				}
				if key == "findings" {
					for _, item := range items {
						if finding, ok := item.(map[string]any); ok {
							for _, fk := range []string{"conditions", "affected_ranges", "prerequisites",
								"exploit_conditions", "references", "mitigation", "impact", "root_cause"} {
								delete(finding, fk)
							}
						}
					}
				}
				out[key] = items
			}
		}
		delete(out, "provider_status")
		delete(out, "next_steps")
	}
	b, err := json.Marshal(out)
	if err != nil {
		return truncateChatText(raw, 2600)
	}
	serialized := string(b)
	if len([]rune(serialized)) > 2600 {
		// Trim lower-priority fields before falling back to an unstructured blob,
		// so the model always receives source URLs, titles and CVE evidence.
		reduceResearchResult(out)
		if b2, e := json.Marshal(out); e == nil && len([]rune(string(b2))) <= 2600 {
			return string(b2)
		}
		bounded, _ := json.Marshal(map[string]string{
			"status": "truncated",
			"result": truncateChatText(serialized, 1800),
		})
		return string(bounded)
	}
	return serialized
}

func reduceResearchResult(out map[string]any) {
	for _, k := range []string{"code_blocks", "warning", "question", "provider_status", "next_steps", "queries", "note", "links"} {
		delete(out, k)
	}
	if text, ok := out["extracted_text"].(string); ok {
		out["extracted_text"] = truncateChatText(text, 700)
	}
	for _, key := range []string{"documents", "findings"} {
		if items, ok := out[key].([]any); ok && len(items) > 2 {
			out[key] = items[:2]
		}
	}
}

func normalizeResearchURL(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimRight(s, "/")
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	return s
}

func truncateChatText(text string, maxChars int) string {
	runes := []rune(text)
	if len(runes) <= maxChars {
		return text
	}
	const suffix = "… [truncated]"
	suffixRunes := len([]rune(suffix))
	if maxChars <= suffixRunes {
		return string(runes[:maxChars])
	}
	return string(runes[:maxChars-suffixRunes]) + suffix
}
