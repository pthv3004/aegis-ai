package rag

import "strings"

// ChunkText splits a document along paragraph and sentence boundaries with sliding overlap.
func ChunkText(text string, maxChars, overlapChars int) []string {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	if maxChars <= 0 {
		maxChars = 800
	}
	if overlapChars < 0 || overlapChars >= maxChars {
		overlapChars = maxChars / 6
	}
	if len(text) <= maxChars {
		return []string{text}
	}

	var chunks []string
	start := 0
	for start < len(text) {
		end := start + maxChars
		if end >= len(text) {
			chunks = append(chunks, strings.TrimSpace(text[start:]))
			break
		}
		// Prefer paragraph break, then sentence break, then whitespace
		cut := end
		window := text[start:end]
		if idx := strings.LastIndex(window, "\n\n"); idx > maxChars/2 {
			cut = start + idx + 2
		} else if idx := strings.LastIndex(window, ". "); idx > maxChars/2 {
			cut = start + idx + 2
		} else if idx := strings.LastIndexAny(window, " \n\t"); idx > maxChars/2 {
			cut = start + idx + 1
		}
		chunk := strings.TrimSpace(text[start:cut])
		if chunk != "" {
			chunks = append(chunks, chunk)
		}
		nextStart := cut - overlapChars
		if nextStart <= start {
			nextStart = cut
		}
		start = nextStart
	}
	return chunks
}
