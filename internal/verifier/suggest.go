package verifier

import (
	"fmt"
	"unicode/utf8"

	"github.com/justr00t/tf-sim/internal/model"
)

// levenshteinDistance computes the rune-based Levenshtein edit distance between a and b.
func levenshteinDistance(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	if len(ra) < len(rb) {
		ra, rb = rb, ra
	}

	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}

	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			curr[j] = min(
				prev[j]+1,
				curr[j-1]+1,
				prev[j-1]+cost,
			)
		}
		prev, curr = curr, prev
	}

	return prev[len(rb)]
}

// closestSchemaMatch returns the closest candidate to target within a 40%
// length-proportional Levenshtein edit distance threshold (dist*5 <= maxLen*2).
// Equal-distance ties are broken lexicographically so output is deterministic
// regardless of Go map iteration order.
func closestSchemaMatch(target string, candidates []string) string {
	targetLen := utf8.RuneCountInString(target)
	if targetLen == 0 || len(candidates) == 0 {
		return ""
	}

	bestMatch := ""
	bestDist := 0
	for _, candidate := range candidates {
		candLen := utf8.RuneCountInString(candidate)
		if candLen == 0 {
			continue
		}
		dist := levenshteinDistance(target, candidate)
		maxLen := max(targetLen, candLen)
		if dist*5 > maxLen*2 {
			continue
		}
		if bestMatch == "" || dist < bestDist || (dist == bestDist && candidate < bestMatch) {
			bestMatch = candidate
			bestDist = dist
		}
	}

	return bestMatch
}

func appendSuggestion(baseMsg, match string) string {
	if match == "" {
		return baseMsg
	}
	return fmt.Sprintf("%s (did you mean %q?)", baseMsg, match)
}

func formatUnknownResourceTypeMessage(resType string, schemas model.ProviderSchemaMap) string {
	baseMsg := fmt.Sprintf("Unknown resource type %q in provider schema", resType)
	if len(schemas) == 0 {
		return baseMsg
	}
	candidates := make([]string, 0, len(schemas))
	for name := range schemas {
		candidates = append(candidates, name)
	}
	return appendSuggestion(baseMsg, closestSchemaMatch(resType, candidates))
}

func formatUnknownSchemaPathMessage(segName, resourceType string, candidates []string) string {
	baseMsg := fmt.Sprintf("Attribute or block %q does not exist on resource %q — potential silent fail-open bug", segName, resourceType)
	return appendSuggestion(baseMsg, closestSchemaMatch(segName, candidates))
}

func attributeKeys(attrs map[string]model.AttributeDef) []string {
	if len(attrs) == 0 {
		return nil
	}
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	return keys
}

func attributeAndBlockKeys(schema model.ResourceSchema) []string {
	total := len(schema.Attributes) + len(schema.NestedBlocks)
	if total == 0 {
		return nil
	}
	keys := make([]string, 0, total)
	for k := range schema.Attributes {
		keys = append(keys, k)
	}
	for k := range schema.NestedBlocks {
		keys = append(keys, k)
	}
	return keys
}
