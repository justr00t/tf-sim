package policy

import (
	"fmt"
	"strings"

	"github.com/gobwas/glob"
	"github.com/justr00t/tf-sim/internal/model"
)

// RuleFilter holds validated, pre-compiled include (--rule) and exclude (--skip-rule)
// glob patterns for deterministic post-evaluation violation filtering.
type RuleFilter struct {
	includePatterns []string
	excludePatterns []string
	includeGlobs    []*glob.Pattern
	excludeGlobs    []*glob.Pattern
}

// NewRuleFilter validates and compiles include and exclude rule_id glob patterns.
// Each entry in includePatterns or excludePatterns may contain comma-separated patterns.
// Empty patterns, excessive pattern length/wildcards, or invalid glob syntax return an error.
func NewRuleFilter(includePatterns, excludePatterns []string) (*RuleFilter, error) {
	incStrs, incGlobs, err := compileRulePatterns("--rule", includePatterns)
	if err != nil {
		return nil, err
	}
	excStrs, excGlobs, err := compileRulePatterns("--skip-rule", excludePatterns)
	if err != nil {
		return nil, err
	}
	if len(incStrs)+len(excStrs) > maxExceptionRules {
		return nil, fmt.Errorf("rule filter has %d patterns, exceeding maximum of %d", len(incStrs)+len(excStrs), maxExceptionRules)
	}

	return &RuleFilter{
		includePatterns: incStrs,
		excludePatterns: excStrs,
		includeGlobs:    incGlobs,
		excludeGlobs:    excGlobs,
	}, nil
}

func compileRulePatterns(flagName string, rawEntries []string) ([]string, []*glob.Pattern, error) {
	if len(rawEntries) == 0 {
		return nil, nil, nil
	}

	patterns := make([]string, 0, len(rawEntries))
	compiled := make([]*glob.Pattern, 0, len(rawEntries))

	for _, entry := range rawEntries {
		for part := range strings.SplitSeq(entry, ",") {
			pat := strings.TrimSpace(part)
			if pat == "" {
				return nil, nil, fmt.Errorf("%s pattern cannot be empty", flagName)
			}
			if len(pat) > maxPatternLength {
				return nil, nil, fmt.Errorf("%s pattern %q exceeds maximum length of %d", flagName, pat, maxPatternLength)
			}
			if strings.Count(pat, "*") > maxWildcardsPerPattern {
				return nil, nil, fmt.Errorf("%s pattern %q exceeds maximum wildcard count of %d", flagName, pat, maxWildcardsPerPattern)
			}
			g, err := compileTerraformAddressGlob(pat)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid %s pattern: %w", flagName, err)
			}
			patterns = append(patterns, pat)
			compiled = append(compiled, g)
		}
	}

	return patterns, compiled, nil
}

// IsEmpty reports whether the filter has no include or exclude patterns.
func (f *RuleFilter) IsEmpty() bool {
	return f == nil || (len(f.includeGlobs) == 0 && len(f.excludeGlobs) == 0)
}

// Match reports whether ruleID is retained by the filter.
// Precedence: include patterns narrow the active set first, then exclude patterns remove matches.
func (f *RuleFilter) Match(ruleID string) bool {
	if f.IsEmpty() {
		return true
	}

	if len(f.includeGlobs) > 0 {
		included := false
		for _, g := range f.includeGlobs {
			if g.Match(ruleID) {
				included = true
				break
			}
		}
		if !included {
			return false
		}
	}

	for _, g := range f.excludeGlobs {
		if g.Match(ruleID) {
			return false
		}
	}

	return true
}

// FilterViolations returns a new slice containing only violations whose RuleID matches the filter.
// If the filter is nil or empty, violations is returned unchanged.
func (f *RuleFilter) FilterViolations(violations []model.PolicyViolation) []model.PolicyViolation {
	if f.IsEmpty() || len(violations) == 0 {
		return violations
	}

	filtered := make([]model.PolicyViolation, 0, len(violations))
	for _, v := range violations {
		if f.Match(v.RuleID) {
			filtered = append(filtered, v)
		}
	}
	return filtered
}
