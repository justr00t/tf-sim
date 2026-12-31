package policy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/gobwas/glob"
	"github.com/justr00t/tf-sim/internal/model"
	"go.yaml.in/yaml/v3"
)

const (
	maxExceptionsFileBytes = 2 << 20 // 2 MiB
	maxExceptionRules      = 10000
	maxPatternLength       = 512
	maxReasonLength        = 2048
	maxWildcardsPerPattern = 16
)

// ExceptionRule represents a single scoped policy exception in YAML or JSON.
type ExceptionRule struct {
	RuleID          string `yaml:"rule_id" json:"rule_id"`
	ResourceAddress string `yaml:"resource_address" json:"resource_address"`
	Repo            string `yaml:"repo,omitempty" json:"repo,omitempty"`
	Reason          string `yaml:"reason,omitempty" json:"reason,omitempty"`
	Expires         string `yaml:"expires,omitempty" json:"expires,omitempty"`
}

// ExceptionsFile is the top-level YAML/JSON document schema for --exceptions.
type ExceptionsFile struct {
	Exceptions []ExceptionRule `yaml:"exceptions" json:"exceptions"`
}

type compiledException struct {
	rule        ExceptionRule
	addrGlob    *glob.Pattern
	repoGlob    *glob.Pattern
	hasRepoGlob bool
}

// ExceptionSet holds validated, pre-compiled exception rules for concurrent evaluation.
type ExceptionSet struct {
	rules    []compiledException
	byRuleID map[string][]compiledException
}

// Rules returns a defensive copy of the loaded ExceptionRule slice.
func (s *ExceptionSet) Rules() []ExceptionRule {
	if s == nil {
		return nil
	}
	out := make([]ExceptionRule, len(s.rules))
	for i, c := range s.rules {
		out[i] = c.rule
	}
	return out
}

// ParseSeverityThreshold validates and canonicalizes a CLI/Action severity threshold.
// Accepts "LOW", "MEDIUM", "HIGH", "CRITICAL" (case-insensitive, trimmed).
// Any other value (including "") returns an error containing "invalid severity threshold".
func ParseSeverityThreshold(raw string) (string, error) {
	canonical := strings.ToUpper(strings.TrimSpace(raw))
	switch canonical {
	case model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical:
		return canonical, nil
	default:
		return "", fmt.Errorf("invalid severity threshold %q: expected LOW, MEDIUM, HIGH, or CRITICAL", raw)
	}
}

// SeverityRank maps a PolicyViolation.Severity string to an ordinal rank:
// LOW -> 1, MEDIUM -> 2, HIGH -> 3, CRITICAL -> 4.
// Empty or unrecognized values fail closed at 4 (CRITICAL).
func SeverityRank(severity string) int {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case model.SeverityLow:
		return 1
	case model.SeverityMedium:
		return 2
	case model.SeverityHigh:
		return 3
	case model.SeverityCritical:
		return 4
	default:
		// Fail closed on empty or unrecognized Rego severity strings.
		return 4
	}
}

// MeetsSeverityThreshold reports whether violationSeverity is >= threshold.
// If threshold trims to "", model.SeverityLow ("LOW") is used.
// If threshold is non-empty and invalid, it fails closed (returns true).
func MeetsSeverityThreshold(violationSeverity, threshold string) bool {
	trimmed := strings.TrimSpace(threshold)
	if trimmed == "" {
		trimmed = model.SeverityLow
	}
	canonical, err := ParseSeverityThreshold(trimmed)
	if err != nil {
		return true
	}
	return SeverityRank(violationSeverity) >= SeverityRank(canonical)
}

// LoadExceptionsFile reads, validates, and compiles a YAML or JSON exceptions file from disk.
// Enforces os.Lstat regular non-symlink check, 2 MiB size cap, strict unknown-field rejection,
// required rule_id + resource_address, valid YYYY-MM-DD expires, and bounded glob compilation.
func LoadExceptionsFile(filePath string) (*ExceptionSet, error) {
	cleaned := strings.TrimSpace(filePath)
	if cleaned == "" {
		return nil, fmt.Errorf("exceptions file path cannot be empty")
	}

	lfi, err := os.Lstat(cleaned)
	if err != nil {
		return nil, fmt.Errorf("stat exceptions path %q: %w", cleaned, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("exceptions path %q is a symlink", cleaned)
	}
	if lfi.IsDir() {
		return nil, fmt.Errorf("exceptions path %q is a directory", cleaned)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("exceptions path %q is not a regular file", cleaned)
	}

	f, err := os.Open(cleaned)
	if err != nil {
		return nil, fmt.Errorf("open exceptions file %q: %w", cleaned, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened exceptions file %q: %w", cleaned, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("exceptions path %q is not a regular file", cleaned)
	}
	if !os.SameFile(lfi, fi) {
		return nil, fmt.Errorf("exceptions path %q changed during open", cleaned)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxExceptionsFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read exceptions file %q: %w", cleaned, err)
	}
	if len(data) > maxExceptionsFileBytes {
		return nil, fmt.Errorf("exceptions file %q exceeds maximum allowed size of %d bytes", cleaned, maxExceptionsFileBytes)
	}

	return ParseExceptionsBytes(data, cleaned)
}

// ParseExceptionsBytes parses, validates, and compiles raw YAML or JSON exception bytes.
// formatHint may be a filename/extension (e.g. "waivers.json" or "waivers.yaml"); if ".json"
// (case-insensitive suffix), strict encoding/json DisallowUnknownFields is used; otherwise
// strict go.yaml.in/yaml/v3 KnownFields(true) is used.
func ParseExceptionsBytes(data []byte, formatHint string) (*ExceptionSet, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("exceptions file is empty")
	}

	var doc ExceptionsFile
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(formatHint)), ".json") {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&doc); err != nil {
			return nil, fmt.Errorf("parsing exceptions JSON: %w", err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("parsing exceptions JSON: unexpected trailing content")
		}
	} else {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&doc); err != nil {
			return nil, fmt.Errorf("parsing exceptions YAML: %w", err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("parsing exceptions YAML: multiple YAML documents are not supported")
		}
	}

	if doc.Exceptions == nil {
		return nil, fmt.Errorf("exceptions file must define an 'exceptions' list")
	}
	if len(doc.Exceptions) > maxExceptionRules {
		return nil, fmt.Errorf("exceptions file has %d rules, exceeding maximum of %d", len(doc.Exceptions), maxExceptionRules)
	}

	compiled := make([]compiledException, 0, len(doc.Exceptions))
	byRuleID := make(map[string][]compiledException)
	for i, raw := range doc.Exceptions {
		entry, err := validateAndCompileExceptionRule(i, raw)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, entry)
		byRuleID[entry.rule.RuleID] = append(byRuleID[entry.rule.RuleID], entry)
	}

	return &ExceptionSet{
		rules:    compiled,
		byRuleID: byRuleID,
	}, nil
}

func validateAndCompileExceptionRule(idx int, raw ExceptionRule) (compiledException, error) {
	ruleID := strings.TrimSpace(raw.RuleID)
	if ruleID == "" {
		return compiledException{}, fmt.Errorf("exceptions[%d]: rule_id is required", idx)
	}
	if len(ruleID) > maxPatternLength {
		return compiledException{}, fmt.Errorf("exceptions[%d]: rule_id exceeds maximum length of %d", idx, maxPatternLength)
	}

	addr := strings.TrimSpace(raw.ResourceAddress)
	if addr == "" {
		return compiledException{}, fmt.Errorf("exceptions[%d]: resource_address is required", idx)
	}
	if len(addr) > maxPatternLength {
		return compiledException{}, fmt.Errorf("exceptions[%d]: resource_address exceeds maximum length of %d", idx, maxPatternLength)
	}
	if strings.Count(addr, "*") > maxWildcardsPerPattern {
		return compiledException{}, fmt.Errorf("exceptions[%d]: resource_address exceeds maximum wildcard count of %d", idx, maxWildcardsPerPattern)
	}
	addrGlob, err := compileTerraformAddressGlob(addr)
	if err != nil {
		return compiledException{}, fmt.Errorf("exceptions[%d]: invalid resource_address: %w", idx, err)
	}

	repo := strings.TrimSpace(raw.Repo)
	var repoGlob *glob.Pattern
	hasRepoGlob := false
	if repo != "" {
		if len(repo) > maxPatternLength {
			return compiledException{}, fmt.Errorf("exceptions[%d]: repo exceeds maximum length of %d", idx, maxPatternLength)
		}
		if strings.Count(repo, "*") > maxWildcardsPerPattern {
			return compiledException{}, fmt.Errorf("exceptions[%d]: repo exceeds maximum wildcard count of %d", idx, maxWildcardsPerPattern)
		}
		repoGlob, err = compileTerraformAddressGlob(repo)
		if err != nil {
			return compiledException{}, fmt.Errorf("exceptions[%d]: invalid repo pattern: %w", idx, err)
		}
		hasRepoGlob = true
	}

	reason := strings.TrimSpace(raw.Reason)
	if len(reason) > maxReasonLength {
		return compiledException{}, fmt.Errorf("exceptions[%d]: reason exceeds maximum length of %d", idx, maxReasonLength)
	}

	expires := strings.TrimSpace(raw.Expires)
	if expires != "" {
		if len(expires) != 10 {
			return compiledException{}, fmt.Errorf("exceptions[%d]: invalid expires %q: expected YYYY-MM-DD", idx, raw.Expires)
		}
		t, err := time.Parse("2006-01-02", expires)
		if err != nil || t.Format("2006-01-02") != expires {
			return compiledException{}, fmt.Errorf("exceptions[%d]: invalid expires %q: expected valid calendar date YYYY-MM-DD", idx, raw.Expires)
		}
	}

	return compiledException{
		rule: ExceptionRule{
			RuleID:          ruleID,
			ResourceAddress: addr,
			Repo:            repo,
			Reason:          reason,
			Expires:         expires,
		},
		addrGlob:    addrGlob,
		repoGlob:    repoGlob,
		hasRepoGlob: hasRepoGlob,
	}, nil
}

func compileTerraformAddressGlob(pattern string) (*glob.Pattern, error) {
	var translated strings.Builder
	translated.Grow(len(pattern) + 8)
	inBrackets := false
	escaped := false

	for _, r := range pattern {
		if escaped {
			translated.WriteRune(r)
			escaped = false
			continue
		}
		switch r {
		case '\\':
			translated.WriteRune('\\')
			escaped = true
		case '[':
			if inBrackets {
				return nil, fmt.Errorf("nested '[' in glob pattern %q", pattern)
			}
			translated.WriteString(`\[`)
			inBrackets = true
		case ']':
			if !inBrackets {
				return nil, fmt.Errorf("unmatched ']' in glob pattern %q", pattern)
			}
			translated.WriteString(`\]`)
			inBrackets = false
		case '{', '}':
			return nil, fmt.Errorf("brace alternation %q is not supported in glob pattern %q", r, pattern)
		default:
			translated.WriteRune(r)
		}
	}

	if escaped {
		return nil, fmt.Errorf("trailing '\\' in glob pattern %q", pattern)
	}
	if inBrackets {
		return nil, fmt.Errorf("unclosed '[' in glob pattern %q", pattern)
	}

	compiled, err := glob.Compile(translated.String())
	if err != nil {
		return nil, fmt.Errorf("compile glob pattern %q: %w", pattern, err)
	}
	return compiled, nil
}

func formatWaiverNote(status model.WaiverStatus, rule ExceptionRule) string {
	if status == model.WaiverStatusExpired {
		if rule.Reason != "" {
			return fmt.Sprintf("Expired waiver (expired %s): %s", rule.Expires, rule.Reason)
		}
		return fmt.Sprintf("Expired waiver (expired %s)", rule.Expires)
	}

	if rule.Reason != "" && rule.Expires != "" {
		return fmt.Sprintf("Waived until %s: %s", rule.Expires, rule.Reason)
	}
	if rule.Reason != "" {
		return fmt.Sprintf("Waived: %s", rule.Reason)
	}
	if rule.Expires != "" {
		return fmt.Sprintf("Waived until %s", rule.Expires)
	}
	return "Waived by policy exception"
}

// MatchViolation evaluates a single PolicyViolation in repoName against the ExceptionSet at now (UTC).
// If now.IsZero(), time.Now().UTC() is used. Returns nil if s == nil or no rule matches.
// If both an expired rule and an active rule match, the first active rule in declaration order wins.
func (s *ExceptionSet) MatchViolation(repoName string, v model.PolicyViolation, now time.Time) *model.WaiverInfo {
	if s == nil || len(s.byRuleID) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	return s.matchViolationWithDate(repoName, v, now.Format("2006-01-02"))
}

func (s *ExceptionSet) matchViolationWithDate(repoName string, v model.PolicyViolation, todayUTC string) *model.WaiverInfo {
	if s == nil || len(s.byRuleID) == 0 {
		return nil
	}
	candidates := s.byRuleID[v.RuleID]
	if len(candidates) == 0 {
		return nil
	}

	var firstExpired *model.WaiverInfo
	for _, entry := range candidates {
		if entry.hasRepoGlob && !entry.repoGlob.Match(repoName) {
			continue
		}
		if !entry.addrGlob.Match(v.ResourceAddress) {
			continue
		}

		if entry.rule.Expires != "" && todayUTC > entry.rule.Expires {
			if firstExpired == nil {
				firstExpired = &model.WaiverInfo{
					Status:          model.WaiverStatusExpired,
					RuleID:          entry.rule.RuleID,
					ResourcePattern: entry.rule.ResourceAddress,
					Repo:            entry.rule.Repo,
					Reason:          entry.rule.Reason,
					Expires:         entry.rule.Expires,
					Note:            formatWaiverNote(model.WaiverStatusExpired, entry.rule),
				}
			}
			continue
		}

		return &model.WaiverInfo{
			Status:          model.WaiverStatusActive,
			RuleID:          entry.rule.RuleID,
			ResourcePattern: entry.rule.ResourceAddress,
			Repo:            entry.rule.Repo,
			Reason:          entry.rule.Reason,
			Expires:         entry.rule.Expires,
			Note:            formatWaiverNote(model.WaiverStatusActive, entry.rule),
		}
	}

	return firstExpired
}

// ApplyEvalGovernance partitions active-waived violations into EvalResult.WaivedViolations,
// partitions active-waived warnings into EvalResult.WaivedWarnings, annotates expired-waiver
// findings, sets FailOnSeverity (only when canonical threshold != "LOW"), and computes Passed.
// By default warnings do not fail evaluation unless res.FailOnWarn is true.
// Idempotent across repeated calls. If threshold == "", defaults to "LOW"; invalid non-empty threshold returns error.
func ApplyEvalGovernance(res *model.EvalResult, threshold string, exceptions *ExceptionSet, now time.Time) (*model.EvalResult, error) {
	failOnWarn := false
	if res != nil {
		failOnWarn = res.FailOnWarn
	}
	return ApplyEvalGovernanceWithOptions(res, threshold, failOnWarn, exceptions, now)
}

// ApplyEvalGovernanceWithOptions applies severity threshold, fail-on-warn gating, and scoped waivers
// to an EvalResult's blocking violations and advisory warnings.
// Idempotent across repeated calls. If threshold == "", defaults to "LOW"; invalid non-empty threshold returns error.
func ApplyEvalGovernanceWithOptions(res *model.EvalResult, threshold string, failOnWarn bool, exceptions *ExceptionSet, now time.Time) (*model.EvalResult, error) {
	if res == nil {
		return nil, fmt.Errorf("eval result cannot be nil")
	}

	canonicalThreshold := model.SeverityLow
	if strings.TrimSpace(threshold) != "" {
		var err error
		canonicalThreshold, err = ParseSeverityThreshold(threshold)
		if err != nil {
			return nil, err
		}
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	todayUTC := now.Format("2006-01-02")
	thresholdRank := SeverityRank(canonicalThreshold)

	unwaived := make([]model.PolicyViolation, 0, len(res.Violations))
	waived := make([]model.PolicyViolation, 0, len(res.WaivedViolations))
	waived = append(waived, res.WaivedViolations...)

	failingUnwaivedCount := 0
	for _, v := range res.Violations {
		if waiver := exceptions.matchViolationWithDate(res.RepoName, v, todayUTC); waiver != nil {
			v.Waiver = waiver
			if waiver.Status == model.WaiverStatusActive {
				waived = append(waived, v)
				continue
			}
		} else if v.Waiver != nil && v.Waiver.Status == model.WaiverStatusActive {
			waived = append(waived, v)
			continue
		}

		unwaived = append(unwaived, v)
		if SeverityRank(v.Severity) >= thresholdRank {
			failingUnwaivedCount++
		}
	}

	unwaivedWarnings := make([]model.PolicyViolation, 0, len(res.Warnings))
	waivedWarnings := make([]model.PolicyViolation, 0, len(res.WaivedWarnings))
	waivedWarnings = append(waivedWarnings, res.WaivedWarnings...)

	for _, w := range res.Warnings {
		if waiver := exceptions.matchViolationWithDate(res.RepoName, w, todayUTC); waiver != nil {
			w.Waiver = waiver
			if waiver.Status == model.WaiverStatusActive {
				waivedWarnings = append(waivedWarnings, w)
				continue
			}
		} else if w.Waiver != nil && w.Waiver.Status == model.WaiverStatusActive {
			waivedWarnings = append(waivedWarnings, w)
			continue
		}

		unwaivedWarnings = append(unwaivedWarnings, w)
	}

	if len(waived) == 0 {
		waived = nil
	} else {
		sortPolicyFindings(waived)
	}

	if len(unwaivedWarnings) == 0 {
		unwaivedWarnings = nil
	}
	if len(waivedWarnings) == 0 {
		waivedWarnings = nil
	} else {
		sortPolicyFindings(waivedWarnings)
	}

	out := *res
	out.Violations = unwaived
	out.Warnings = unwaivedWarnings
	out.WaivedViolations = waived
	out.WaivedWarnings = waivedWarnings
	out.FailOnWarn = failOnWarn
	out.Passed = failingUnwaivedCount == 0 && (!failOnWarn || len(unwaivedWarnings) == 0)
	if canonicalThreshold != model.SeverityLow {
		out.FailOnSeverity = canonicalThreshold
	} else {
		out.FailOnSeverity = ""
	}
	return &out, nil
}

func sortPolicyFindings(items []model.PolicyViolation) {
	slices.SortFunc(items, func(a, b model.PolicyViolation) int {
		return cmp.Or(
			cmp.Compare(a.ResourceAddress, b.ResourceAddress),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Message, b.Message),
		)
	})
}
