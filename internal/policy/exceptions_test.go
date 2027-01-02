package policy_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/policy"
)

func TestParseSeverityThreshold_AndRanking(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		raw  string
		want string
	}{
		{raw: "low", want: model.SeverityLow},
		{raw: "LOW", want: model.SeverityLow},
		{raw: "MEDIUM", want: model.SeverityMedium},
		{raw: " High ", want: model.SeverityHigh},
		{raw: "critical", want: model.SeverityCritical},
		{raw: "\tCRITICAL\n", want: model.SeverityCritical},
	}

	for _, tc := range validCases {
		got, err := policy.ParseSeverityThreshold(tc.raw)
		if err != nil {
			t.Fatalf("ParseSeverityThreshold(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Errorf("ParseSeverityThreshold(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	invalidThresholds := []string{"", "   ", "INFO", "WARN", "ERROR", "CRITCAL", "NONE"}
	for _, raw := range invalidThresholds {
		if _, err := policy.ParseSeverityThreshold(raw); err == nil {
			t.Errorf("ParseSeverityThreshold(%q) expected error, got nil", raw)
		} else if !strings.Contains(strings.ToLower(err.Error()), "invalid severity threshold") {
			t.Errorf("ParseSeverityThreshold(%q) error = %q, want substring %q", raw, err.Error(), "invalid severity threshold")
		}
	}

	// Matrix across LOW, MEDIUM, HIGH, CRITICAL.
	levels := []string{model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical}
	for i, sev := range levels {
		for j, thresh := range levels {
			want := i >= j
			if got := policy.MeetsSeverityThreshold(sev, thresh); got != want {
				t.Errorf("MeetsSeverityThreshold(%q, %q) = %v, want %v", sev, thresh, got, want)
			}
		}
	}

	// Empty threshold defaults to LOW.
	if !policy.MeetsSeverityThreshold(model.SeverityLow, "") {
		t.Error("MeetsSeverityThreshold(LOW, \"\") = false, want true")
	}
	if !policy.MeetsSeverityThreshold(model.SeverityMedium, "   ") {
		t.Error("MeetsSeverityThreshold(MEDIUM, \"   \") = false, want true")
	}

	// Invalid non-empty threshold fails closed.
	if !policy.MeetsSeverityThreshold(model.SeverityLow, "INVALID") {
		t.Error("MeetsSeverityThreshold(LOW, INVALID) = false, want fail-closed true")
	}
}

func TestSeverityRank_FailClosedUnknownOrEmpty(t *testing.T) {
	t.Parallel()

	if got := policy.SeverityRank(model.SeverityLow); got != 1 {
		t.Errorf("SeverityRank(LOW) = %d, want 1", got)
	}
	if got := policy.SeverityRank(model.SeverityMedium); got != 2 {
		t.Errorf("SeverityRank(MEDIUM) = %d, want 2", got)
	}
	if got := policy.SeverityRank(model.SeverityHigh); got != 3 {
		t.Errorf("SeverityRank(HIGH) = %d, want 3", got)
	}
	if got := policy.SeverityRank(model.SeverityCritical); got != 4 {
		t.Errorf("SeverityRank(CRITICAL) = %d, want 4", got)
	}

	for _, unknown := range []string{"", "   ", "ERROR", "CRITCAL", "WARN", "INFO"} {
		if got := policy.SeverityRank(unknown); got != 4 {
			t.Errorf("SeverityRank(%q) = %d, want 4 (fail-closed CRITICAL)", unknown, got)
		}
		if !policy.MeetsSeverityThreshold(unknown, model.SeverityCritical) {
			t.Errorf("MeetsSeverityThreshold(%q, CRITICAL) = false, want fail-closed true", unknown)
		}
	}
}

func TestParseExceptionsBytes_YAMLAndJSON_ExactGlobAndForEachBrackets(t *testing.T) {
	t.Parallel()

	yamlInput := `exceptions:
  - rule_id: AWS-S3-ENCRYPT-001
    resource_address: aws_s3_bucket.logs
    reason: Legacy bucket pending migration
    expires: 2027-06-30
  - rule_id: AWS-S3-ENCRYPT-001
    resource_address: module.legacy.*
    expires: "2027-06-30"
  - rule_id: AWS-S3-ENCRYPT-001
    resource_address: 'module.storage["us-east-1.prod"].aws_s3_bucket.logs[0]'
  - rule_id: AWS-S3-ENCRYPT-001
    resource_address: 'module.indexed[*].aws_s3_bucket.logs[*]'
    repo: payments-aws
`

	jsonInput := `{
  "exceptions": [
    {
      "rule_id": "AWS-S3-ENCRYPT-001",
      "resource_address": "aws_s3_bucket.logs",
      "reason": "Legacy bucket pending migration",
      "expires": "2027-06-30"
    },
    {
      "rule_id": "AWS-S3-ENCRYPT-001",
      "resource_address": "module.legacy.*",
      "expires": "2027-06-30"
    },
    {
      "rule_id": "AWS-S3-ENCRYPT-001",
      "resource_address": "module.storage[\"us-east-1.prod\"].aws_s3_bucket.logs[0]"
    },
    {
      "rule_id": "AWS-S3-ENCRYPT-001",
      "resource_address": "module.indexed[*].aws_s3_bucket.logs[*]",
      "repo": "payments-aws"
    }
  ]
}`

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name       string
		data       []byte
		formatHint string
	}{
		{name: "YAML", data: []byte(yamlInput), formatHint: "waivers.yaml"},
		{name: "JSON", data: []byte(jsonInput), formatHint: "waivers.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set, err := policy.ParseExceptionsBytes(tc.data, tc.formatHint)
			if err != nil {
				t.Fatalf("ParseExceptionsBytes(%s) failed: %v", tc.formatHint, err)
			}

			rules := set.Rules()
			if len(rules) != 4 {
				t.Fatalf("expected 4 rules, got %d", len(rules))
			}
			// Defensive copy check.
			rules[0].RuleID = "MUTATED"
			if set.Rules()[0].RuleID != "AWS-S3-ENCRYPT-001" {
				t.Error("Rules() leaked internal slice mutation")
			}

			assertMatch := func(repo, ruleID, addr string, wantMatch bool) {
				t.Helper()
				got := set.MatchViolation(repo, model.PolicyViolation{
					RuleID:          ruleID,
					Severity:        model.SeverityHigh,
					ResourceAddress: addr,
				}, now)
				if wantMatch && got == nil {
					t.Errorf("expected match for repo=%q rule=%q addr=%q, got nil", repo, ruleID, addr)
				}
				if !wantMatch && got != nil {
					t.Errorf("expected no match for repo=%q rule=%q addr=%q, got %+v", repo, ruleID, addr, got)
				}
			}

			// Exact match.
			assertMatch("any-repo", "AWS-S3-ENCRYPT-001", "aws_s3_bucket.logs", true)
			assertMatch("any-repo", "OTHER-RULE", "aws_s3_bucket.logs", false)

			// Prefix glob.
			assertMatch("any-repo", "AWS-S3-ENCRYPT-001", "module.legacy.aws_s3_bucket.a", true)
			assertMatch("any-repo", "AWS-S3-ENCRYPT-001", "module.legacy.sub.aws_s3_bucket.b", true)

			// Exact for_each + count bracket literal matching (must NOT treat [0] as char class).
			assertMatch("any-repo", "AWS-S3-ENCRYPT-001", `module.storage["us-east-1.prod"].aws_s3_bucket.logs[0]`, true)
			assertMatch("any-repo", "AWS-S3-ENCRYPT-001", `module.storage["us-east-1.prod"].aws_s3_bucket.logs0`, false)
			assertMatch("any-repo", "AWS-S3-ENCRYPT-001", `module.storage["us-east-1.prod"].aws_s3_bucket.logs[1]`, false)

			// Wildcard inside brackets + repo scoping.
			assertMatch("payments-aws", "AWS-S3-ENCRYPT-001", `module.indexed["us-east-1"].aws_s3_bucket.logs[0]`, true)
			assertMatch("payments-aws", "AWS-S3-ENCRYPT-001", `module.indexed["eu-west-1"].aws_s3_bucket.logs[2]`, true)
			assertMatch("other-repo", "AWS-S3-ENCRYPT-001", `module.indexed["us-east-1"].aws_s3_bucket.logs[0]`, false)
		})
	}
}

func TestMatchViolation_UTCExpirationBoundaryAndPrecedence(t *testing.T) {
	t.Parallel()

	yamlDoc := `exceptions:
  - rule_id: AWS-S3-ENCRYPT-001
    resource_address: aws_s3_bucket.*
    reason: Broad expired waiver
    expires: "2026-12-10"
  - rule_id: AWS-S3-ENCRYPT-001
    resource_address: aws_s3_bucket.specific
    reason: Specific active waiver
    expires: "2026-12-12"
  - rule_id: NO-REASON-EXPIRES
    resource_address: aws_s3_bucket.noreason
    expires: "2026-12-12"
  - rule_id: NO-EXPIRES-WITH-REASON
    resource_address: aws_s3_bucket.perm_reason
    reason: Permanent exception
  - rule_id: NO-EXPIRES-NO-REASON
    resource_address: aws_s3_bucket.perm_plain
`

	set, err := policy.ParseExceptionsBytes([]byte(yamlDoc), "waivers.yaml")
	if err != nil {
		t.Fatalf("ParseExceptionsBytes failed: %v", err)
	}

	// Nil ExceptionSet safety.
	var nilSet *policy.ExceptionSet
	if got := nilSet.MatchViolation("repo", model.PolicyViolation{RuleID: "R", ResourceAddress: "A"}, time.Now()); got != nil {
		t.Errorf("nil ExceptionSet.MatchViolation = %+v, want nil", got)
	}

	// 1. Boundary: 2026-12-12T23:59:59Z is still active on expires: 2026-12-12.
	beforeMidnight := time.Date(2026, 12, 12, 23, 59, 59, 0, time.UTC)
	specificV := model.PolicyViolation{
		RuleID:          "AWS-S3-ENCRYPT-001",
		Severity:        model.SeverityHigh,
		ResourceAddress: "aws_s3_bucket.specific",
	}
	wActive := set.MatchViolation("repo", specificV, beforeMidnight)
	if wActive == nil || wActive.Status != model.WaiverStatusActive {
		t.Fatalf("at 23:59:59Z expected active waiver (precedence over earlier expired broad waiver), got %+v", wActive)
	}
	if wActive.Note != "Waived until 2026-12-12: Specific active waiver" {
		t.Errorf("unexpected active Note: %q", wActive.Note)
	}

	// Non-UTC timezone whose UTC instant is still 2026-12-12T23:00:00Z must be active.
	plus2 := time.FixedZone("UTC+2", 2*3600)
	stillSameUTC := time.Date(2026, 12, 13, 1, 0, 0, 0, plus2)
	if w := set.MatchViolation("repo", specificV, stillSameUTC); w == nil || w.Status != model.WaiverStatusActive {
		t.Errorf("expected active waiver for 2026-12-13T01:00:00+02:00 (23:00Z), got %+v", w)
	}

	// 2. Boundary: 2026-12-13T00:00:00Z is expired for expires: 2026-12-12.
	afterMidnight := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	wExpired := set.MatchViolation("repo", specificV, afterMidnight)
	if wExpired == nil || wExpired.Status != model.WaiverStatusExpired {
		t.Fatalf("at 00:00:00Z next day expected expired waiver, got %+v", wExpired)
	}
	if !strings.Contains(wExpired.Note, "2026-12-10") && !strings.Contains(wExpired.Note, "2026-12-12") {
		t.Errorf("expected expired Note to contain expiry date, got %q", wExpired.Note)
	}

	// Check Note format contract on no-reason / no-expires variants.
	wNoReasonExp := set.MatchViolation("repo", model.PolicyViolation{
		RuleID:          "NO-REASON-EXPIRES",
		ResourceAddress: "aws_s3_bucket.noreason",
	}, afterMidnight)
	if wNoReasonExp == nil || wNoReasonExp.Note != "Expired waiver (expired 2026-12-12)" {
		t.Errorf("unexpected expired no-reason Note: %+v", wNoReasonExp)
	}

	wNoReasonActive := set.MatchViolation("repo", model.PolicyViolation{
		RuleID:          "NO-REASON-EXPIRES",
		ResourceAddress: "aws_s3_bucket.noreason",
	}, beforeMidnight)
	if wNoReasonActive == nil || wNoReasonActive.Note != "Waived until 2026-12-12" {
		t.Errorf("unexpected active no-reason Note: %+v", wNoReasonActive)
	}

	wPermReason := set.MatchViolation("repo", model.PolicyViolation{
		RuleID:          "NO-EXPIRES-WITH-REASON",
		ResourceAddress: "aws_s3_bucket.perm_reason",
	}, afterMidnight)
	if wPermReason == nil || wPermReason.Note != "Waived: Permanent exception" {
		t.Errorf("unexpected permanent reason Note: %+v", wPermReason)
	}

	wPermPlain := set.MatchViolation("repo", model.PolicyViolation{
		RuleID:          "NO-EXPIRES-NO-REASON",
		ResourceAddress: "aws_s3_bucket.perm_plain",
	}, afterMidnight)
	if wPermPlain == nil || wPermPlain.Note != "Waived by policy exception" {
		t.Errorf("unexpected permanent plain Note: %+v", wPermPlain)
	}

	// 3. ApplyEvalGovernance idempotency & FailOnSeverity omission for LOW.
	raw := &model.EvalResult{
		SnapshotID: "snap-1",
		RepoName:   "repo",
		Violations: []model.PolicyViolation{specificV},
	}
	gov1, err := policy.ApplyEvalGovernance(raw, model.SeverityLow, set, beforeMidnight)
	if err != nil {
		t.Fatalf("ApplyEvalGovernance #1 failed: %v", err)
	}
	if !gov1.Passed || len(gov1.Violations) != 0 || len(gov1.WaivedViolations) != 1 {
		t.Fatalf("unexpected governed result #1: %+v", gov1)
	}
	if gov1.FailOnSeverity != "" {
		t.Errorf("expected empty FailOnSeverity for default LOW, got %q", gov1.FailOnSeverity)
	}
	gov2, err := policy.ApplyEvalGovernance(gov1, model.SeverityLow, set, beforeMidnight)
	if err != nil {
		t.Fatalf("ApplyEvalGovernance #2 failed: %v", err)
	}
	if !gov2.Passed || len(gov2.Violations) != 0 || len(gov2.WaivedViolations) != 1 {
		t.Fatalf("ApplyEvalGovernance is not idempotent: %+v", gov2)
	}
}

func TestLoadExceptionsFile_SecurityAndStrictValidation(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	writeFile := func(name string, content []byte) string {
		t.Helper()
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		return p
	}

	errorCases := []struct {
		name string
		file string
	}{
		{
			name: "UnknownFieldYAML",
			file: writeFile("unknown.yaml", []byte("exceptions:\n  - rule_id: R1\n    resource_address: aws_s3_bucket.a\n    expire: \"2027-01-01\"\n")),
		},
		{
			name: "UnknownFieldJSON",
			file: writeFile("unknown.json", []byte(`{"exceptions":[{"rule_id":"R1","resource_address":"aws_s3_bucket.a","expire":"2027-01-01"}]}`)),
		},
		{
			name: "MissingRuleID",
			file: writeFile("missing_rule.yaml", []byte("exceptions:\n  - resource_address: aws_s3_bucket.a\n")),
		},
		{
			name: "MissingResourceAddress",
			file: writeFile("missing_addr.yaml", []byte("exceptions:\n  - rule_id: R1\n")),
		},
		{
			name: "InvalidCalendarDate",
			file: writeFile("bad_feb30.yaml", []byte("exceptions:\n  - rule_id: R1\n    resource_address: aws_s3_bucket.a\n    expires: \"2026-02-30\"\n")),
		},
		{
			name: "InvalidDateText",
			file: writeFile("bad_text.yaml", []byte("exceptions:\n  - rule_id: R1\n    resource_address: aws_s3_bucket.a\n    expires: \"not-a-date\"\n")),
		},
		{
			name: "InvalidDateSlashes",
			file: writeFile("bad_slashes.yaml", []byte("exceptions:\n  - rule_id: R1\n    resource_address: aws_s3_bucket.a\n    expires: \"2026/01/01\"\n")),
		},
		{
			name: "UnclosedBracket",
			file: writeFile("unclosed_bracket.yaml", []byte("exceptions:\n  - rule_id: R1\n    resource_address: 'aws_s3_bucket.a[0'\n")),
		},
		{
			name: "NestedBracket",
			file: writeFile("nested_bracket.yaml", []byte("exceptions:\n  - rule_id: R1\n    resource_address: 'aws_s3_bucket.a[[0]]'\n")),
		},
		{
			name: "UnclosedBrace",
			file: writeFile("unclosed_brace.yaml", []byte("exceptions:\n  - rule_id: R1\n    resource_address: 'aws_s3_bucket.{a,b'\n")),
		},
		{
			name: "EmptyObjectYAML",
			file: writeFile("empty_obj.yaml", []byte("{}\n")),
		},
		{
			name: "ZeroByteFile",
			file: writeFile("zero.yaml", nil),
		},
		{
			name: "MultiDocumentYAML",
			file: writeFile("multidoc.yaml", []byte("exceptions: []\n---\nexceptions: []\n")),
		},
	}

	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := policy.LoadExceptionsFile(tc.file); err == nil {
				t.Errorf("LoadExceptionsFile(%s) expected error, got nil", tc.name)
			}
		})
	}

	// Directory path rejected.
	t.Run("DirectoryPath", func(t *testing.T) {
		if _, err := policy.LoadExceptionsFile(tmpDir); err == nil {
			t.Error("expected error for directory path, got nil")
		}
	})

	// Oversized (> 2 MiB) file rejected.
	t.Run("OversizedFile", func(t *testing.T) {
		big := make([]byte, (2<<20)+1024)
		copy(big, "exceptions:\n  - rule_id: R1\n    resource_address: aws_s3_bucket.a\n    reason: ")
		for i := len("exceptions:\n  - rule_id: R1\n    resource_address: aws_s3_bucket.a\n    reason: "); i < len(big); i++ {
			big[i] = 'a'
		}
		bigPath := writeFile("oversized.yaml", big)
		if _, err := policy.LoadExceptionsFile(bigPath); err == nil {
			t.Error("expected error for >2 MiB exceptions file, got nil")
		}
	})

	// Symlink rejected (skip if OS/privilege disallows symlink creation).
	t.Run("SymlinkRejected", func(t *testing.T) {
		target := writeFile("valid_target.yaml", []byte("exceptions: []\n"))
		link := filepath.Join(tmpDir, "link.yaml")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("os.Symlink not permitted in environment: %v", err)
		}
		if _, err := policy.LoadExceptionsFile(link); err == nil {
			t.Error("expected error for symlinked exceptions file, got nil")
		} else if !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("expected symlink error message, got: %v", err)
		}
	})

	// Explicit empty exceptions: [] succeeds with 0 rules.
	t.Run("ExplicitEmptyListSucceeds", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			data []byte
		}{
			{name: "empty.yaml", data: []byte("exceptions: []\n")},
			{name: "empty.json", data: []byte(`{"exceptions":[]}`)},
		} {
			p := writeFile(tc.name, tc.data)
			set, err := policy.LoadExceptionsFile(p)
			if err != nil {
				t.Fatalf("LoadExceptionsFile(%s) unexpected error: %v", tc.name, err)
			}
			if len(set.Rules()) != 0 {
				t.Errorf("expected 0 rules, got %d", len(set.Rules()))
			}
		}
	})

	// Also verify ParseExceptionsBytes rejects trailing JSON document.
	if _, err := policy.ParseExceptionsBytes(bytes.Join([][]byte{[]byte(`{"exceptions":[]}`), []byte(`{"exceptions":[]}`)}, []byte("\n")), "waivers.json"); err == nil {
		t.Error("expected error for trailing JSON object, got nil")
	}
}

func TestParseExceptionsBytes_RejectsBraceAlternationDoS(t *testing.T) {
	t.Parallel()

	repeatedAlt := strings.Repeat("{a,aa}", 35) + "?"
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "BraceAlternationInResourceAddress",
			yaml: "exceptions:\n  - rule_id: R1\n    resource_address: 'aws_s3_bucket.{a,b}'\n",
		},
		{
			name: "RepeatedBraceAlternationReDoSInResourceAddress",
			yaml: "exceptions:\n  - rule_id: R1\n    resource_address: '" + repeatedAlt + "'\n",
		},
		{
			name: "BraceAlternationInRepo",
			yaml: "exceptions:\n  - rule_id: R1\n    resource_address: aws_s3_bucket.logs\n    repo: 'payments-{aws,gcp}'\n",
		},
		{
			name: "RepeatedBraceAlternationReDoSInRepo",
			yaml: "exceptions:\n  - rule_id: R1\n    resource_address: aws_s3_bucket.logs\n    repo: '" + repeatedAlt + "'\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := policy.ParseExceptionsBytes([]byte(tc.yaml), "waivers.yaml"); err == nil {
				t.Errorf("%s: expected error rejecting brace alternation, got nil", tc.name)
			}
		})
	}
}

func TestExceptionSet_RuleIDIndexLookupAndDeclarationOrderPrecedence(t *testing.T) {
	t.Parallel()

	// Zero-value ExceptionSet must not panic and must return nil.
	var zeroSet policy.ExceptionSet
	if got := zeroSet.MatchViolation("repo", model.PolicyViolation{
		RuleID:          "RULE-A",
		ResourceAddress: "aws_s3_bucket.a",
	}, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)); got != nil {
		t.Fatalf("zero-value ExceptionSet.MatchViolation = %+v, want nil", got)
	}
	if _, err := policy.ApplyEvalGovernance(&model.EvalResult{
		SnapshotID: "snap-zero",
		RepoName:   "repo",
		Violations: []model.PolicyViolation{{RuleID: "RULE-A", Severity: model.SeverityHigh, ResourceAddress: "aws_s3_bucket.a"}},
	}, model.SeverityHigh, &zeroSet, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("ApplyEvalGovernance with zero-value ExceptionSet failed: %v", err)
	}

	yamlDoc := `exceptions:
  - rule_id: RULE-OTHER
    resource_address: aws_s3_bucket.*
    reason: Other rule active waiver
    expires: "2027-06-30"
  - rule_id: RULE-A
    resource_address: aws_s3_bucket.*
    reason: First expired broad waiver
    expires: "2026-12-01"
  - rule_id: RULE-A
    resource_address: aws_s3_bucket.target
    reason: Second expired specific waiver
    expires: "2026-12-05"
  - rule_id: RULE-A
    resource_address: aws_s3_bucket.target
    reason: First active specific waiver
    expires: "2026-12-20"
  - rule_id: RULE-A
    resource_address: aws_s3_bucket.*
    reason: Second active broad waiver
    expires: "2027-06-30"
`
	set, err := policy.ParseExceptionsBytes([]byte(yamlDoc), "waivers.yaml")
	if err != nil {
		t.Fatalf("ParseExceptionsBytes failed: %v", err)
	}

	// Verify Rules() preserves original declaration order across all rule IDs.
	rules := set.Rules()
	if len(rules) != 5 {
		t.Fatalf("expected 5 rules, got %d", len(rules))
	}
	wantReasons := []string{
		"Other rule active waiver",
		"First expired broad waiver",
		"Second expired specific waiver",
		"First active specific waiver",
		"Second active broad waiver",
	}
	for i, want := range wantReasons {
		if rules[i].Reason != want {
			t.Errorf("Rules()[%d].Reason = %q, want %q", i, rules[i].Reason, want)
		}
	}

	// Unindexed rule ID must return nil.
	nowMid := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	if got := set.MatchViolation("repo", model.PolicyViolation{
		RuleID:          "RULE-UNKNOWN",
		ResourceAddress: "aws_s3_bucket.target",
	}, nowMid); got != nil {
		t.Errorf("expected nil for unindexed rule ID, got %+v", got)
	}

	// Active rule wins over earlier expired rules, and first active rule in declaration order wins over later active rule.
	vTarget := model.PolicyViolation{
		RuleID:          "RULE-A",
		Severity:        model.SeverityHigh,
		ResourceAddress: "aws_s3_bucket.target",
	}
	gotActive := set.MatchViolation("repo", vTarget, nowMid)
	if gotActive == nil || gotActive.Status != model.WaiverStatusActive || gotActive.Reason != "First active specific waiver" {
		t.Fatalf("expected first active specific waiver, got %+v", gotActive)
	}

	// After all RULE-A waivers expire, the first expired rule in declaration order wins.
	nowLate := time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	gotExpired := set.MatchViolation("repo", vTarget, nowLate)
	if gotExpired == nil || gotExpired.Status != model.WaiverStatusExpired || gotExpired.Reason != "First expired broad waiver" {
		t.Fatalf("expected first expired broad waiver, got %+v", gotExpired)
	}

	// ApplyEvalGovernance should hoist thresholdRank and todayUTC consistently across multiple violations.
	evalRes, err := policy.ApplyEvalGovernance(&model.EvalResult{
		SnapshotID: "snap-multi",
		RepoName:   "repo",
		Violations: []model.PolicyViolation{
			vTarget,
			{RuleID: "RULE-UNKNOWN", Severity: model.SeverityLow, ResourceAddress: "aws_s3_bucket.low"},
			{RuleID: "RULE-UNKNOWN", Severity: "UNRECOGNIZED", ResourceAddress: "aws_s3_bucket.unknown_sev"},
		},
	}, model.SeverityHigh, set, nowMid)
	if err != nil {
		t.Fatalf("ApplyEvalGovernance failed: %v", err)
	}
	if evalRes.Passed {
		t.Error("expected Passed=false because unrecognized severity fails closed at CRITICAL >= HIGH")
	}
	if evalRes.FailOnSeverity != model.SeverityHigh {
		t.Errorf("expected FailOnSeverity=HIGH, got %q", evalRes.FailOnSeverity)
	}
	if len(evalRes.WaivedViolations) != 1 || evalRes.WaivedViolations[0].Waiver.Reason != "First active specific waiver" {
		t.Errorf("unexpected WaivedViolations: %+v", evalRes.WaivedViolations)
	}
	if len(evalRes.Violations) != 2 {
		t.Errorf("expected 2 unwaived violations, got %d", len(evalRes.Violations))
	}
}

func BenchmarkApplyEvalGovernance(b *testing.B) {
	ruleCounts := []int{1000, 10000}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	for _, numRules := range ruleCounts {
		b.Run(fmt.Sprintf("%d_rules", numRules), func(b *testing.B) {
			var buf strings.Builder
			buf.WriteString(`{"exceptions":[`)
			for i := range numRules {
				if i > 0 {
					buf.WriteByte(',')
				}
				ruleID := fmt.Sprintf("RULE-%04d", i%500)
				expires := "2027-06-30"
				if i%10 == 0 {
					expires = "2026-01-01"
				}
				fmt.Fprintf(&buf, `{"rule_id":%q,"resource_address":%q,"expires":%q}`,
					ruleID, fmt.Sprintf("aws_s3_bucket.waived_%d", i/500), expires)
			}
			buf.WriteString(`]}`)

			excSet, err := policy.ParseExceptionsBytes([]byte(buf.String()), "bench.json")
			if err != nil {
				b.Fatalf("ParseExceptionsBytes(%d) failed: %v", numRules, err)
			}

			violations := make([]model.PolicyViolation, 50)
			for i := range violations {
				ruleID := fmt.Sprintf("RULE-%04d", i%5)
				addr := fmt.Sprintf("aws_s3_bucket.res_%d", i)
				if i%5 == 0 {
					addr = "aws_s3_bucket.waived_1"
				}
				violations[i] = model.PolicyViolation{
					RuleID:          ruleID,
					Severity:        model.SeverityHigh,
					Message:         "violation",
					ResourceAddress: addr,
					ResourceType:    "aws_s3_bucket",
					ResourceName:    fmt.Sprintf("res_%d", i),
				}
			}
			res := &model.EvalResult{
				SnapshotID:     "snap-bench",
				RepoName:       "payments-aws",
				TotalResources: len(violations),
				Violations:     violations,
			}

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				out, err := policy.ApplyEvalGovernance(res, model.SeverityHigh, excSet, now)
				if err != nil {
					b.Fatalf("ApplyEvalGovernance failed: %v", err)
				}
				if out == nil {
					b.Fatal("expected non-nil EvalResult")
				}
			}
		})
	}
}

func TestApplyEvalGovernance_WarningsAndFailOnWarn(t *testing.T) {
	t.Parallel()

	excYAML := `
exceptions:
  - rule_id: "WARN-001"
    resource_address: "aws_s3_bucket.waived_warn"
    reason: "Approved advisory exception"
    expires: "2027-01-01"
  - rule_id: "WARN-002"
    resource_address: "aws_s3_bucket.expired_warn"
    reason: "Old advisory exception"
    expires: "2026-01-01"
`
	excSet, err := policy.ParseExceptionsBytes([]byte(excYAML), "waivers.yaml")
	if err != nil {
		t.Fatalf("ParseExceptions failed: %v", err)
	}
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

	baseRes := &model.EvalResult{
		SnapshotID:     "snap-1",
		RepoName:       "platform-aws",
		TotalResources: 2,
		Violations:     []model.PolicyViolation{},
		Warnings: []model.PolicyViolation{
			{
				RuleID:          "WARN-001",
				Severity:        model.SeverityLow,
				Message:         "Waived warning",
				ResourceAddress: "aws_s3_bucket.waived_warn",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "waived_warn",
			},
			{
				RuleID:          "WARN-002",
				Severity:        model.SeverityMedium,
				Message:         "Expired warning",
				ResourceAddress: "aws_s3_bucket.expired_warn",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "expired_warn",
			},
		},
	}

	// Default ApplyEvalGovernance keeps Passed=true when only warnings fire.
	outDefault, err := policy.ApplyEvalGovernance(baseRes, "", excSet, now)
	if err != nil {
		t.Fatalf("ApplyEvalGovernance failed: %v", err)
	}
	if !outDefault.Passed {
		t.Errorf("expected Passed=true by default on warnings, got false")
	}
	if len(outDefault.WaivedWarnings) != 1 || outDefault.WaivedWarnings[0].RuleID != "WARN-001" {
		t.Errorf("expected 1 waived warning (WARN-001), got %+v", outDefault.WaivedWarnings)
	}
	if len(outDefault.Warnings) != 1 || outDefault.Warnings[0].RuleID != "WARN-002" {
		t.Errorf("expected 1 unwaived warning (WARN-002), got %+v", outDefault.Warnings)
	}
	if outDefault.Warnings[0].Waiver == nil || outDefault.Warnings[0].Waiver.Status != model.WaiverStatusExpired {
		t.Errorf("expected expired waiver metadata on WARN-002, got %+v", outDefault.Warnings[0].Waiver)
	}

	// ApplyEvalGovernanceWithOptions with failOnWarn=true fails on unwaived warning.
	outFailWarn, err := policy.ApplyEvalGovernanceWithOptions(baseRes, model.SeverityCritical, true, excSet, now)
	if err != nil {
		t.Fatalf("ApplyEvalGovernanceWithOptions(failOnWarn=true) failed: %v", err)
	}
	if outFailWarn.Passed {
		t.Errorf("expected Passed=false when failOnWarn=true and unwaived warning exists")
	}
	if !outFailWarn.FailOnWarn {
		t.Errorf("expected FailOnWarn=true")
	}

	// Idempotency: re-applying governance preserves state and does not duplicate WaivedWarnings.
	outIdempotent, err := policy.ApplyEvalGovernance(outFailWarn, model.SeverityCritical, excSet, now)
	if err != nil {
		t.Fatalf("re-applying ApplyEvalGovernance failed: %v", err)
	}
	if outIdempotent.Passed || !outIdempotent.FailOnWarn || len(outIdempotent.Warnings) != 1 || len(outIdempotent.WaivedWarnings) != 1 {
		t.Errorf("expected idempotent result, got %+v", outIdempotent)
	}
}
