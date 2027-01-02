package policy_test

import (
	"strings"
	"testing"

	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/policy"
)

func TestRuleFilter_MatchAndPrecedence(t *testing.T) {
	t.Parallel()

	t.Run("NilAndEmptyPassthrough", func(t *testing.T) {
		t.Parallel()
		var nilFilter *policy.RuleFilter
		if !nilFilter.IsEmpty() {
			t.Error("expected nil RuleFilter.IsEmpty() == true")
		}
		if !nilFilter.Match("aws-s3-versioning") {
			t.Error("expected nil RuleFilter.Match to return true")
		}

		emptyFilter, err := policy.NewRuleFilter(nil, nil)
		if err != nil {
			t.Fatalf("NewRuleFilter(nil, nil) unexpected error: %v", err)
		}
		if !emptyFilter.IsEmpty() {
			t.Error("expected empty RuleFilter.IsEmpty() == true")
		}
		if !emptyFilter.Match("aws-s3-versioning") {
			t.Error("expected empty RuleFilter.Match to return true")
		}
	})

	t.Run("IncludeOnly_ExactAndWildcard", func(t *testing.T) {
		t.Parallel()
		f, err := policy.NewRuleFilter([]string{"aws-s3-pab-*", "gcp-kms-rotation"}, nil)
		if err != nil {
			t.Fatalf("NewRuleFilter failed: %v", err)
		}
		if !f.Match("aws-s3-pab-acls") {
			t.Error("expected aws-s3-pab-acls to match")
		}
		if !f.Match("aws-s3-pab-restrict") {
			t.Error("expected aws-s3-pab-restrict to match")
		}
		if !f.Match("gcp-kms-rotation") {
			t.Error("expected gcp-kms-rotation to match")
		}
		if f.Match("aws-s3-versioning") {
			t.Error("expected aws-s3-versioning NOT to match")
		}
		if f.Match("aws-rds-encrypt") {
			t.Error("expected aws-rds-encrypt NOT to match")
		}
	})

	t.Run("ExcludeOnly_CommaSeparated", func(t *testing.T) {
		t.Parallel()
		f, err := policy.NewRuleFilter(nil, []string{"aws-s3-versioning, gcp-kms-*"})
		if err != nil {
			t.Fatalf("NewRuleFilter failed: %v", err)
		}
		if f.Match("aws-s3-versioning") {
			t.Error("expected aws-s3-versioning to be excluded")
		}
		if f.Match("gcp-kms-rotation") {
			t.Error("expected gcp-kms-rotation to be excluded")
		}
		if !f.Match("aws-s3-pab-acls") {
			t.Error("expected aws-s3-pab-acls to be retained")
		}
		if !f.Match("azure-storage-https") {
			t.Error("expected azure-storage-https to be retained")
		}
	})

	t.Run("IncludeAndExcludePrecedence", func(t *testing.T) {
		t.Parallel()
		f, err := policy.NewRuleFilter([]string{"aws-s3-*"}, []string{"aws-s3-versioning"})
		if err != nil {
			t.Fatalf("NewRuleFilter failed: %v", err)
		}
		if !f.Match("aws-s3-pab-acls") {
			t.Error("expected aws-s3-pab-acls to be kept")
		}
		if !f.Match("aws-s3-sse-kms") {
			t.Error("expected aws-s3-sse-kms to be kept")
		}
		if f.Match("aws-s3-versioning") {
			t.Error("expected aws-s3-versioning to be excluded by --skip-rule precedence")
		}
		if f.Match("aws-rds-encrypt") {
			t.Error("expected aws-rds-encrypt to be excluded by --rule narrowing")
		}
	})

	t.Run("FilterViolations", func(t *testing.T) {
		t.Parallel()
		f, err := policy.NewRuleFilter([]string{"aws-s3-*"}, []string{"aws-s3-versioning"})
		if err != nil {
			t.Fatalf("NewRuleFilter failed: %v", err)
		}
		in := []model.PolicyViolation{
			{RuleID: "aws-s3-pab-acls", ResourceAddress: "aws_s3_bucket_public_access_block.a"},
			{RuleID: "aws-s3-versioning", ResourceAddress: "aws_s3_bucket_versioning.a"},
			{RuleID: "aws-rds-encrypt", ResourceAddress: "aws_db_instance.a"},
			{RuleID: "aws-s3-sse-kms", ResourceAddress: "aws_s3_bucket_server_side_encryption_configuration.a"},
		}
		got := f.FilterViolations(in)
		if len(got) != 2 {
			t.Fatalf("expected 2 filtered violations, got %d: %+v", len(got), got)
		}
		if got[0].RuleID != "aws-s3-pab-acls" || got[1].RuleID != "aws-s3-sse-kms" {
			t.Errorf("unexpected filtered violations: %+v", got)
		}
	})
}

func TestRuleFilter_ValidationErrors(t *testing.T) {
	t.Parallel()

	tooLong := strings.Repeat("a", 513)
	tooManyWildcards := strings.Repeat("a*", 17)

	cases := []struct {
		name    string
		include []string
		exclude []string
	}{
		{name: "EmptyIncludeString", include: []string{""}},
		{name: "WhitespaceInclude", include: []string{"   "}},
		{name: "TrailingCommaInclude", include: []string{"aws-s3-*,"}},
		{name: "LeadingCommaExclude", exclude: []string{",aws-s3-versioning"}},
		{name: "EmptyExcludeString", exclude: []string{""}},
		{name: "UnclosedBracketInclude", include: []string{"aws-[s3"}},
		{name: "UnmatchedCloseBracketExclude", exclude: []string{"aws-s3]"}},
		{name: "NestedBracketsInclude", include: []string{"aws-[[s3]]"}},
		{name: "BraceAlternationInclude", include: []string{"aws-{s3,rds}-*"}},
		{name: "TrailingBackslashExclude", exclude: []string{`aws-s3\`}},
		{name: "ExceedsMaxLengthInclude", include: []string{tooLong}},
		{name: "ExceedsMaxWildcardsExclude", exclude: []string{tooManyWildcards}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := policy.NewRuleFilter(tc.include, tc.exclude); err == nil {
				t.Errorf("NewRuleFilter(%v, %v) expected error, got nil", tc.include, tc.exclude)
			}
		})
	}

	t.Run("ExceedsMaxPatternCount", func(t *testing.T) {
		t.Parallel()
		include := make([]string, 5001)
		exclude := make([]string, 5000)
		for i := range include {
			include[i] = "aws-s3-*"
		}
		for i := range exclude {
			exclude[i] = "gcp-kms-*"
		}
		if _, err := policy.NewRuleFilter(include, exclude); err == nil {
			t.Fatal("NewRuleFilter exceeding max pattern count expected error, got nil")
		} else if !strings.Contains(err.Error(), "exceeding maximum of 10000") {
			t.Errorf("unexpected error message: %v", err)
		}
	})
}
