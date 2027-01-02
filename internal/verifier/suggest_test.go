package verifier

import (
	"testing"

	"github.com/justr00t/tf-sim/internal/model"
)

func TestLevenshteinDistance(t *testing.T) {
	t.Parallel()

	cases := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"abc", "", 3},
		{"", "abc", 3},
		{"same", "same", 0},
		{"kitten", "sitting", 3},
		{"https_only_enabled", "https_traffic_only_enabled", 8},
		{"café", "cafe", 1},
	}

	for _, tc := range cases {
		if got := levenshteinDistance(tc.a, tc.b); got != tc.want {
			t.Errorf("levenshteinDistance(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestClosestSchemaMatch(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		target     string
		candidates []string
		want       string
	}{
		{
			name:       "empty_target",
			target:     "",
			candidates: []string{"a", "b"},
			want:       "",
		},
		{
			name:       "empty_candidates",
			target:     "https_only_enabled",
			candidates: nil,
			want:       "",
		},
		{
			name:       "ignores_empty_candidate_strings",
			target:     "a",
			candidates: []string{""},
			want:       "",
		},
		{
			name:       "azure_https_typo",
			target:     "https_only_enabled",
			candidates: []string{"account_tier", "https_traffic_only_enabled", "location"},
			want:       "https_traffic_only_enabled",
		},
		{
			name:       "exact_threshold_boundary_40_percent_included",
			target:     "abcde",
			candidates: []string{"abcxy"}, // dist=2, maxLen=5 => 2*5 == 5*2
			want:       "abcxy",
		},
		{
			name:       "above_threshold_excluded",
			target:     "abcde",
			candidates: []string{"abxyz"}, // dist=3, maxLen=5 => 3*5 > 5*2
			want:       "",
		},
		{
			name:       "lexicographical_tie_break",
			target:     "mode_x",
			candidates: []string{"mode_c", "mode_b", "mode_a"},
			want:       "mode_a",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := closestSchemaMatch(tc.target, tc.candidates); got != tc.want {
				t.Errorf("closestSchemaMatch(%q, %v) = %q, want %q", tc.target, tc.candidates, got, tc.want)
			}
		})
	}
}

func TestFormatUnknownResourceTypeMessage_EmptySchemas(t *testing.T) {
	t.Parallel()

	want := `Unknown resource type "aws_s3_bucket" in provider schema`
	if got := formatUnknownResourceTypeMessage("aws_s3_bucket", model.ProviderSchemaMap{}); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
