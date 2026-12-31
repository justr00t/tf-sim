package verifier_test

import (
	"context"
	"strings"
	"testing"

	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/verifier"
)

func TestVerifyPolicyContents_RejectsDisallowedBuiltins(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		builtin      string
		expectedLine int
		policy       string
	}{
		{
			name:         "http.send",
			builtin:      "http.send",
			expectedLine: 6,
			policy: `package terraform.ssrf_test

import rego.v1

deny contains v if {
	resp := http.send({"method": "GET", "url": "http://127.0.0.1:8080/canary"})
	v := {
		"rule_id": "CANARY-SSRF",
		"severity": "LOW",
		"message": sprintf("status=%d", [resp.status_code]),
		"resource_address": "aws_s3_bucket.example",
	}
}
`,
		},
		{
			name:         "net.lookup_ip_addr",
			builtin:      "net.lookup_ip_addr",
			expectedLine: 6,
			policy: `package terraform.dns_test

import rego.v1

deny contains v if {
	addrs := net.lookup_ip_addr("localhost")
	count(addrs) > 0
	v := {
		"rule_id": "CANARY-DNS",
		"severity": "LOW",
		"message": "dns lookup",
		"resource_address": "aws_s3_bucket.example",
	}
}
`,
		},
		{
			name:         "opa.runtime",
			builtin:      "opa.runtime",
			expectedLine: 6,
			policy: `package terraform.runtime_test

import rego.v1

deny contains v if {
	rt := opa.runtime()
	rt.env != null
	v := {
		"rule_id": "CANARY-RUNTIME",
		"severity": "LOW",
		"message": "runtime accessed",
		"resource_address": "aws_s3_bucket.example",
	}
}
`,
		},
	}

	ctx := context.Background()
	v := verifier.NewVerifier()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			policyPath := "pack://test/" + tc.name + ".rego"
			res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{
				Path:    policyPath,
				Content: []byte(tc.policy),
			}, nil)
			if err != nil {
				t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
			}
			if res == nil {
				t.Fatal("expected non-nil VerificationResult")
			}
			if res.Valid {
				t.Fatalf("expected Valid == false for policy calling %s, got Valid == true", tc.builtin)
			}
			if len(res.Diagnostics) == 0 {
				t.Fatalf("expected at least one ERROR diagnostic for %s, got none", tc.builtin)
			}

			var matched bool
			for _, d := range res.Diagnostics {
				if d.Severity == "ERROR" &&
					d.PolicyFile == policyPath &&
					d.Line == tc.expectedLine &&
					strings.Contains(d.Message, tc.builtin) {
					matched = true
					break
				}
			}
			if !matched {
				t.Errorf("expected ERROR diagnostic on %s:%d mentioning %q, got: %+v", policyPath, tc.expectedLine, tc.builtin, res.Diagnostics)
			}
		})
	}
}

func TestVerifyPolicyContents_AllowsPureNetCIDRBuiltin(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	v := verifier.NewVerifier()

	policy := `package terraform.cidr_test

import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "aws_security_group"
	net.cidr_contains("10.0.0.0/8", rc.change.after.cidr)
	v := {
		"rule_id": "CIDR-CHECK",
		"severity": "MEDIUM",
		"message": "cidr matched",
		"resource_address": rc.address,
	}
}
`
	res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{
		Path:    "pack://test/cidr.rego",
		Content: []byte(policy),
	}, nil)
	if err != nil {
		t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Fatalf("expected pure net.cidr_contains policy to be valid, got Valid=%v, Diagnostics=%+v", res.Valid, res.Diagnostics)
	}
}
