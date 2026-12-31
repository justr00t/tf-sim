package engine_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/justr00t/tf-sim/internal/engine"
	"github.com/justr00t/tf-sim/internal/model"
)

func TestSafeCapabilities_ExcludesUnsafeAndRetainsPureBuiltins(t *testing.T) {
	t.Parallel()

	caps := engine.SafeCapabilities()
	if caps == nil {
		t.Fatal("SafeCapabilities() returned nil")
	}
	if caps.AllowNet == nil || len(caps.AllowNet) != 0 {
		t.Fatalf("expected non-nil empty AllowNet slice, got %#v", caps.AllowNet)
	}

	present := make(map[string]bool, len(caps.Builtins))
	for _, b := range caps.Builtins {
		present[b.Name] = true
	}

	disallowed := []string{
		"http.send",
		"net.lookup_ip_addr",
		"opa.runtime",
		"internal.print",
		"print",
	}
	for _, name := range disallowed {
		if present[name] {
			t.Errorf("disallowed built-in %q must not be present in SafeCapabilities()", name)
		}
	}

	allowed := []string{
		"net.cidr_contains",
		"net.cidr_intersects",
		"sprintf",
		"regex.match",
		"json.unmarshal",
		"base64.decode",
		"time.now_ns",
	}
	for _, name := range allowed {
		if !present[name] {
			t.Errorf("expected pure built-in %q to remain enabled in SafeCapabilities()", name)
		}
	}
}

func TestEvaluatePlanContents_RejectsDisallowedBuiltins(t *testing.T) {
	t.Parallel()

	var canaryHits atomic.Int32
	canaryServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canaryHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("canary-ok"))
	}))
	defer canaryServer.Close()

	snapshot := &model.PlanSnapshot{
		SnapshotID: "snap-cap-test",
		RepoName:   "cap-test-repo",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_s3_bucket.example",
				Type:         "aws_s3_bucket",
				Name:         "example",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After:        map[string]any{"bucket": "example-bucket"},
			},
		},
	}

	tests := []struct {
		name    string
		builtin string
		policy  string
	}{
		{
			name:    "http.send",
			builtin: "http.send",
			policy: `package terraform.ssrf_test

import rego.v1

deny contains v if {
	resp := http.send({"method": "GET", "url": "` + canaryServer.URL + `/canary-probe"})
	v := {
		"rule_id": "CANARY-SSRF",
		"severity": "LOW",
		"message": sprintf("ssrf_status=%d", [resp.status_code]),
		"resource_address": "aws_s3_bucket.example",
	}
}
`,
		},
		{
			name:    "net.lookup_ip_addr",
			builtin: "net.lookup_ip_addr",
			policy: `package terraform.dns_test

import rego.v1

deny contains v if {
	addrs := net.lookup_ip_addr("localhost")
	count(addrs) > 0
	v := {
		"rule_id": "CANARY-DNS",
		"severity": "LOW",
		"message": "dns lookup succeeded",
		"resource_address": "aws_s3_bucket.example",
	}
}
`,
		},
		{
			name:    "opa.runtime",
			builtin: "opa.runtime",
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
	eval := engine.NewEvaluator()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := eval.EvaluatePlanContents(ctx, []model.PolicyContent{
				{Path: "pack://test/" + tc.name + ".rego", Content: []byte(tc.policy)},
			}, snapshot)
			if err == nil {
				t.Fatalf("expected EvaluatePlanContents to reject %s, got nil error", tc.builtin)
			}
			if !strings.Contains(err.Error(), tc.builtin) {
				t.Errorf("expected error to mention %q, got: %v", tc.builtin, err)
			}
		})
	}

	if hits := canaryHits.Load(); hits != 0 {
		t.Fatalf("expected 0 requests to canary server, got %d", hits)
	}
}

func TestEvaluatePlanContents_AllowsPureNetCIDRBuiltin(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	eval := engine.NewEvaluator()
	snapshot := &model.PlanSnapshot{
		SnapshotID: "snap-cidr",
		RepoName:   "cidr-repo",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_security_group.open",
				Type:         "aws_security_group",
				Name:         "open",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After:        map[string]any{"cidr": "10.0.0.1/32"},
			},
		},
	}

	cidrPolicy := `package terraform.cidr_test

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
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`

	res, err := eval.EvaluatePlanContents(ctx, []model.PolicyContent{
		{Path: "pack://test/cidr.rego", Content: []byte(cidrPolicy)},
	}, snapshot)
	if err != nil {
		t.Fatalf("expected pure net.cidr_contains policy to succeed, got error: %v", err)
	}
	if len(res.Violations) != 1 || res.Violations[0].RuleID != "CIDR-CHECK" {
		t.Fatalf("expected 1 CIDR-CHECK violation, got: %+v", res.Violations)
	}
}
