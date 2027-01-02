package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/justr00t/tf-sim/internal/backtest"
	"github.com/justr00t/tf-sim/internal/engine"
	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/parser"
	"github.com/justr00t/tf-sim/internal/policy"
)

func TestEvaluatePlanContents_CacheKeyDistinguishesSamePathModifiedContent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	snapshot := &model.PlanSnapshot{
		SnapshotID: "snap-cache-content",
		RepoName:   "cache-repo",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "azurerm_storage_account.insecure",
				Type:         "azurerm_storage_account",
				Name:         "insecure",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create"},
				After: map[string]any{
					"name":                       "insecure01",
					"https_traffic_only_enabled": false,
				},
			},
		},
	}

	const logicalPath = "pack://virtual/dynamic_rule.rego"
	v1Policy := `package tfsim.cachetest

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after.https_traffic_only_enabled == false
	violation := {
		"rule_id": "CACHE-CONTENT-V1",
		"severity": "HIGH",
		"message": "v1 violation",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	v2Policy := strings.ReplaceAll(v1Policy, "CACHE-CONTENT-V1", "CACHE-CONTENT-V2")

	eval := engine.NewEvaluator()

	res1, err := eval.EvaluatePlanContents(ctx, []model.PolicyContent{
		{Path: logicalPath, Content: []byte(v1Policy)},
	}, snapshot)
	if err != nil {
		t.Fatalf("first EvaluatePlanContents failed: %v", err)
	}
	if len(res1.Violations) != 1 || res1.Violations[0].RuleID != "CACHE-CONTENT-V1" {
		t.Fatalf("expected violation CACHE-CONTENT-V1, got: %+v", res1.Violations)
	}

	// Same Path, modified Content: MUST NOT return stale cached V1 result.
	res2, err := eval.EvaluatePlanContents(ctx, []model.PolicyContent{
		{Path: logicalPath, Content: []byte(v2Policy)},
	}, snapshot)
	if err != nil {
		t.Fatalf("second EvaluatePlanContents failed: %v", err)
	}
	if len(res2.Violations) != 1 || res2.Violations[0].RuleID != "CACHE-CONTENT-V2" {
		t.Fatalf("stale cache hit! expected violation CACHE-CONTENT-V2 for modified content at same path, got: %+v", res2.Violations)
	}
}

func TestEvaluatePlanContents_MultiPackageDiscovery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	snapshot := &model.PlanSnapshot{
		SnapshotID: "snap-multipkg",
		RepoName:   "multipkg-repo",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_ebs_volume.unencrypted",
				Type:         "aws_ebs_volume",
				Name:         "unencrypted",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After:        map[string]any{"encrypted": false},
			},
			{
				Address:      "azurerm_storage_account.insecure",
				Type:         "azurerm_storage_account",
				Name:         "insecure",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create"},
				After:        map[string]any{"https_traffic_only_enabled": false},
			},
			{
				Address:      "google_storage_bucket.open",
				Type:         "google_storage_bucket",
				Name:         "open",
				ProviderName: "registry.terraform.io/hashicorp/google",
				Actions:      []string{"create"},
				After:        map[string]any{"uniform_bucket_level_access": false},
			},
		},
	}

	policies := []model.PolicyContent{
		{
			Path: "pack://custom/pkg_one.rego",
			Content: []byte(`package tfsim.custom.one
import rego.v1
deny contains v if {
	some rc in input.resource_changes
	rc.type == "aws_ebs_volume"
	rc.change.after.encrypted == false
	v := {"rule_id": "PKG-ONE", "severity": "HIGH", "message": "pkg one", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`),
		},
		{
			Path: "pack://custom/pkg_two.rego",
			Content: []byte(`package tfsim.custom.two
import rego.v1
violation contains v if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after.https_traffic_only_enabled == false
	v := {"rule_id": "PKG-TWO", "severity": "HIGH", "message": "pkg two", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`),
		},
		{
			Path: "pack://custom/pkg_three.rego",
			Content: []byte(`package tfsim.custom.three
import rego.v1
deny contains v if {
	some rc in input.resource_changes
	rc.type == "google_storage_bucket"
	rc.change.after.uniform_bucket_level_access == false
	v := {"rule_id": "PKG-THREE", "severity": "MEDIUM", "message": "pkg three", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`),
		},
	}

	eval := engine.NewEvaluator()
	res, err := eval.EvaluatePlanContents(ctx, policies, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlanContents multi-package failed: %v", err)
	}
	if res.Passed {
		t.Fatalf("expected Passed == false, got true")
	}
	if len(res.Violations) != 3 {
		t.Fatalf("expected 3 violations across 3 distinct packages, got %d: %+v", len(res.Violations), res.Violations)
	}

	gotRules := map[string]bool{}
	for _, v := range res.Violations {
		gotRules[v.RuleID] = true
	}
	for _, want := range []string{"PKG-ONE", "PKG-TWO", "PKG-THREE"} {
		if !gotRules[want] {
			t.Errorf("missing expected rule %q from multi-package evaluation; got %+v", want, res.Violations)
		}
	}
}

func TestEvaluatePlanContents_ValidationAndZeroValue(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policies, err := policy.LoadPolicies(nil, []string{"aws"})
	if err != nil {
		t.Fatalf("LoadPolicies(aws) failed: %v", err)
	}

	snap := &model.PlanSnapshot{
		SnapshotID: "snap-valid",
		RepoName:   "valid-repo",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_ebs_volume.bad",
				Type:         "aws_ebs_volume",
				Name:         "bad",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After:        map[string]any{"encrypted": false},
			},
		},
	}

	t.Run("EmptyPoliciesError", func(t *testing.T) {
		t.Parallel()
		eval := engine.NewEvaluator()
		if _, err := eval.EvaluatePlanContents(ctx, nil, snap); err == nil {
			t.Fatal("expected error for empty policies, got nil")
		}
	})

	t.Run("NilSnapshotError", func(t *testing.T) {
		t.Parallel()
		eval := engine.NewEvaluator()
		if _, err := eval.EvaluatePlanContents(ctx, policies, nil); err == nil {
			t.Fatal("expected error for nil snapshot, got nil")
		}
	})

	t.Run("CanceledContextError", func(t *testing.T) {
		t.Parallel()
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		eval := engine.NewEvaluator()
		_, err := eval.EvaluatePlanContents(canceledCtx, policies, snap)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("ZeroValueEvaluatorWorks", func(t *testing.T) {
		t.Parallel()
		eval := &engine.Evaluator{}
		res, err := eval.EvaluatePlanContents(ctx, policies, snap)
		if err != nil {
			t.Fatalf("zero-value EvaluatePlanContents failed: %v", err)
		}
		if res.Passed || len(res.Violations) != 1 || res.Violations[0].RuleID != "aws-ebs-encrypt" {
			t.Fatalf("unexpected zero-value evaluation result: %+v", res)
		}
	})
}

func TestEvaluatePlanContents_StarterPackAll28RulesAndRemediationSpecs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	eval := engine.NewEvaluator()

	allPolicies, err := policy.LoadPolicies(nil, []string{"all"})
	if err != nil {
		t.Fatalf("LoadPolicies(all) failed: %v", err)
	}

	// 1. Verify all 3 compliant pass fixtures produce 0 violations.
	for _, file := range []string{"aws_pass.json", "azure_pass.json", "gcp_pass.json"} {
		t.Run("PassFixture_"+file, func(t *testing.T) {
			t.Parallel()
			planPath := filepath.Join("..", "..", "testdata", "starter_pack_fixtures", "pass", file)
			snap, err := p.ParsePlanFile(ctx, planPath, file)
			if err != nil {
				t.Fatalf("ParsePlanFile(%s) failed: %v", planPath, err)
			}
			res, err := eval.EvaluatePlanContents(ctx, allPolicies, snap)
			if err != nil {
				t.Fatalf("EvaluatePlanContents(%s) failed: %v", file, err)
			}
			if !res.Passed || len(res.Violations) != 0 {
				t.Errorf("expected 0 violations on %s, got %d: %+v", file, len(res.Violations), res.Violations)
			}
		})
	}

	// 2. Verify all 28 rules on fail fixtures (both explicit_bad and missing_attrs),
	//    exact remediation metadata on 26 patchable rules, nil remediation on 2 non-patchable rules,
	//    and 0 violations on deleted_bad resources.
	type ruleExpectation struct {
		ruleID       string
		resourceType string
		patchable    bool
		attrPath     []string
		suggestedVal any
	}

	catalog := map[string][]ruleExpectation{
		"aws_fail.json": {
			{"aws-s3-pab-acls", "aws_s3_bucket_public_access_block", true, []string{"block_public_acls"}, true},
			{"aws-s3-pab-policy", "aws_s3_bucket_public_access_block", true, []string{"block_public_policy"}, true},
			{"aws-s3-pab-ignore", "aws_s3_bucket_public_access_block", true, []string{"ignore_public_acls"}, true},
			{"aws-s3-pab-restrict", "aws_s3_bucket_public_access_block", true, []string{"restrict_public_buckets"}, true},
			{"aws-s3-sse-kms", "aws_s3_bucket_server_side_encryption_configuration", true, []string{"rule", "apply_server_side_encryption_by_default", "sse_algorithm"}, "aws:kms"},
			{"aws-s3-versioning", "aws_s3_bucket_versioning", true, []string{"versioning_configuration", "status"}, "Enabled"},
			{"aws-rds-encrypt", "aws_db_instance", true, []string{"storage_encrypted"}, true},
			{"aws-rds-public", "aws_db_instance", true, []string{"publicly_accessible"}, false},
			{"aws-rds-iam-auth", "aws_db_instance", true, []string{"iam_database_authentication_enabled"}, true},
			{"aws-ebs-encrypt", "aws_ebs_volume", true, []string{"encrypted"}, true},
			{"aws-ec2-ebs-opt", "aws_instance", true, []string{"ebs_optimized"}, true},
			{"aws-kms-rotation", "aws_kms_key", true, []string{"enable_key_rotation"}, true},
		},
		"azure_fail.json": {
			{"azure-storage-https", "azurerm_storage_account", true, []string{"https_traffic_only_enabled"}, true},
			{"azure-storage-tls", "azurerm_storage_account", true, []string{"min_tls_version"}, "TLS1_2"},
			{"azure-mssql-tls", "azurerm_mssql_server", true, []string{"minimum_tls_version"}, "1.2"},
			{"azure-psql-flex-public", "azurerm_postgresql_flexible_server", true, []string{"public_network_access_enabled"}, false},
			{"azure-psql-flex-backup", "azurerm_postgresql_flexible_server", true, []string{"backup_retention_days"}, 7},
			{"azure-kv-softdel", "azurerm_key_vault", true, []string{"soft_delete_retention_days"}, 90},
			{"azure-kv-purge", "azurerm_key_vault", true, []string{"purge_protection_enabled"}, true},
			{"azure-kv-rbac", "azurerm_key_vault", true, []string{"enable_rbac_authorization"}, true},
		},
		"gcp_fail.json": {
			{"gcp-storage-ubla", "google_storage_bucket", true, []string{"uniform_bucket_level_access"}, true},
			{"gcp-storage-public", "google_storage_bucket", true, []string{"public_access_prevention"}, "enforced"},
			{"gcp-sql-ssl", "google_sql_database_instance", false, nil, nil},
			{"gcp-sql-backup", "google_sql_database_instance", false, nil, nil},
			{"gcp-compute-shielded", "google_compute_instance", true, []string{"shielded_instance_config", "enable_secure_boot"}, true},
			{"gcp-compute-ip-fwd", "google_compute_instance", true, []string{"can_ip_forward"}, false},
			{"gcp-kms-rotation", "google_kms_crypto_key", true, []string{"rotation_period"}, "7776000s"},
			{"gcp-firewall-log", "google_compute_firewall", true, []string{"log_config", "metadata"}, "INCLUDE_ALL_METADATA"},
			{"gcp-firewall-ssh", "google_compute_firewall", false, nil, nil},
			{"gcp-firewall-rdp", "google_compute_firewall", false, nil, nil},
		},
	}

	for file, rules := range catalog {
		t.Run("FailFixture_"+file, func(t *testing.T) {
			t.Parallel()
			planPath := filepath.Join("..", "..", "testdata", "starter_pack_fixtures", "fail", file)
			snap, err := p.ParsePlanFile(ctx, planPath, file)
			if err != nil {
				t.Fatalf("ParsePlanFile(%s) failed: %v", planPath, err)
			}
			res, err := eval.EvaluatePlanContents(ctx, allPolicies, snap)
			if err != nil {
				t.Fatalf("EvaluatePlanContents(%s) failed: %v", file, err)
			}
			if res.Passed {
				t.Fatalf("expected Passed == false on %s", file)
			}

			// Index violations by (rule_id, resource_address).
			type key struct {
				ruleID string
				addr   string
			}
			byKey := make(map[key]model.PolicyViolation, len(res.Violations))
			for _, v := range res.Violations {
				if strings.Contains(v.ResourceAddress, "deleted_") {
					t.Errorf("delete-only resource %q falsely triggered rule %q", v.ResourceAddress, v.RuleID)
				}
				if v.Severity == "" || v.Message == "" {
					t.Errorf("violation %q on %q missing severity or message: %+v", v.RuleID, v.ResourceAddress, v)
				}
				byKey[key{ruleID: v.RuleID, addr: v.ResourceAddress}] = v
			}

			for _, r := range rules {
				for _, suffix := range []string{"explicit_bad", "missing_attrs"} {
					addr := r.resourceType + "." + suffix
					v, ok := byKey[key{ruleID: r.ruleID, addr: addr}]
					if !ok {
						t.Errorf("rule %q did not fire on %s (%s)", r.ruleID, addr, file)
						continue
					}
					if v.ResourceType != r.resourceType {
						t.Errorf("rule %q ResourceType = %q, want %q", r.ruleID, v.ResourceType, r.resourceType)
					}
					if v.ResourceName != suffix {
						t.Errorf("rule %q ResourceName = %q, want %q", r.ruleID, v.ResourceName, suffix)
					}

					if r.patchable {
						if v.Remediation == nil {
							t.Errorf("patchable rule %q on %s has nil Remediation", r.ruleID, addr)
							continue
						}
						if !reflect.DeepEqual(v.Remediation.AttributePath, r.attrPath) {
							t.Errorf("rule %q AttributePath = %v, want %v", r.ruleID, v.Remediation.AttributePath, r.attrPath)
						}
						if !suggestedValuesEqual(v.Remediation.SuggestedVal, r.suggestedVal) {
							t.Errorf("rule %q SuggestedVal = %#v (%T), want %#v (%T)", r.ruleID, v.Remediation.SuggestedVal, v.Remediation.SuggestedVal, r.suggestedVal, r.suggestedVal)
						}
					} else {
						if v.Remediation != nil {
							t.Errorf("non-patchable rule %q on %s should omit remediation block, got %+v", r.ruleID, addr, v.Remediation)
						}
					}
				}
			}
		})
	}

	// 3. Verify replace actions (["delete", "create"] and ["create", "delete"]) and update actions DO trigger violations.
	t.Run("GCPFirewall_SSHAndRDP_EdgeCases", func(t *testing.T) {
		t.Parallel()
		gcpPolicies, err := policy.LoadPolicies(nil, []string{"gcp"})
		if err != nil {
			t.Fatalf("LoadPolicies(gcp) failed: %v", err)
		}

		logged := []any{map[string]any{"metadata": "INCLUDE_ALL_METADATA"}}

		cases := []struct {
			name         string
			actions      []string
			after        map[string]any
			afterUnknown map[string]any
			wantRules    []string
		}{
			{
				name:    "ExactSSHPort_IPv4",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "ssh-only",
					"network":       "default",
					"direction":     "INGRESS",
					"source_ranges": []any{"0.0.0.0/0"},
					"allow":         []any{map[string]any{"protocol": "tcp", "ports": []any{"22"}}},
					"log_config":    logged,
				},
				wantRules: []string{"gcp-firewall-ssh"},
			},
			{
				name:    "ExactRDPPort_IPv6",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "rdp-only",
					"network":       "default",
					"source_ranges": []any{"::/0"},
					"allow":         []any{map[string]any{"protocol": "tcp", "ports": []any{"3389"}}},
					"log_config":    logged,
				},
				wantRules: []string{"gcp-firewall-rdp"},
			},
			{
				name:    "PortRangeIncludesSSH",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "ssh-range",
					"network":       "default",
					"source_ranges": []any{"0.0.0.0/0"},
					"allow":         []any{map[string]any{"protocol": "tcp", "ports": []any{"20-25"}}},
					"log_config":    logged,
				},
				wantRules: []string{"gcp-firewall-ssh"},
			},
			{
				name:    "PortRangeIncludesRDP",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "rdp-range",
					"network":       "default",
					"source_ranges": []any{"0.0.0.0/0"},
					"allow":         []any{map[string]any{"protocol": "tcp", "ports": []any{"3380-3395"}}},
					"log_config":    logged,
				},
				wantRules: []string{"gcp-firewall-rdp"},
			},
			{
				name:    "ProtocolAllTriggersBoth",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "all-proto",
					"network":       "default",
					"source_ranges": []any{"0.0.0.0/0"},
					"allow":         []any{map[string]any{"protocol": "all"}},
					"log_config":    logged,
				},
				wantRules: []string{"gcp-firewall-rdp", "gcp-firewall-ssh"},
			},
			{
				name:    "TCPEmptyPortsTriggersBoth",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "tcp-empty-ports",
					"network":       "default",
					"source_ranges": []any{"::/0"},
					"allow":         []any{map[string]any{"protocol": "TCP", "ports": []any{}}},
					"log_config":    logged,
				},
				wantRules: []string{"gcp-firewall-rdp", "gcp-firewall-ssh"},
			},
			{
				name:    "RestrictedIAPCIDRPasses",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "iap-only",
					"network":       "default",
					"source_ranges": []any{"35.235.240.0/20"},
					"allow":         []any{map[string]any{"protocol": "tcp", "ports": []any{"22", "3389"}}},
					"log_config":    logged,
				},
				wantRules: nil,
			},
			{
				name:    "DisabledFirewallPasses",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "disabled-fw",
					"network":       "default",
					"disabled":      true,
					"source_ranges": []any{"0.0.0.0/0"},
					"allow":         []any{map[string]any{"protocol": "all"}},
					"log_config":    logged,
				},
				wantRules: nil,
			},
			{
				name:    "EgressFirewallPasses",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "egress-fw",
					"network":       "default",
					"direction":     "EGRESS",
					"source_ranges": []any{"0.0.0.0/0"},
					"allow":         []any{map[string]any{"protocol": "all"}},
					"log_config":    logged,
				},
				wantRules: nil,
			},
			{
				name:    "DeleteOnlyPasses",
				actions: []string{"delete"},
				after: map[string]any{
					"name":          "deleted-fw",
					"network":       "default",
					"source_ranges": []any{"0.0.0.0/0"},
					"allow":         []any{map[string]any{"protocol": "tcp", "ports": []any{"22", "3389"}}},
					"log_config":    logged,
				},
				wantRules: nil,
			},
			{
				name:    "UDPAndNonAdminPortsPass",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "udp-and-web",
					"network":       "default",
					"source_ranges": []any{"0.0.0.0/0"},
					"allow": []any{
						map[string]any{"protocol": "udp", "ports": []any{"22", "3389"}},
						map[string]any{"protocol": "tcp", "ports": []any{"80", "443", "8000-8080"}},
					},
					"log_config": logged,
				},
				wantRules: nil,
			},
			{
				name:    "AfterUnknownSourceRangesPasses",
				actions: []string{"create"},
				after: map[string]any{
					"name":       "unknown-src",
					"network":    "default",
					"allow":      []any{map[string]any{"protocol": "tcp", "ports": []any{"22", "3389"}}},
					"log_config": logged,
				},
				afterUnknown: map[string]any{"source_ranges": true},
				wantRules:    nil,
			},
			{
				name:    "AfterUnknownAllowPasses",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "unknown-allow",
					"network":       "default",
					"source_ranges": []any{"0.0.0.0/0"},
					"log_config":    logged,
				},
				afterUnknown: map[string]any{"allow": true},
				wantRules:    nil,
			},
			{
				name:    "AfterUnknownDirectionPasses",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "unknown-dir",
					"network":       "default",
					"source_ranges": []any{"0.0.0.0/0"},
					"allow":         []any{map[string]any{"protocol": "tcp", "ports": []any{"22"}}},
					"log_config":    logged,
				},
				afterUnknown: map[string]any{"direction": true},
				wantRules:    nil,
			},
			{
				name:    "AfterUnknownDisabledPasses",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "unknown-disabled",
					"network":       "default",
					"source_ranges": []any{"0.0.0.0/0"},
					"allow":         []any{map[string]any{"protocol": "tcp", "ports": []any{"3389"}}},
					"log_config":    logged,
				},
				afterUnknown: map[string]any{"disabled": true},
				wantRules:    nil,
			},
			{
				name:    "AfterUnknownAllowEntryPortsStillFlagsKnownBlock",
				actions: []string{"create"},
				after: map[string]any{
					"name":          "mixed-unknown-allow",
					"network":       "default",
					"source_ranges": []any{"0.0.0.0/0"},
					"allow": []any{
						map[string]any{"protocol": "tcp", "ports": nil},
						map[string]any{"protocol": "tcp", "ports": []any{"22"}},
					},
					"log_config": logged,
				},
				afterUnknown: map[string]any{
					"allow": []any{
						map[string]any{"ports": true},
						map[string]any{},
					},
				},
				wantRules: []string{"gcp-firewall-ssh"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				snap := &model.PlanSnapshot{
					SnapshotID: "snap-" + tc.name,
					RepoName:   "gcp-fw-test",
					ResourceChanges: []model.ResourceChange{
						{
							Address:      "google_compute_firewall.test",
							Type:         "google_compute_firewall",
							Name:         "test",
							ProviderName: "registry.terraform.io/hashicorp/google",
							Actions:      tc.actions,
							After:        tc.after,
							AfterUnknown: tc.afterUnknown,
						},
					},
				}
				res, err := eval.EvaluatePlanContents(ctx, gcpPolicies, snap)
				if err != nil {
					t.Fatalf("EvaluatePlanContents(%s) failed: %v", tc.name, err)
				}
				var got []string
				for _, v := range res.Violations {
					if v.Remediation != nil {
						t.Errorf("advisory rule %q unexpectedly included remediation: %+v", v.RuleID, v.Remediation)
					}
					if v.Severity != "HIGH" {
						t.Errorf("rule %q severity = %q, want HIGH", v.RuleID, v.Severity)
					}
					got = append(got, v.RuleID)
				}
				if !reflect.DeepEqual(got, tc.wantRules) {
					t.Errorf("%s: got violations %v, want %v", tc.name, got, tc.wantRules)
				}
			})
		}
	})

	// 4. Verify replace actions (["delete", "create"] and ["create", "delete"]) and update actions DO trigger violations.
	t.Run("ReplaceAndUpdateActionsStillTriggerStarterPack", func(t *testing.T) {
		t.Parallel()
		replaceSnap := &model.PlanSnapshot{
			SnapshotID: "snap-replace",
			RepoName:   "replace-repo",
			ResourceChanges: []model.ResourceChange{
				{
					Address:      "aws_ebs_volume.replaced",
					Type:         "aws_ebs_volume",
					Name:         "replaced",
					ProviderName: "registry.terraform.io/hashicorp/aws",
					Actions:      []string{"delete", "create"},
					After:        map[string]any{"encrypted": false},
				},
				{
					Address:      "google_kms_crypto_key.replaced_cbd",
					Type:         "google_kms_crypto_key",
					Name:         "replaced_cbd",
					ProviderName: "registry.terraform.io/hashicorp/google",
					Actions:      []string{"create", "delete"},
					After:        map[string]any{"name": "key"},
				},
				{
					Address:      "azurerm_mssql_server.updated_bad",
					Type:         "azurerm_mssql_server",
					Name:         "updated_bad",
					ProviderName: "registry.terraform.io/hashicorp/azurerm",
					Actions:      []string{"update"},
					After:        map[string]any{"minimum_tls_version": "1.1"},
				},
			},
		}
		res, err := eval.EvaluatePlanContents(ctx, allPolicies, replaceSnap)
		if err != nil {
			t.Fatalf("EvaluatePlanContents(replace/update) failed: %v", err)
		}
		if len(res.Violations) != 3 {
			t.Fatalf("expected 3 violations for replace/update actions, got %d: %+v", len(res.Violations), res.Violations)
		}
	})

	// 4. Verify numeric threshold boundaries (backup_retention_days >= 7, soft_delete_retention_days >= 90).
	t.Run("NumericThresholdBoundaries", func(t *testing.T) {
		t.Parallel()
		boundarySnap := &model.PlanSnapshot{
			SnapshotID: "snap-boundaries",
			RepoName:   "boundary-repo",
			ResourceChanges: []model.ResourceChange{
				{
					Address:      "azurerm_postgresql_flexible_server.below_min",
					Type:         "azurerm_postgresql_flexible_server",
					Name:         "below_min",
					ProviderName: "registry.terraform.io/hashicorp/azurerm",
					Actions:      []string{"create"},
					After: map[string]any{
						"public_network_access_enabled": false,
						"backup_retention_days":         6,
					},
				},
				{
					Address:      "azurerm_postgresql_flexible_server.above_min",
					Type:         "azurerm_postgresql_flexible_server",
					Name:         "above_min",
					ProviderName: "registry.terraform.io/hashicorp/azurerm",
					Actions:      []string{"create"},
					After: map[string]any{
						"public_network_access_enabled": false,
						"backup_retention_days":         14,
					},
				},
				{
					Address:      "azurerm_key_vault.below_min",
					Type:         "azurerm_key_vault",
					Name:         "below_min",
					ProviderName: "registry.terraform.io/hashicorp/azurerm",
					Actions:      []string{"create"},
					After: map[string]any{
						"soft_delete_retention_days": 89,
						"purge_protection_enabled":   true,
						"enable_rbac_authorization":  true,
					},
				},
			},
		}
		res, err := eval.EvaluatePlanContents(ctx, allPolicies, boundarySnap)
		if err != nil {
			t.Fatalf("EvaluatePlanContents(boundaries) failed: %v", err)
		}
		if len(res.Violations) != 2 {
			t.Fatalf("expected exactly 2 boundary violations (backup=6 and soft_delete=89), got %d: %+v", len(res.Violations), res.Violations)
		}
		got := map[string]string{}
		for _, v := range res.Violations {
			got[v.RuleID] = v.ResourceAddress
		}
		if got["azure-psql-flex-backup"] != "azurerm_postgresql_flexible_server.below_min" {
			t.Errorf("expected azure-psql-flex-backup on below_min, got %+v", got)
		}
		if got["azure-kv-softdel"] != "azurerm_key_vault.below_min" {
			t.Errorf("expected azure-kv-softdel on below_min, got %+v", got)
		}
	})
}

func suggestedValuesEqual(got, want any) bool {
	if reflect.DeepEqual(got, want) {
		return true
	}
	gotNum, gotIsNum := toFloat64(got)
	wantNum, wantIsNum := toFloat64(want)
	if gotIsNum && wantIsNum {
		return gotNum == wantNum
	}
	return fmt.Sprintf("%v", got) == fmt.Sprintf("%v", want) && reflect.TypeOf(got) == reflect.TypeOf(want)
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case json.Number:
		f, err := strconv.ParseFloat(n.String(), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func TestEvaluator_CacheBoundingAndLRUEviction(t *testing.T) {
	ctx := context.Background()
	dummySnapshot := &model.PlanSnapshot{
		SnapshotID: "test-snap",
		RepoName:   "test-repo",
		SourcePath: "test.json",
		ResourceChanges: []model.ResourceChange{
			{
				Address: "aws_s3_bucket.test",
				Type:    "aws_s3_bucket",
				Actions: []string{"create"},
				After:   map[string]any{"bucket": "test-b"},
			},
		},
	}

	t.Run("ConfiguredMaxEntries_BoundedAndLRU", func(t *testing.T) {
		eval := engine.NewEvaluator()
		eval.SetMaxCacheEntries(3)

		// Generate 5 distinct policies
		for i := 1; i <= 5; i++ {
			p := []model.PolicyContent{
				{
					Path: fmt.Sprintf("policy_%d.rego", i),
					Content: []byte(fmt.Sprintf(`package tfsim.test
import rego.v1
# Variation %d
deny contains violation if {
	false
	violation := {"rule_id": "test", "resource_address": "none"}
}
`, i)),
				},
			}
			res, err := eval.EvaluatePlanContents(ctx, p, dummySnapshot)
			if err != nil {
				t.Fatalf("EvaluatePlanContents failed on iteration %d: %v", i, err)
			}
			if res == nil {
				t.Fatalf("expected non-nil result on iteration %d", i)
			}
			if eval.CacheLen() > 3 {
				t.Fatalf("expected cache size <= 3, got %d", eval.CacheLen())
			}
		}

		if eval.CacheLen() != 3 {
			t.Fatalf("expected cache size == 3, got %d", eval.CacheLen())
		}

		// Re-evaluating policy_4 should promote it to MRU
		p4 := []model.PolicyContent{
			{
				Path: "policy_4.rego",
				Content: []byte(`package tfsim.test
import rego.v1
# Variation 4
deny contains violation if {
	false
	violation := {"rule_id": "test", "resource_address": "none"}
}
`),
			},
		}
		if _, err := eval.EvaluatePlanContents(ctx, p4, dummySnapshot); err != nil {
			t.Fatalf("EvaluatePlanContents failed on p4: %v", err)
		}

		// Add policy 6 - should evict the LRU entry (policy_3)
		p6 := []model.PolicyContent{
			{
				Path: "policy_6.rego",
				Content: []byte(`package tfsim.test
import rego.v1
# Variation 6
deny contains violation if {
	false
	violation := {"rule_id": "test", "resource_address": "none"}
}
`),
			},
		}
		if _, err := eval.EvaluatePlanContents(ctx, p6, dummySnapshot); err != nil {
			t.Fatalf("EvaluatePlanContents failed on p6: %v", err)
		}

		if eval.CacheLen() != 3 {
			t.Fatalf("expected cache size == 3 after eviction, got %d", eval.CacheLen())
		}
	})

	t.Run("DefaultMaxEntries_BoundedAt64OnZeroValue", func(t *testing.T) {
		// Test zero-value &Evaluator{} with default limit (64)
		eval := &engine.Evaluator{}

		for i := 1; i <= 70; i++ {
			p := []model.PolicyContent{
				{
					Path: fmt.Sprintf("policy_%d.rego", i),
					Content: []byte(fmt.Sprintf(`package tfsim.test
import rego.v1
# Comment %d
deny contains violation if {
	false
	violation := {"rule_id": "test", "resource_address": "none"}
}
`, i)),
				},
			}
			_, err := eval.EvaluatePlanContents(ctx, p, dummySnapshot)
			if err != nil {
				t.Fatalf("EvaluatePlanContents failed on %d: %v", i, err)
			}
			if eval.CacheLen() > 64 {
				t.Fatalf("cache size exceeded maxCacheEntries (64): got %d", eval.CacheLen())
			}
		}

		if eval.CacheLen() != 64 {
			t.Fatalf("expected cache size == 64 after 70 unique policies, got %d", eval.CacheLen())
		}
	})
}

func TestEvaluatePlanContents_SharedCompilerAndParsedInputRegression(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	snapshot := &model.PlanSnapshot{
		SnapshotID:   "snap-regression",
		RepoName:     "regression-repo",
		TerraformVer: "1.9.0",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_ebs_volume.bad",
				Type:         "aws_ebs_volume",
				Name:         "bad",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After:        map[string]any{"encrypted": false},
			},
			{
				Address:      "azurerm_storage_account.bad",
				Type:         "azurerm_storage_account",
				Name:         "bad",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create"},
				After:        map[string]any{"https_traffic_only_enabled": false},
			},
		},
	}

	multiPkgPolicies := []model.PolicyContent{
		{
			Path: "pack://reg/set_deny.rego",
			Content: []byte(`package tfsim.reg.setpkg
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "aws_ebs_volume"
	rc.change.after.encrypted == false
	v := {
		"rule_id": "REG-SET-DENY",
		"severity": "HIGH",
		"message": "set deny output",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
		},
		{
			Path: "pack://reg/object_violation.rego",
			Content: []byte(`package tfsim.reg.objpkg
import rego.v1

violation := {
	"rule_id": "REG-OBJ-VIOLATION",
	"severity": "MEDIUM",
	"message": "single-object violation output",
	"resource_address": rc.address,
	"resource_type": rc.type,
	"resource_name": rc.name,
} if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.after.https_traffic_only_enabled == false
}
`),
		},
		{
			Path: "pack://reg/helper_only.rego",
			Content: []byte(`package tfsim.reg.helper
import rego.v1

is_create(rc) if {
	some a in rc.actions
	a == "create"
}
`),
		},
	}

	assertMultiPkgResult := func(t *testing.T, res *model.EvalResult) {
		t.Helper()
		if res == nil {
			t.Fatal("expected non-nil EvalResult")
		}
		if res.Passed {
			t.Fatalf("expected Passed == false, got true")
		}
		if len(res.Violations) != 2 {
			t.Fatalf("expected 2 violations, got %d: %+v", len(res.Violations), res.Violations)
		}
		if res.Violations[0].ResourceAddress != "aws_ebs_volume.bad" || res.Violations[0].RuleID != "REG-SET-DENY" {
			t.Errorf("unexpected violations[0]: %+v", res.Violations[0])
		}
		if res.Violations[1].ResourceAddress != "azurerm_storage_account.bad" || res.Violations[1].RuleID != "REG-OBJ-VIOLATION" {
			t.Errorf("unexpected violations[1]: %+v", res.Violations[1])
		}
	}

	t.Run("MultiPackageSetAndSingleObjectOutputs", func(t *testing.T) {
		t.Parallel()
		eval := engine.NewEvaluator()
		res, err := eval.EvaluatePlanContents(ctx, multiPkgPolicies, snapshot)
		if err != nil {
			t.Fatalf("EvaluatePlanContents failed: %v", err)
		}
		assertMultiPkgResult(t, res)
	})

	t.Run("NoEntrypointsSkipsCompileAndReturnsEmpty", func(t *testing.T) {
		t.Parallel()
		eval := engine.NewEvaluator()
		res, err := eval.EvaluatePlanContents(ctx, []model.PolicyContent{
			{
				Path: "pack://reg/no_entrypoints.rego",
				Content: []byte(`package tfsim.reg.noop
import rego.v1

helper_rule if {
	true
}
`),
			},
		}, snapshot)
		if err != nil {
			t.Fatalf("expected nil error for policy with no entrypoints, got: %v", err)
		}
		if !res.Passed || len(res.Violations) != 0 {
			t.Fatalf("expected Passed=true and 0 violations, got: %+v", res)
		}
	})

	t.Run("SyntaxError", func(t *testing.T) {
		t.Parallel()
		eval := engine.NewEvaluator()
		_, err := eval.EvaluatePlanContents(ctx, []model.PolicyContent{
			{
				Path:    "pack://reg/syntax_bad.rego",
				Content: []byte(`package tfsim.reg.bad\ndeny contains v if {`),
			},
		}, snapshot)
		if err == nil {
			t.Fatal("expected syntax error, got nil")
		}
		if !strings.Contains(err.Error(), "parse policy file") {
			t.Errorf("expected parse error wrapper, got: %v", err)
		}
	})

	t.Run("CompileError", func(t *testing.T) {
		t.Parallel()
		eval := engine.NewEvaluator()
		_, err := eval.EvaluatePlanContents(ctx, []model.PolicyContent{
			{
				Path: "pack://reg/compile_bad.rego",
				Content: []byte(`package tfsim.reg.compilebad
import rego.v1

deny contains v if {
	v := {"rule_id": unsafe_unbound_var, "resource_address": "aws_ebs_volume.bad"}
}
`),
			},
		}, snapshot)
		if err == nil {
			t.Fatal("expected compile error, got nil")
		}
		if !strings.Contains(err.Error(), "compile policy modules") {
			t.Errorf("expected compile error wrapper, got: %v", err)
		}
		if !strings.Contains(err.Error(), "unsafe_unbound_var") {
			t.Errorf("expected compile error to mention unsafe_unbound_var, got: %v", err)
		}
	})

	t.Run("ZeroValueEvaluator", func(t *testing.T) {
		t.Parallel()
		eval := &engine.Evaluator{}
		res, err := eval.EvaluatePlanContents(ctx, multiPkgPolicies, snapshot)
		if err != nil {
			t.Fatalf("zero-value Evaluator failed: %v", err)
		}
		assertMultiPkgResult(t, res)
	})

	t.Run("ConcurrentEvaluatePlanContents", func(t *testing.T) {
		t.Parallel()
		eval := engine.NewEvaluator()
		const workers = 12
		const iterations = 10
		errCh := make(chan error, workers*iterations)

		for range workers {
			go func() {
				for range iterations {
					res, err := eval.EvaluatePlanContents(ctx, multiPkgPolicies, snapshot)
					if err != nil {
						errCh <- err
						continue
					}
					if res.Passed || len(res.Violations) != 2 ||
						res.Violations[0].RuleID != "REG-SET-DENY" ||
						res.Violations[1].RuleID != "REG-OBJ-VIOLATION" {
						errCh <- fmt.Errorf("unexpected concurrent result: %+v", res)
						continue
					}
					errCh <- nil
				}
			}()
		}

		for range workers * iterations {
			if err := <-errCh; err != nil {
				t.Fatalf("concurrent EvaluatePlanContents failed: %v", err)
			}
		}
	})
}

func testConcurrencyFixture() ([]model.PolicyContent, *model.PlanSnapshot) {
	policies := []model.PolicyContent{
		{
			Path: "pack://concurrent/ebs.rego",
			Content: []byte(`package tfsim.concurrent
import rego.v1
deny contains v if {
	some rc in input.resource_changes
	rc.type == "aws_ebs_volume"
	rc.change.after.encrypted == false
	v := {
		"rule_id": "CONC-EBS-001",
		"severity": "HIGH",
		"message": "ebs unencrypted",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
		},
	}
	snap := &model.PlanSnapshot{
		SnapshotID: "snap-conc",
		RepoName:   "conc-repo",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_ebs_volume.data",
				Type:         "aws_ebs_volume",
				Name:         "data",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After:        map[string]any{"encrypted": false},
			},
		},
	}
	return policies, snap
}

func TestEvaluatePlanContents_SingleflightColdCompilation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policies, snap := testConcurrencyFixture()

	eval := engine.NewEvaluator()
	var compileCount atomic.Int64
	eval.SetCompileHookForTest(func() {
		compileCount.Add(1)
		time.Sleep(25 * time.Millisecond)
	})

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]*model.EvalResult, workers)
	errs := make([]error, workers)

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = eval.EvaluatePlanContents(ctx, policies, snap)
		}(i)
	}
	close(start)
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if results[i] == nil || results[i].Passed || len(results[i].Violations) != 1 || results[i].Violations[0].RuleID != "CONC-EBS-001" {
			t.Fatalf("worker %d unexpected result: %+v", i, results[i])
		}
	}
	if got := compileCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 cold compilation across %d concurrent workers, got %d", workers, got)
	}
	if eval.CacheLen() != 1 {
		t.Fatalf("expected cache len == 1, got %d", eval.CacheLen())
	}

	// Warm MRU cache hits across concurrent workers must not trigger recompilation.
	var warmWG sync.WaitGroup
	for i := range workers {
		warmWG.Add(1)
		go func(idx int) {
			defer warmWG.Done()
			res, err := eval.EvaluatePlanContents(ctx, policies, snap)
			if err != nil {
				t.Errorf("warm worker %d failed: %v", idx, err)
				return
			}
			if len(res.Violations) != 1 || res.Violations[0].RuleID != "CONC-EBS-001" {
				t.Errorf("warm worker %d unexpected result: %+v", idx, res)
			}
		}(i)
	}
	warmWG.Wait()

	if got := compileCount.Load(); got != 1 {
		t.Fatalf("expected compile count to remain 1 on warm hits, got %d", got)
	}
}

func TestEvaluatePlanContents_SingleflightIsolatedCancellation(t *testing.T) {
	t.Parallel()

	policies, snap := testConcurrencyFixture()
	eval := engine.NewEvaluator()

	var compileCount atomic.Int64
	var startedOnce sync.Once
	compileStarted := make(chan struct{})
	releaseCompile := make(chan struct{})

	eval.SetCompileHookForTest(func() {
		compileCount.Add(1)
		startedOnce.Do(func() { close(compileStarted) })
		<-releaseCompile
	})

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	err1Ch := make(chan error, 1)
	go func() {
		_, err := eval.EvaluatePlanContents(ctx1, policies, snap)
		err1Ch <- err
	}()

	// Wait until caller 1 is actively compiling inside singleflight.
	<-compileStarted

	type resPair struct {
		res *model.EvalResult
		err error
	}
	res2Ch := make(chan resPair, 1)
	go func() {
		res, err := eval.EvaluatePlanContents(context.Background(), policies, snap)
		res2Ch <- resPair{res: res, err: err}
	}()

	// Give caller 2 a moment to join the in-flight singleflight group, then cancel caller 1.
	time.Sleep(20 * time.Millisecond)
	cancel1()

	select {
	case err1 := <-err1Ch:
		if !errors.Is(err1, context.Canceled) {
			t.Fatalf("expected caller 1 to receive context.Canceled, got %v", err1)
		}
	case <-time.After(2 * time.Second):
		close(releaseCompile)
		t.Fatal("timed out waiting for canceled caller 1 to return")
	}

	// Release compilation; caller 2 must still succeed with the shared compilation.
	close(releaseCompile)

	select {
	case r2 := <-res2Ch:
		if r2.err != nil {
			t.Fatalf("expected caller 2 to succeed despite caller 1 cancellation, got: %v", r2.err)
		}
		if r2.res == nil || r2.res.Passed || len(r2.res.Violations) != 1 || r2.res.Violations[0].RuleID != "CONC-EBS-001" {
			t.Fatalf("caller 2 unexpected result: %+v", r2.res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for caller 2 to complete")
	}

	if got := compileCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 compilation, got %d", got)
	}
	if eval.CacheLen() != 1 {
		t.Fatalf("expected cache len == 1 after shared compilation, got %d", eval.CacheLen())
	}

	// Subsequent call should hit cache without recompiling.
	res3, err := eval.EvaluatePlanContents(context.Background(), policies, snap)
	if err != nil {
		t.Fatalf("subsequent EvaluatePlanContents failed: %v", err)
	}
	if len(res3.Violations) != 1 || res3.Violations[0].RuleID != "CONC-EBS-001" {
		t.Fatalf("unexpected cached result: %+v", res3)
	}
	if got := compileCount.Load(); got != 1 {
		t.Fatalf("expected compile count to remain 1 on cached call, got %d", got)
	}
}

func TestEvaluatePlanContents_AlreadyCanceledSkipsCompilation(t *testing.T) {
	t.Parallel()

	policies, snap := testConcurrencyFixture()
	eval := engine.NewEvaluator()
	var compileCount atomic.Int64
	eval.SetCompileHookForTest(func() {
		compileCount.Add(1)
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := eval.EvaluatePlanContents(ctx, policies, snap)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if got := compileCount.Load(); got != 0 {
		t.Fatalf("expected 0 compilations for already-canceled context, got %d", got)
	}
	if eval.CacheLen() != 0 {
		t.Fatalf("expected empty cache, got %d", eval.CacheLen())
	}
}

func TestEvaluatePlanContents_FailedCompilationNotCached(t *testing.T) {
	t.Parallel()

	_, snap := testConcurrencyFixture()
	badPolicies := []model.PolicyContent{
		{
			Path:    "pack://broken/invalid.rego",
			Content: []byte(`package tfsim.broken; this is not valid rego {{{`),
		},
	}

	eval := engine.NewEvaluator()
	var compileCount atomic.Int64
	eval.SetCompileHookForTest(func() {
		compileCount.Add(1)
	})

	for attempt := 1; attempt <= 2; attempt++ {
		_, err := eval.EvaluatePlanContents(context.Background(), badPolicies, snap)
		if err == nil {
			t.Fatalf("attempt %d: expected compile error for invalid rego, got nil", attempt)
		}
		if eval.CacheLen() != 0 {
			t.Fatalf("attempt %d: failed compilation must not populate cache, got len=%d", attempt, eval.CacheLen())
		}
	}
	if got := compileCount.Load(); got != 2 {
		t.Fatalf("expected failed compilation to retry on each call (2 attempts), got %d", got)
	}
}

func TestEvaluatePlanContents_ZeroValueConcurrentColdCompilation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policies, snap := testConcurrencyFixture()

	eval := &engine.Evaluator{}
	var compileCount atomic.Int64
	eval.SetCompileHookForTest(func() {
		compileCount.Add(1)
		time.Sleep(25 * time.Millisecond)
	})

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, workers)

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			res, err := eval.EvaluatePlanContents(ctx, policies, snap)
			if err != nil {
				errs[idx] = err
				return
			}
			if res == nil || len(res.Violations) != 1 || res.Violations[0].RuleID != "CONC-EBS-001" {
				errs[idx] = fmt.Errorf("unexpected result: %+v", res)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("zero-value worker %d failed: %v", i, err)
		}
	}
	if got := compileCount.Load(); got != 1 {
		t.Fatalf("expected 1 cold compilation on zero-value Evaluator, got %d", got)
	}
	if eval.CacheLen() != 1 {
		t.Fatalf("expected cache len == 1 on zero-value Evaluator, got %d", eval.CacheLen())
	}
}

func TestEvaluatePlanContents_LRUEvictionWithMRUFastPath(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, snap := testConcurrencyFixture()

	makePolicy := func(id int) []model.PolicyContent {
		return []model.PolicyContent{
			{
				Path: fmt.Sprintf("lru_policy_%d.rego", id),
				Content: []byte(fmt.Sprintf(`package tfsim.lru
import rego.v1
# policy %d
deny contains v if {
	false
	v := {"rule_id": "LRU-%d", "resource_address": "none"}
}
`, id, id)),
			},
		}
	}

	eval := engine.NewEvaluator()
	eval.SetMaxCacheEntries(3)
	var compileCount atomic.Int64
	eval.SetCompileHookForTest(func() {
		compileCount.Add(1)
	})

	p1, p2, p3, p4 := makePolicy(1), makePolicy(2), makePolicy(3), makePolicy(4)

	// Populate [p1, p2, p3].
	for _, p := range [][]model.PolicyContent{p1, p2, p3} {
		if _, err := eval.EvaluatePlanContents(ctx, p, snap); err != nil {
			t.Fatalf("initial EvaluatePlanContents failed: %v", err)
		}
	}
	if compileCount.Load() != 3 {
		t.Fatalf("expected 3 initial compilations, got %d", compileCount.Load())
	}

	// Hit MRU (p3) — fast path without lock upgrade; order remains [p1, p2, p3].
	if _, err := eval.EvaluatePlanContents(ctx, p3, snap); err != nil {
		t.Fatalf("MRU hit p3 failed: %v", err)
	}
	if compileCount.Load() != 3 {
		t.Fatalf("expected p3 to hit cache, compileCount=%d", compileCount.Load())
	}

	// Hit LRU (p1) — upgrades lock and promotes p1; order becomes [p2, p3, p1].
	if _, err := eval.EvaluatePlanContents(ctx, p1, snap); err != nil {
		t.Fatalf("non-MRU hit p1 failed: %v", err)
	}
	if compileCount.Load() != 3 {
		t.Fatalf("expected p1 to hit cache, compileCount=%d", compileCount.Load())
	}

	// Insert p4 — must evict p2 (the true LRU); order becomes [p3, p1, p4].
	if _, err := eval.EvaluatePlanContents(ctx, p4, snap); err != nil {
		t.Fatalf("insert p4 failed: %v", err)
	}
	if compileCount.Load() != 4 || eval.CacheLen() != 3 {
		t.Fatalf("expected compileCount=4 and cacheLen=3, got compileCount=%d cacheLen=%d", compileCount.Load(), eval.CacheLen())
	}

	// p3 and p1 must still be cached.
	if _, err := eval.EvaluatePlanContents(ctx, p3, snap); err != nil {
		t.Fatalf("p3 re-eval failed: %v", err)
	}
	if _, err := eval.EvaluatePlanContents(ctx, p1, snap); err != nil {
		t.Fatalf("p1 re-eval failed: %v", err)
	}
	if compileCount.Load() != 4 {
		t.Fatalf("expected p3 and p1 to remain cached, got compileCount=%d", compileCount.Load())
	}

	// p2 must have been evicted and require recompilation.
	if _, err := eval.EvaluatePlanContents(ctx, p2, snap); err != nil {
		t.Fatalf("p2 re-eval failed: %v", err)
	}
	if compileCount.Load() != 5 {
		t.Fatalf("expected evicted p2 to recompile (compileCount=5), got %d", compileCount.Load())
	}
}

func BenchmarkRunBacktestContents_50Plans13Policies(b *testing.B) {
	ctx := context.Background()
	p := parser.NewParser()

	allPolicies, err := policy.LoadPolicies(nil, []string{"all"})
	if err != nil {
		b.Fatalf("LoadPolicies(all) failed: %v", err)
	}
	if len(allPolicies) != 13 {
		b.Fatalf("expected 13 starter policies, got %d", len(allPolicies))
	}

	fixtureFiles := []string{
		filepath.Join("..", "..", "testdata", "starter_pack_fixtures", "fail", "aws_fail.json"),
		filepath.Join("..", "..", "testdata", "starter_pack_fixtures", "fail", "azure_fail.json"),
		filepath.Join("..", "..", "testdata", "starter_pack_fixtures", "fail", "gcp_fail.json"),
		filepath.Join("..", "..", "testdata", "starter_pack_fixtures", "pass", "aws_pass.json"),
		filepath.Join("..", "..", "testdata", "starter_pack_fixtures", "pass", "azure_pass.json"),
		filepath.Join("..", "..", "testdata", "starter_pack_fixtures", "pass", "gcp_pass.json"),
	}
	baseSnapshots := make([]*model.PlanSnapshot, 0, len(fixtureFiles))
	for _, f := range fixtureFiles {
		snap, err := p.ParsePlanFile(ctx, f, filepath.Base(f))
		if err != nil {
			b.Fatalf("ParsePlanFile(%s) failed: %v", f, err)
		}
		baseSnapshots = append(baseSnapshots, snap)
	}

	snapshots := make([]*model.PlanSnapshot, 50)
	for i := range snapshots {
		base := baseSnapshots[i%len(baseSnapshots)]
		cp := *base
		cp.SnapshotID = fmt.Sprintf("bench-snap-%02d", i)
		cp.RepoName = fmt.Sprintf("bench-repo-%02d", i%10)
		snapshots[i] = &cp
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		runner := backtest.NewRunner(backtest.WithEvaluator(engine.NewEvaluator()))
		report, err := runner.RunBacktestContents(ctx, allPolicies, snapshots)
		if err != nil {
			b.Fatalf("RunBacktestContents failed: %v", err)
		}
		if report.TotalPlansAnalyzed != 50 {
			b.Fatalf("expected 50 plans analyzed, got %d", report.TotalPlansAnalyzed)
		}
	}
}
