package engine_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/justr00t/tf-sim/internal/engine"
	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/parser"
	"github.com/justr00t/tf-sim/internal/policy"
)

func TestEvaluatePlan_AWS_S3Encryption(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	snapshot, err := p.ParsePlanFile(ctx, planPath, "repo-payments-aws")
	if err != nil {
		t.Fatalf("ParsePlanFile failed: %v", err)
	}

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	eval := engine.NewEvaluator()

	res, err := eval.EvaluatePlan(ctx, []string{policyPath}, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan returned unexpected error: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil EvalResult")
	}

	if res.Passed {
		t.Errorf("expected Passed == false, got true")
	}
	if res.TotalResources != 2 {
		t.Errorf("expected TotalResources == 2, got %d", res.TotalResources)
	}
	if len(res.Violations) != 1 {
		t.Fatalf("expected exactly 1 violation, got %d: %+v", len(res.Violations), res.Violations)
	}

	v := res.Violations[0]
	if v.ResourceAddress != "aws_s3_bucket.unencrypted_reports" {
		t.Errorf("expected ResourceAddress == 'aws_s3_bucket.unencrypted_reports', got %q", v.ResourceAddress)
	}
	if v.RuleID != "AWS-S3-ENCRYPT-001" {
		t.Errorf("expected RuleID == 'AWS-S3-ENCRYPT-001', got %q", v.RuleID)
	}
	if v.Severity != "HIGH" {
		t.Errorf("expected Severity == 'HIGH', got %q", v.Severity)
	}
	if v.Remediation == nil {
		t.Fatal("expected non-nil Remediation")
	}

	expectedPath := []string{
		"server_side_encryption_configuration",
		"rule",
		"apply_server_side_encryption_by_default",
		"sse_algorithm",
	}
	if !reflect.DeepEqual(v.Remediation.AttributePath, expectedPath) {
		t.Errorf("expected Remediation.AttributePath %v, got %v", expectedPath, v.Remediation.AttributePath)
	}
	if v.Remediation.SuggestedVal != "aws:kms" {
		t.Errorf("expected SuggestedVal == 'aws:kms', got %v", v.Remediation.SuggestedVal)
	}
}

func TestEvaluatePlan_Azure_StorageHTTPS(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_data_azure.json")
	snapshot, err := p.ParsePlanFile(ctx, planPath, "repo-data-azure")
	if err != nil {
		t.Fatalf("ParsePlanFile failed: %v", err)
	}

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	eval := engine.NewEvaluator()

	res, err := eval.EvaluatePlan(ctx, []string{policyPath}, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan returned unexpected error: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil EvalResult")
	}

	if res.Passed {
		t.Errorf("expected Passed == false, got true")
	}
	if res.TotalResources != 2 {
		t.Errorf("expected TotalResources == 2, got %d", res.TotalResources)
	}
	if len(res.Violations) != 1 {
		t.Fatalf("expected exactly 1 violation, got %d: %+v", len(res.Violations), res.Violations)
	}

	v := res.Violations[0]
	if v.ResourceAddress != "azurerm_storage_account.insecure_transfer" {
		t.Errorf("expected ResourceAddress == 'azurerm_storage_account.insecure_transfer', got %q", v.ResourceAddress)
	}
	if v.RuleID != "AZURE-STORAGE-HTTPS-001" {
		t.Errorf("expected RuleID == 'AZURE-STORAGE-HTTPS-001', got %q", v.RuleID)
	}
	if v.Severity != "HIGH" {
		t.Errorf("expected Severity == 'HIGH', got %q", v.Severity)
	}
	if v.Remediation == nil {
		t.Fatal("expected non-nil Remediation")
	}

	expectedPath := []string{"https_traffic_only_enabled"}
	if !reflect.DeepEqual(v.Remediation.AttributePath, expectedPath) {
		t.Errorf("expected Remediation.AttributePath %v, got %v", expectedPath, v.Remediation.AttributePath)
	}
	if v.Remediation.SuggestedVal != true {
		t.Errorf("expected SuggestedVal == true, got %v", v.Remediation.SuggestedVal)
	}
}

func TestEvaluatePlan_GCP_StorageUBLA(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_ml_gcp.json")
	snapshot, err := p.ParsePlanFile(ctx, planPath, "repo-ml-gcp")
	if err != nil {
		t.Fatalf("ParsePlanFile failed: %v", err)
	}

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	eval := engine.NewEvaluator()

	res, err := eval.EvaluatePlan(ctx, []string{policyPath}, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan returned unexpected error: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil EvalResult")
	}

	if res.Passed {
		t.Errorf("expected Passed == false, got true")
	}
	if res.TotalResources != 2 {
		t.Errorf("expected TotalResources == 2, got %d", res.TotalResources)
	}
	if len(res.Violations) != 1 {
		t.Fatalf("expected exactly 1 violation, got %d: %+v", len(res.Violations), res.Violations)
	}

	v := res.Violations[0]
	if v.ResourceAddress != "google_storage_bucket.open_training_data" {
		t.Errorf("expected ResourceAddress == 'google_storage_bucket.open_training_data', got %q", v.ResourceAddress)
	}
	if v.RuleID != "GCP-STORAGE-UBLA-001" {
		t.Errorf("expected RuleID == 'GCP-STORAGE-UBLA-001', got %q", v.RuleID)
	}
	if v.Severity != "MEDIUM" {
		t.Errorf("expected Severity == 'MEDIUM', got %q", v.Severity)
	}
	if v.Remediation == nil {
		t.Fatal("expected non-nil Remediation")
	}

	expectedPath := []string{"uniform_bucket_level_access"}
	if !reflect.DeepEqual(v.Remediation.AttributePath, expectedPath) {
		t.Errorf("expected Remediation.AttributePath %v, got %v", expectedPath, v.Remediation.AttributePath)
	}
	if v.Remediation.SuggestedVal != true {
		t.Errorf("expected SuggestedVal == true, got %v", v.Remediation.SuggestedVal)
	}
}

func TestEvaluatePlan_DualEnvelopeCompatibility(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_data_azure.json")
	snapshot, err := p.ParsePlanFile(ctx, planPath, "repo-data-azure")
	if err != nil {
		t.Fatalf("ParsePlanFile failed: %v", err)
	}

	tmpDir := t.TempDir()

	// Direct model style: rc.after.https_traffic_only_enabled
	directPolicyContent := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.after.https_traffic_only_enabled == false
	violation := {
		"rule_id": "AZURE-DIRECT-001",
		"severity": "HIGH",
		"message": sprintf("Direct model style flag: %s", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	directPolicyPath := filepath.Join(tmpDir, "direct_style.rego")
	if err := os.WriteFile(directPolicyPath, []byte(directPolicyContent), 0644); err != nil {
		t.Fatalf("failed to write direct policy: %v", err)
	}

	// Change envelope style: rc.change.after.https_traffic_only_enabled
	changePolicyContent := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after.https_traffic_only_enabled == false
	violation := {
		"rule_id": "AZURE-CHANGE-001",
		"severity": "HIGH",
		"message": sprintf("Change envelope style flag: %s", [rc.address]),
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	changePolicyPath := filepath.Join(tmpDir, "change_style.rego")
	if err := os.WriteFile(changePolicyPath, []byte(changePolicyContent), 0644); err != nil {
		t.Fatalf("failed to write change policy: %v", err)
	}

	eval := engine.NewEvaluator()

	// Evaluate direct model style
	resDirect, err := eval.EvaluatePlan(ctx, []string{directPolicyPath}, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan (direct style) failed: %v", err)
	}
	if len(resDirect.Violations) != 1 {
		t.Fatalf("expected 1 violation in direct style, got %d", len(resDirect.Violations))
	}
	if resDirect.Violations[0].ResourceAddress != "azurerm_storage_account.insecure_transfer" {
		t.Errorf("expected direct style violation on insecure_transfer, got %s", resDirect.Violations[0].ResourceAddress)
	}

	// Evaluate change envelope style
	resChange, err := eval.EvaluatePlan(ctx, []string{changePolicyPath}, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan (change style) failed: %v", err)
	}
	if len(resChange.Violations) != 1 {
		t.Fatalf("expected 1 violation in change style, got %d", len(resChange.Violations))
	}
	if resChange.Violations[0].ResourceAddress != "azurerm_storage_account.insecure_transfer" {
		t.Errorf("expected change style violation on insecure_transfer, got %s", resChange.Violations[0].ResourceAddress)
	}
}

func TestEvaluatePlan_CleanPassingSnapshot(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	cleanSnapshot := &model.PlanSnapshot{
		SnapshotID:   "snap-clean-01",
		RepoName:     "clean-repo",
		TerraformVer: "1.9.0",
		SourcePath:   "testdata/clean.json",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_s3_bucket.compliant_audit_logs",
				Type:         "aws_s3_bucket",
				Name:         "compliant_audit_logs",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After: map[string]any{
					"bucket": "company-audit-logs",
					"server_side_encryption_configuration": []any{
						map[string]any{
							"rule": []any{
								map[string]any{
									"apply_server_side_encryption_by_default": []any{
										map[string]any{
											"kms_master_key_id": "arn:aws:kms:us-east-1:111122223333:key/123",
											"sse_algorithm":     "aws:kms",
										},
									},
								},
							},
						},
					},
				},
			},
			{
				Address:      "azurerm_storage_account.compliant_lake",
				Type:         "azurerm_storage_account",
				Name:         "compliant_lake",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create"},
				After: map[string]any{
					"account_replication_type":   "GRS",
					"account_tier":               "Standard",
					"https_traffic_only_enabled": true,
					"name":                       "datalakeprod",
				},
			},
		},
	}

	eval := engine.NewEvaluator()
	res, err := eval.EvaluatePlan(ctx, []string{policyPath}, cleanSnapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan failed: %v", err)
	}
	if !res.Passed {
		t.Errorf("expected Passed == true for clean snapshot, got false with violations: %+v", res.Violations)
	}
	if len(res.Violations) != 0 {
		t.Errorf("expected 0 violations for clean snapshot, got %d", len(res.Violations))
	}
	if res.TotalResources != 2 {
		t.Errorf("expected TotalResources == 2, got %d", res.TotalResources)
	}
}

func TestEvaluatePlan_DeterministicSorting(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	// Create snapshot with resources intentionally out of alphabetical order
	shuffledSnapshot := &model.PlanSnapshot{
		SnapshotID:   "snap-shuffled-01",
		RepoName:     "multi-cloud-repo",
		TerraformVer: "1.9.0",
		SourcePath:   "testdata/shuffled.json",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "google_storage_bucket.open_training_data",
				Type:         "google_storage_bucket",
				Name:         "open_training_data",
				ProviderName: "registry.terraform.io/hashicorp/google",
				Actions:      []string{"create"},
				After: map[string]any{
					"name":                        "ml-training-raw",
					"uniform_bucket_level_access": false,
				},
			},
			{
				Address:      "azurerm_storage_account.insecure_transfer",
				Type:         "azurerm_storage_account",
				Name:         "insecure_transfer",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create"},
				After: map[string]any{
					"name":                       "insecuretransfer",
					"https_traffic_only_enabled": false,
				},
			},
			{
				Address:      "aws_s3_bucket.unencrypted_reports",
				Type:         "aws_s3_bucket",
				Name:         "unencrypted_reports",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After: map[string]any{
					"bucket": "company-unencrypted-reports",
				},
			},
		},
	}

	eval := engine.NewEvaluator()
	res, err := eval.EvaluatePlan(ctx, []string{policyPath}, shuffledSnapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan failed: %v", err)
	}
	if res.Passed {
		t.Fatalf("expected Passed == false, got true")
	}
	if len(res.Violations) != 3 {
		t.Fatalf("expected 3 violations, got %d: %+v", len(res.Violations), res.Violations)
	}

	// Verify strictly sorted: aws < azurerm < google
	expectedAddresses := []string{
		"aws_s3_bucket.unencrypted_reports",
		"azurerm_storage_account.insecure_transfer",
		"google_storage_bucket.open_training_data",
	}

	for i, expected := range expectedAddresses {
		if res.Violations[i].ResourceAddress != expected {
			t.Errorf("violation[%d] expected address %q, got %q", i, expected, res.Violations[i].ResourceAddress)
		}
	}
}

func TestEvaluatePlan_NilSnapshotError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	eval := engine.NewEvaluator()

	_, err := eval.EvaluatePlan(ctx, []string{policyPath}, nil)
	if err == nil {
		t.Fatal("expected error with nil snapshot, got nil")
	}
	if !strings.Contains(err.Error(), "plan snapshot cannot be nil") {
		t.Errorf("expected error message to contain 'plan snapshot cannot be nil', got %q", err.Error())
	}
}

func TestEvaluatePlan_EmptyPoliciesError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_data_azure.json")
	snapshot, err := p.ParsePlanFile(ctx, planPath, "repo-data-azure")
	if err != nil {
		t.Fatalf("ParsePlanFile failed: %v", err)
	}

	eval := engine.NewEvaluator()
	_, err = eval.EvaluatePlan(ctx, []string{}, snapshot)
	if err == nil {
		t.Fatal("expected error with empty policyPaths, got nil")
	}
	if !strings.Contains(err.Error(), "at least one policy path must be provided") {
		t.Errorf("expected error message to contain 'at least one policy path must be provided', got %q", err.Error())
	}
}

func TestEvaluatePlan_ContextCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	p := parser.NewParser()
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_data_azure.json")
	snapshot, err := p.ParsePlanFile(context.Background(), planPath, "repo-data-azure")
	if err != nil {
		t.Fatalf("ParsePlanFile failed: %v", err)
	}

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	eval := engine.NewEvaluator()

	_, err = eval.EvaluatePlan(ctx, []string{policyPath}, snapshot)
	if err == nil {
		t.Fatal("expected error with cancelled context, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected error to be context.Canceled, got %v", err)
	}
}

func TestEvaluatePlan_ResourceReplacement_CaughtByPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	replaceSnapshot := &model.PlanSnapshot{
		SnapshotID:   "snap-replace-01",
		RepoName:     "replace-repo",
		TerraformVer: "1.9.0",
		SourcePath:   "testdata/replace.json",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_s3_bucket.replaced_default",
				Type:         "aws_s3_bucket",
				Name:         "replaced_default",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"delete", "create"},
				After: map[string]any{
					"bucket": "unencrypted-replaced-bucket",
				},
			},
			{
				Address:      "azurerm_storage_account.replaced_cbd",
				Type:         "azurerm_storage_account",
				Name:         "replaced_cbd",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create", "delete"},
				After: map[string]any{
					"name":                       "replacedcbdstorage",
					"https_traffic_only_enabled": false,
				},
			},
		},
	}

	eval := engine.NewEvaluator()
	res, err := eval.EvaluatePlan(ctx, []string{policyPath}, replaceSnapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan failed: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil EvalResult")
	}
	if res.Passed {
		t.Errorf("expected Passed == false for non-compliant replaced resources, got true")
	}
	if len(res.Violations) != 2 {
		t.Fatalf("expected 2 violations for both replaced resources, got %d: %+v", len(res.Violations), res.Violations)
	}

	if res.Violations[0].ResourceAddress != "aws_s3_bucket.replaced_default" || res.Violations[0].RuleID != "AWS-S3-ENCRYPT-001" {
		t.Errorf("unexpected violation[0]: %+v", res.Violations[0])
	}
	if res.Violations[1].ResourceAddress != "azurerm_storage_account.replaced_cbd" || res.Violations[1].RuleID != "AZURE-STORAGE-HTTPS-001" {
		t.Errorf("unexpected violation[1]: %+v", res.Violations[1])
	}
}

func TestEvaluatePlan_PureDelete_ExcludedByPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	deleteSnapshot := &model.PlanSnapshot{
		SnapshotID:   "snap-delete-01",
		RepoName:     "delete-repo",
		TerraformVer: "1.9.0",
		SourcePath:   "testdata/delete.json",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_s3_bucket.deleted_unencrypted",
				Type:         "aws_s3_bucket",
				Name:         "deleted_unencrypted",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"delete"},
				After: map[string]any{
					"bucket": "deleted-unencrypted-bucket",
				},
			},
			{
				Address:      "azurerm_storage_account.deleted_insecure",
				Type:         "azurerm_storage_account",
				Name:         "deleted_insecure",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"delete"},
				After: map[string]any{
					"name":                       "deletedinsecure",
					"https_traffic_only_enabled": false,
				},
			},
			{
				Address:      "google_storage_bucket.deleted_open",
				Type:         "google_storage_bucket",
				Name:         "deleted_open",
				ProviderName: "registry.terraform.io/hashicorp/google",
				Actions:      []string{"delete"},
				After: map[string]any{
					"name":                        "deleted-open-bucket",
					"uniform_bucket_level_access": false,
				},
			},
		},
	}

	eval := engine.NewEvaluator()
	res, err := eval.EvaluatePlan(ctx, []string{policyPath}, deleteSnapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan failed: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil EvalResult")
	}
	if !res.Passed {
		t.Errorf("expected Passed == true when all resources are pure deletes, got false with violations: %+v", res.Violations)
	}
	if len(res.Violations) != 0 {
		t.Errorf("expected 0 violations for pure delete actions, got %d: %+v", len(res.Violations), res.Violations)
	}
}

func TestEvaluatePlan_QueryCachingAndConcurrentReuse(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()

	awsSnap, err := p.ParsePlanFile(ctx, filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json"), "repo-payments-aws")
	if err != nil {
		t.Fatalf("ParsePlanFile (aws) failed: %v", err)
	}
	azureSnap, err := p.ParsePlanFile(ctx, filepath.Join("..", "..", "testdata", "plans", "repo_data_azure.json"), "repo-data-azure")
	if err != nil {
		t.Fatalf("ParsePlanFile (azure) failed: %v", err)
	}
	gcpSnap, err := p.ParsePlanFile(ctx, filepath.Join("..", "..", "testdata", "plans", "repo_ml_gcp.json"), "repo-ml-gcp")
	if err != nil {
		t.Fatalf("ParsePlanFile (gcp) failed: %v", err)
	}

	snapshots := []*model.PlanSnapshot{awsSnap, azureSnap, gcpSnap}
	expectedRuleIDs := []string{"AWS-S3-ENCRYPT-001", "AZURE-STORAGE-HTTPS-001", "GCP-STORAGE-UBLA-001"}

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	eval := engine.NewEvaluator()

	const workers = 12
	const iterations = 5
	errCh := make(chan error, workers*iterations)

	for w := range workers {
		workerID := w
		go func() {
			for i := range iterations {
				idx := (workerID + i) % len(snapshots)
				snap := snapshots[idx]
				wantRule := expectedRuleIDs[idx]

				res, evalErr := eval.EvaluatePlan(ctx, []string{policyPath}, snap)
				if evalErr != nil {
					errCh <- evalErr
					continue
				}
				if res == nil || res.Passed || len(res.Violations) != 1 {
					errCh <- errors.New("unexpected evaluation result state")
					continue
				}
				if res.Violations[0].RuleID != wantRule {
					errCh <- errors.New("unexpected rule_id: got " + res.Violations[0].RuleID + ", want " + wantRule)
					continue
				}
				errCh <- nil
			}
		}()
	}

	for range workers * iterations {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent EvaluatePlan failed: %v", err)
		}
	}
}

func TestEvaluatePlan_CacheInvalidationOnFileEdit(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_data_azure.json")
	snapshot, err := p.ParsePlanFile(ctx, planPath, "repo-data-azure")
	if err != nil {
		t.Fatalf("ParsePlanFile failed: %v", err)
	}

	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "dynamic_rule.rego")

	v1Policy := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after.https_traffic_only_enabled == false
	violation := {
		"rule_id": "AZURE-CACHE-V1",
		"severity": "HIGH",
		"message": "version 1 violation",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	if err := os.WriteFile(policyPath, []byte(v1Policy), 0644); err != nil {
		t.Fatalf("failed to write v1 policy: %v", err)
	}

	eval := engine.NewEvaluator()

	res1, err := eval.EvaluatePlan(ctx, []string{policyPath}, snapshot)
	if err != nil {
		t.Fatalf("first EvaluatePlan failed: %v", err)
	}
	if len(res1.Violations) != 1 || res1.Violations[0].RuleID != "AZURE-CACHE-V1" {
		t.Fatalf("expected 1 violation with rule_id 'AZURE-CACHE-V1', got: %+v", res1.Violations)
	}

	// Overwrite the same policy file on disk with a new rule_id
	v2Policy := strings.ReplaceAll(v1Policy, "AZURE-CACHE-V1", "AZURE-CACHE-V2")
	if err := os.WriteFile(policyPath, []byte(v2Policy), 0644); err != nil {
		t.Fatalf("failed to overwrite v2 policy: %v", err)
	}

	res2, err := eval.EvaluatePlan(ctx, []string{policyPath}, snapshot)
	if err != nil {
		t.Fatalf("second EvaluatePlan after file edit failed: %v", err)
	}
	if len(res2.Violations) != 1 || res2.Violations[0].RuleID != "AZURE-CACHE-V2" {
		t.Fatalf("expected cache invalidation to produce rule_id 'AZURE-CACHE-V2', got: %+v", res2.Violations)
	}
}

func TestEvaluatePlan_ZeroValueEvaluator(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	snapshot, err := p.ParsePlanFile(ctx, planPath, "repo-payments-aws")
	if err != nil {
		t.Fatalf("ParsePlanFile failed: %v", err)
	}

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	eval := &engine.Evaluator{}

	// First call populates lazy cache on zero-value Evaluator
	res1, err := eval.EvaluatePlan(ctx, []string{policyPath}, snapshot)
	if err != nil {
		t.Fatalf("ZeroValueEvaluator first EvaluatePlan failed: %v", err)
	}
	if res1 == nil || res1.Passed || len(res1.Violations) != 1 {
		t.Fatalf("unexpected first result from zero-value Evaluator: %+v", res1)
	}

	// Second call hits populated cache on zero-value Evaluator
	res2, err := eval.EvaluatePlan(ctx, []string{policyPath}, snapshot)
	if err != nil {
		t.Fatalf("ZeroValueEvaluator second EvaluatePlan failed: %v", err)
	}
	if res2 == nil || res2.Passed || len(res2.Violations) != 1 {
		t.Fatalf("unexpected second result from zero-value Evaluator: %+v", res2)
	}
	if res2.Violations[0].RuleID != "AWS-S3-ENCRYPT-001" {
		t.Errorf("expected RuleID == 'AWS-S3-ENCRYPT-001', got %q", res2.Violations[0].RuleID)
	}
}

func TestEvaluatePlan_AfterUnknown_DualEnvelope(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tmpDir := t.TempDir()

	directPolicy := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.after_unknown.kms_master_key_id == true
	violation := {
		"rule_id": "AU-DIRECT-001",
		"severity": "MEDIUM",
		"message": "direct after_unknown key unknown",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	some ssec in rc.after_unknown.server_side_encryption_configuration
	some r in ssec.rule
	some d in r.apply_server_side_encryption_by_default
	d.kms_master_key_id == true
	violation := {
		"rule_id": "AU-NESTED-001",
		"severity": "MEDIUM",
		"message": "nested after_unknown key unknown",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.after_unknown == true
	violation := {
		"rule_id": "AU-ROOT-001",
		"severity": "HIGH",
		"message": "whole resource after_unknown",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	changePolicy := strings.ReplaceAll(directPolicy, "rc.after_unknown", "rc.change.after_unknown")

	directPath := filepath.Join(tmpDir, "direct_au.rego")
	changePath := filepath.Join(tmpDir, "change_au.rego")
	if err := os.WriteFile(directPath, []byte(directPolicy), 0644); err != nil {
		t.Fatalf("failed to write direct_au.rego: %v", err)
	}
	if err := os.WriteFile(changePath, []byte(changePolicy), 0644); err != nil {
		t.Fatalf("failed to write change_au.rego: %v", err)
	}

	snapshot := &model.PlanSnapshot{
		SnapshotID:   "au-test",
		RepoName:     "au-repo",
		TerraformVer: "1.9.0",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_s3_bucket.computed_kms",
				Type:         "aws_s3_bucket",
				Name:         "computed_kms",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After:        map[string]any{"bucket": "b1"},
				AfterUnknown: map[string]any{
					"kms_master_key_id": true,
					"server_side_encryption_configuration": []any{
						map[string]any{
							"rule": []any{
								map[string]any{
									"apply_server_side_encryption_by_default": []any{
										map[string]any{"kms_master_key_id": true},
									},
								},
							},
						},
					},
				},
			},
			{
				Address:      "azurerm_storage_account.whole_unknown",
				Type:         "azurerm_storage_account",
				Name:         "whole_unknown",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create"},
				AfterUnknown: true,
			},
		},
	}

	eval := engine.NewEvaluator()
	resDirect, err := eval.EvaluatePlan(ctx, []string{directPath}, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan (direct) failed: %v", err)
	}
	resChange, err := eval.EvaluatePlan(ctx, []string{changePath}, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan (change) failed: %v", err)
	}

	if resDirect.Passed || resChange.Passed {
		t.Fatalf("expected both direct and change policies to report violations, got passed=(%v, %v)", resDirect.Passed, resChange.Passed)
	}
	if len(resDirect.Violations) != 3 {
		t.Fatalf("expected 3 violations from direct policy, got %d: %+v", len(resDirect.Violations), resDirect.Violations)
	}
	if !reflect.DeepEqual(resDirect.Violations, resChange.Violations) {
		t.Errorf("dual-envelope mismatch:\ndirect: %+v\nchange: %+v", resDirect.Violations, resChange.Violations)
	}
}

func TestEvaluatePlan_AfterUnknown_NilAndEmptySafety(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tmpDir := t.TempDir()

	policy := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after_unknown.https_traffic_only_enabled == true
	violation := {
		"rule_id": "AU-NIL-001",
		"severity": "LOW",
		"message": "https_traffic_only_enabled is unknown",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	policyPath := filepath.Join(tmpDir, "au_nil.rego")
	if err := os.WriteFile(policyPath, []byte(policy), 0644); err != nil {
		t.Fatalf("failed to write au_nil.rego: %v", err)
	}

	snapshot := &model.PlanSnapshot{
		SnapshotID:   "au-nil-test",
		RepoName:     "au-repo",
		TerraformVer: "1.9.0",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "azurerm_storage_account.nil_au",
				Type:         "azurerm_storage_account",
				Name:         "nil_au",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create"},
				After:        map[string]any{"https_traffic_only_enabled": true},
				AfterUnknown: nil,
			},
			{
				Address:      "azurerm_storage_account.empty_au",
				Type:         "azurerm_storage_account",
				Name:         "empty_au",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create"},
				After:        map[string]any{"https_traffic_only_enabled": true},
				AfterUnknown: map[string]any{},
			},
		},
	}

	eval := engine.NewEvaluator()
	res, err := eval.EvaluatePlan(ctx, []string{policyPath}, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlan failed: %v", err)
	}
	if !res.Passed {
		t.Errorf("expected Passed == true, got false with violations: %+v", res.Violations)
	}
	if len(res.Violations) != 0 {
		t.Errorf("expected 0 violations, got %d: %+v", len(res.Violations), res.Violations)
	}
}

func TestEvaluator_FailOnSeverityAndExceptions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tmpDir := t.TempDir()

	regoPolicy := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.name == "low_bucket"
	violation := {
		"rule_id": "TEST-LOW-001",
		"severity": "LOW",
		"message": "low severity finding",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.name == "high_waived"
	violation := {
		"rule_id": "TEST-HIGH-001",
		"severity": "HIGH",
		"message": "high severity waived finding",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.name == "crit_expired"
	violation := {
		"rule_id": "TEST-CRIT-001",
		"severity": "CRITICAL",
		"message": "critical severity expired waiver finding",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	policyPath := filepath.Join(tmpDir, "governance.rego")
	if err := os.WriteFile(policyPath, []byte(regoPolicy), 0o600); err != nil {
		t.Fatalf("write regoPolicy: %v", err)
	}

	exceptionsYAML := `exceptions:
  - rule_id: TEST-HIGH-001
    resource_address: aws_s3_bucket.high_waived
    reason: Approved temporary exception
    expires: "2027-01-15"
  - rule_id: TEST-CRIT-001
    resource_address: aws_s3_bucket.crit_expired
    reason: Old waiver that lapsed
    expires: "2026-12-01"
`
	excSet, err := policy.ParseExceptionsBytes([]byte(exceptionsYAML), "exceptions.yaml")
	if err != nil {
		t.Fatalf("ParseExceptionsBytes failed: %v", err)
	}

	fixedNow := func() time.Time {
		return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	}

	makeBucket := func(name string) model.ResourceChange {
		return model.ResourceChange{
			Address:      "aws_s3_bucket." + name,
			Type:         "aws_s3_bucket",
			Name:         name,
			ProviderName: "registry.terraform.io/hashicorp/aws",
			Actions:      []string{"create"},
			After:        map[string]any{"bucket": name},
		}
	}

	// 1. LOW (unwaived) + HIGH (active waived) with FailOnSeverity=HIGH -> Passed=true.
	ev := engine.NewEvaluator(
		engine.WithFailOnSeverity("HIGH"),
		engine.WithExceptions(excSet),
		engine.WithNowFunc(fixedNow),
	)
	snapBelowAndWaived := &model.PlanSnapshot{
		SnapshotID:      "snap-below-waived",
		RepoName:        "payments-aws",
		TerraformVer:    "1.9.0",
		ResourceChanges: []model.ResourceChange{makeBucket("low_bucket"), makeBucket("high_waived")},
	}
	resPass, err := ev.EvaluatePlan(ctx, []string{policyPath}, snapBelowAndWaived)
	if err != nil {
		t.Fatalf("EvaluatePlan(below+waived) failed: %v", err)
	}
	if !resPass.Passed {
		t.Errorf("expected Passed=true when only LOW unwaived + HIGH waived exist at threshold HIGH, got false: %+v", resPass)
	}
	if resPass.FailOnSeverity != "HIGH" {
		t.Errorf("expected FailOnSeverity='HIGH', got %q", resPass.FailOnSeverity)
	}
	if len(resPass.Violations) != 1 || resPass.Violations[0].RuleID != "TEST-LOW-001" {
		t.Errorf("expected 1 unwaived LOW violation, got %+v", resPass.Violations)
	}
	if len(resPass.WaivedViolations) != 1 || resPass.WaivedViolations[0].RuleID != "TEST-HIGH-001" {
		t.Fatalf("expected 1 waived HIGH violation, got %+v", resPass.WaivedViolations)
	}
	if resPass.WaivedViolations[0].Waiver == nil || resPass.WaivedViolations[0].Waiver.Status != model.WaiverStatusActive {
		t.Errorf("expected active WaiverInfo on WaivedViolations[0], got %+v", resPass.WaivedViolations[0].Waiver)
	}

	// 2. Adding CRITICAL (expired waiver) -> stays in Violations, Passed=false, Waiver.Status == "expired".
	snapWithExpired := &model.PlanSnapshot{
		SnapshotID:   "snap-with-expired",
		RepoName:     "payments-aws",
		TerraformVer: "1.9.0",
		ResourceChanges: []model.ResourceChange{
			makeBucket("low_bucket"),
			makeBucket("high_waived"),
			makeBucket("crit_expired"),
		},
	}
	resFail, err := ev.EvaluatePlan(ctx, []string{policyPath}, snapWithExpired)
	if err != nil {
		t.Fatalf("EvaluatePlan(with expired) failed: %v", err)
	}
	if resFail.Passed {
		t.Errorf("expected Passed=false with expired CRITICAL violation, got true")
	}
	if len(resFail.Violations) != 2 {
		t.Fatalf("expected 2 unwaived violations (LOW + expired CRITICAL), got %d: %+v", len(resFail.Violations), resFail.Violations)
	}
	var foundExpired bool
	for _, v := range resFail.Violations {
		if v.RuleID == "TEST-CRIT-001" {
			foundExpired = true
			if v.Waiver == nil || v.Waiver.Status != model.WaiverStatusExpired {
				t.Errorf("expected expired WaiverInfo on TEST-CRIT-001, got %+v", v.Waiver)
			} else if !strings.Contains(v.Waiver.Note, "2026-12-01") {
				t.Errorf("expected expired Note to contain 2026-12-01, got %q", v.Waiver.Note)
			}
		}
	}
	if !foundExpired {
		t.Error("did not find TEST-CRIT-001 in Violations")
	}

	// 3. Invalid threshold on Evaluator fails fast with error.
	badEv := engine.NewEvaluator(engine.WithFailOnSeverity("BOGUS"))
	if _, err := badEv.EvaluatePlan(ctx, []string{policyPath}, snapBelowAndWaived); err == nil {
		t.Error("expected error for invalid WithFailOnSeverity('BOGUS'), got nil")
	}
}

func TestEvaluatePlan_WarnEntrypointAndFailOnWarn(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policyContent := []byte(`package tfsim

import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.name == "blocked_bucket"
	v := {
		"rule_id": "TEST-DENY-001",
		"severity": "HIGH",
		"message": "Blocking deny rule",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

warn contains w if {
	some rc in input.resource_changes
	rc.name == "warn_bucket"
	w := {
		"rule_id": "TEST-WARN-001",
		"severity": "LOW",
		"message": "Advisory warning rule",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

warn contains w if {
	some rc in input.resource_changes
	rc.name == "warn_no_sev"
	w := {
		"rule_id": "TEST-WARN-002",
		"message": "Advisory warning without explicit severity",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`)
	policies := []model.PolicyContent{{Path: "mixed.rego", Content: policyContent}}

	makeBucket := func(name string) model.ResourceChange {
		return model.ResourceChange{
			Address:      "aws_s3_bucket." + name,
			Type:         "aws_s3_bucket",
			Name:         name,
			ProviderName: "registry.terraform.io/hashicorp/aws",
			Actions:      []string{"create"},
			After:        map[string]any{"bucket": name},
		}
	}

	warnOnlySnap := &model.PlanSnapshot{
		SnapshotID:      "snap-warn-only",
		RepoName:        "platform-aws",
		TerraformVer:    "1.9.0",
		ResourceChanges: []model.ResourceChange{makeBucket("warn_bucket"), makeBucket("warn_no_sev")},
	}

	// 1. Default evaluator passes on warnings and populates Warnings separately from Violations.
	evDefault := engine.NewEvaluator()
	resDefault, err := evDefault.EvaluatePlanContents(ctx, policies, warnOnlySnap)
	if err != nil {
		t.Fatalf("EvaluatePlanContents(default) failed: %v", err)
	}
	if !resDefault.Passed {
		t.Errorf("expected Passed=true when only warnings fire by default, got false")
	}
	if resDefault.FailOnWarn {
		t.Errorf("expected FailOnWarn=false by default, got true")
	}
	if len(resDefault.Violations) != 0 {
		t.Errorf("expected 0 violations, got %d", len(resDefault.Violations))
	}
	if len(resDefault.Warnings) != 2 {
		t.Fatalf("expected 2 warnings, got %d: %+v", len(resDefault.Warnings), resDefault.Warnings)
	}
	if resDefault.Warnings[1].Severity != "WARNING" {
		t.Errorf("expected default severity 'WARNING' when omitted on warn rule, got %q", resDefault.Warnings[1].Severity)
	}

	// 2. WithFailOnWarn(true) fails when unwaived warnings fire.
	evFailWarn := engine.NewEvaluator(engine.WithFailOnWarn(true))
	resFailWarn, err := evFailWarn.EvaluatePlanContents(ctx, policies, warnOnlySnap)
	if err != nil {
		t.Fatalf("EvaluatePlanContents(failOnWarn) failed: %v", err)
	}
	if resFailWarn.Passed {
		t.Errorf("expected Passed=false with WithFailOnWarn(true), got true")
	}
	if !resFailWarn.FailOnWarn {
		t.Errorf("expected FailOnWarn=true, got false")
	}

	// 3. Active waivers suppress warnings and allow WithFailOnWarn(true) to pass.
	excYAML := `
exceptions:
  - rule_id: "TEST-WARN-001"
    resource_address: "aws_s3_bucket.warn_*"
    reason: "Known advisory migration"
    expires: "2027-06-01"
  - rule_id: "TEST-WARN-002"
    resource_address: "aws_s3_bucket.warn_*"
    reason: "Known advisory migration"
    expires: "2027-06-01"
`
	excSet, err := policy.ParseExceptionsBytes([]byte(excYAML), "waivers.yaml")
	if err != nil {
		t.Fatalf("ParseExceptions failed: %v", err)
	}
	evWaived := engine.NewEvaluator(
		engine.WithFailOnWarn(true),
		engine.WithExceptions(excSet),
		engine.WithNowFunc(func() time.Time { return time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC) }),
	)
	resWaived, err := evWaived.EvaluatePlanContents(ctx, policies, warnOnlySnap)
	if err != nil {
		t.Fatalf("EvaluatePlanContents(waived) failed: %v", err)
	}
	if !resWaived.Passed {
		t.Errorf("expected Passed=true when all warnings are actively waived under --fail-on-warn, got false")
	}
	if len(resWaived.Warnings) != 0 || len(resWaived.WaivedWarnings) != 2 {
		t.Errorf("expected 0 unwaived warnings and 2 waived warnings, got %d / %d", len(resWaived.Warnings), len(resWaived.WaivedWarnings))
	}

	// 4. Expired waiver keeps warning active and fails under WithFailOnWarn(true).
	evExpired := engine.NewEvaluator(
		engine.WithFailOnWarn(true),
		engine.WithExceptions(excSet),
		engine.WithNowFunc(func() time.Time { return time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC) }),
	)
	resExpired, err := evExpired.EvaluatePlanContents(ctx, policies, warnOnlySnap)
	if err != nil {
		t.Fatalf("EvaluatePlanContents(expired) failed: %v", err)
	}
	if resExpired.Passed {
		t.Errorf("expected Passed=false when warning waiver is expired under --fail-on-warn, got true")
	}
	if len(resExpired.Warnings) != 2 || resExpired.Warnings[0].Waiver == nil || resExpired.Warnings[0].Waiver.Status != model.WaiverStatusExpired {
		t.Errorf("expected expired waiver annotation on warnings, got %+v", resExpired.Warnings)
	}

	// 5. Mixed deny + warn populates both Violations and Warnings cleanly.
	mixedSnap := &model.PlanSnapshot{
		SnapshotID:      "snap-mixed",
		RepoName:        "platform-aws",
		TerraformVer:    "1.9.0",
		ResourceChanges: []model.ResourceChange{makeBucket("blocked_bucket"), makeBucket("warn_bucket")},
	}
	resMixed, err := evDefault.EvaluatePlanContents(ctx, policies, mixedSnap)
	if err != nil {
		t.Fatalf("EvaluatePlanContents(mixed) failed: %v", err)
	}
	if resMixed.Passed {
		t.Errorf("expected Passed=false for mixed plan with deny violation, got true")
	}
	if len(resMixed.Violations) != 1 || resMixed.Violations[0].RuleID != "TEST-DENY-001" {
		t.Errorf("expected 1 deny violation, got %+v", resMixed.Violations)
	}
	if len(resMixed.Warnings) != 1 || resMixed.Warnings[0].RuleID != "TEST-WARN-001" {
		t.Errorf("expected 1 warning, got %+v", resMixed.Warnings)
	}
}

func TestEvaluator_WithRuleFilter_BeforeGovernanceAndCachePreserved(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	planPath := filepath.Join("..", "..", "testdata", "starter_pack_fixtures", "fail", "aws_fail.json")
	snapshot, err := p.ParsePlanFile(ctx, planPath, "aws-fail")
	if err != nil {
		t.Fatalf("ParsePlanFile failed: %v", err)
	}
	awsPolicies, err := policy.LoadPolicies(nil, []string{"aws"})
	if err != nil {
		t.Fatalf("LoadPolicies(aws) failed: %v", err)
	}

	// 1. Include aws-s3-* and exclude aws-s3-versioning: keeps 5 S3 rules x 2 resources = 10 violations.
	filter, err := policy.NewRuleFilter([]string{"aws-s3-*"}, []string{"aws-s3-versioning"})
	if err != nil {
		t.Fatalf("NewRuleFilter failed: %v", err)
	}

	compileCount := 0
	ev := engine.NewEvaluator(engine.WithRuleFilter(filter))
	ev.SetCompileHookForTest(func() {
		compileCount++
	})

	res1, err := ev.EvaluatePlanContents(ctx, awsPolicies, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlanContents failed: %v", err)
	}
	if res1.Passed {
		t.Error("expected Passed=false for filtered S3 violations")
	}
	if len(res1.Violations) != 10 {
		t.Fatalf("expected 10 violations (5 S3 rules x 2), got %d", len(res1.Violations))
	}
	for _, v := range res1.Violations {
		if !strings.HasPrefix(v.RuleID, "aws-s3-") {
			t.Errorf("unexpected non-S3 violation %q", v.RuleID)
		}
		if v.RuleID == "aws-s3-versioning" {
			t.Errorf("excluded rule aws-s3-versioning should have been filtered out")
		}
	}

	// Re-evaluating with the same policies must hit the query cache (compileCount stays 1).
	res2, err := ev.EvaluatePlanContents(ctx, awsPolicies, snapshot)
	if err != nil {
		t.Fatalf("second EvaluatePlanContents failed: %v", err)
	}
	if compileCount != 1 {
		t.Errorf("expected 1 cold compile (cache hit on second call), got %d", compileCount)
	}
	if len(res2.Violations) != len(res1.Violations) {
		t.Errorf("expected identical violation count on cached run, got %d vs %d", len(res2.Violations), len(res1.Violations))
	}

	// 2. Skip all HIGH/CRITICAL rules and set fail-on-severity HIGH -> Passed=true before exit calculation.
	skipHighCrit, err := policy.NewRuleFilter(nil, []string{
		"aws-rds-encrypt",
		"aws-rds-public",
		"aws-s3-pab-*",
		"aws-s3-sse-kms",
		"aws-ebs-encrypt",
		"aws-cloudtrail-log-validation",
		"aws-cloudwatch-log-retention",
	})
	if err != nil {
		t.Fatalf("NewRuleFilter failed: %v", err)
	}
	evGovernance := engine.NewEvaluator(
		engine.WithRuleFilter(skipHighCrit),
		engine.WithFailOnSeverity(model.SeverityHigh),
	)
	resGov, err := evGovernance.EvaluatePlanContents(ctx, awsPolicies, snapshot)
	if err != nil {
		t.Fatalf("EvaluatePlanContents with governance failed: %v", err)
	}
	if !resGov.Passed {
		t.Errorf("expected Passed=true when all HIGH/CRITICAL rules are skipped, got Passed=false with %d violations", len(resGov.Violations))
	}
	if len(resGov.Violations) == 0 {
		t.Error("expected remaining LOW/MEDIUM violations to still be reported")
	}
}
