package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justr00t/tf-sim/internal/model"
)

const compliantPlanJSON = `{
  "format_version": "1.2",
  "terraform_version": "1.8.0",
  "resource_changes": [
    {
      "address": "azurerm_storage_account.compliant_lake",
      "mode": "managed",
      "type": "azurerm_storage_account",
      "name": "compliant_lake",
      "provider_name": "registry.terraform.io/hashicorp/azurerm",
      "change": {
        "actions": ["create"],
        "before": null,
        "after": {
          "name": "datalakeprod",
          "https_traffic_only_enabled": true
        }
      }
    }
  ]
}`

// TestCLI_Verify_ValidPolicy tests `tf-sim verify` against the valid multi-cloud policy and schema.
func TestCLI_Verify_ValidPolicy(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")

	code := Execute(ctx, []string{
		"verify",
		"--policy", policyPath,
		"--schema", schemaPath,
		"--format", "json",
	}, &stdout, &stderr)

	if code != ExitOK {
		t.Fatalf("expected ExitOK (%d), got %d; stderr: %s; stdout: %s", ExitOK, code, stderr.String(), stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("expected empty stderr, got: %s", stderr.String())
	}

	var res model.VerificationResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("failed to unmarshal VerificationResult JSON: %v\nOutput: %s", err, stdout.String())
	}
	if !res.Valid {
		t.Errorf("expected res.Valid == true, got false (diagnostics: %+v)", res.Diagnostics)
	}
}

// TestCLI_Verify_BrokenFailOpenPolicy tests `tf-sim verify` against a fail-open policy containing an attribute typo.
func TestCLI_Verify_BrokenFailOpenPolicy(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	policyPath := filepath.Join("..", "..", "testdata", "policies", "broken_fail_open.rego")
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")

	code := Execute(ctx, []string{
		"verify",
		"--policy", policyPath,
		"--schema", schemaPath,
		"--format", "table",
	}, &stdout, &stderr)

	if code != ExitViolation {
		t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s; stdout: %s", ExitViolation, code, stderr.String(), stdout.String())
	}

	out := stdout.String()
	if !strings.Contains(out, "https_only_enabled") {
		t.Errorf("expected stdout to contain diagnostic for 'https_only_enabled', got:\n%s", out)
	}
	if !strings.Contains(out, "azurerm_storage_account") {
		t.Errorf("expected stdout to contain 'azurerm_storage_account', got:\n%s", out)
	}
}

// TestCLI_Eval_ViolationsAndClean tests `tf-sim eval` on both non-compliant and compliant Terraform plans.
func TestCLI_Eval_ViolationsAndClean(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	t.Run("NonCompliantPlan_ReturnsExitViolation", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")

		code := Execute(ctx, []string{
			"eval",
			"--policy", policyPath,
			"--plan", planPath,
			"--format", "table",
		}, &stdout, &stderr)

		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s", ExitViolation, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "AWS-S3-ENCRYPT-001") {
			t.Errorf("expected stdout to report AWS-S3-ENCRYPT-001, got:\n%s", stdout.String())
		}
	})

	t.Run("CompliantPlan_ReturnsExitOK", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		tmpDir := t.TempDir()
		planPath := filepath.Join(tmpDir, "compliant_plan.json")
		if err := os.WriteFile(planPath, []byte(compliantPlanJSON), 0o600); err != nil {
			t.Fatalf("failed to write compliant plan: %v", err)
		}

		code := Execute(ctx, []string{
			"eval",
			"--policy", policyPath,
			"--plan", planPath,
			"--repo", "compliant-repo",
			"--format", "json",
		}, &stdout, &stderr)

		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s", ExitOK, code, stderr.String())
		}

		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("failed to unmarshal EvalResult JSON: %v", err)
		}
		if !res.Passed || len(res.Violations) != 0 {
			t.Errorf("expected Passed == true and 0 violations, got: %+v", res)
		}
	})
}

// TestCLI_Backtest_MultiCloudCorpus tests `tf-sim backtest` against the multi-cloud corpus and a clean corpus.
func TestCLI_Backtest_MultiCloudCorpus(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	t.Run("MultiCloudCorpus_Blocked", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		plansDir := filepath.Join("..", "..", "testdata", "plans")

		code := Execute(ctx, []string{
			"backtest",
			"--policy", policyPath,
			"--plans-dir", plansDir,
			"--concurrency", "2",
			"--format", "json",
		}, &stdout, &stderr)

		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s", ExitViolation, code, stderr.String())
		}

		var rep model.BlastRadiusReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("failed to unmarshal BlastRadiusReport JSON: %v\nOutput: %s", err, stdout.String())
		}
		if rep.TotalReposAnalyzed != 3 {
			t.Errorf("expected TotalReposAnalyzed == 3, got %d", rep.TotalReposAnalyzed)
		}
		if rep.BlockedPlansCount != 3 {
			t.Errorf("expected BlockedPlansCount == 3, got %d", rep.BlockedPlansCount)
		}
		if rep.TotalViolations != 3 {
			t.Errorf("expected TotalViolations == 3, got %d", rep.TotalViolations)
		}
	})

	t.Run("CompliantCorpus_Clean", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		tmpDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmpDir, "clean_repo.json"), []byte(compliantPlanJSON), 0o600); err != nil {
			t.Fatalf("failed to write clean_repo.json: %v", err)
		}

		code := Execute(ctx, []string{
			"backtest",
			"--policy", policyPath,
			"--plans-dir", tmpDir,
			"--format", "json",
		}, &stdout, &stderr)

		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s", ExitOK, code, stderr.String())
		}
	})
}

// TestCLI_Remediate_DryRunAndWrite tests `tf-sim remediate` both in default dry-run mode and with `--write`.
func TestCLI_Remediate_DryRunAndWrite(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	t.Run("DryRun_Markdown_DoesNotModifyDisk", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
		tfDir := filepath.Join("..", "..", "testdata", "repos", "payments-aws")
		tfFile := filepath.Join(tfDir, "main.tf")

		beforeBytes, err := os.ReadFile(tfFile)
		if err != nil {
			t.Fatalf("failed to read %s before test: %v", tfFile, err)
		}

		code := Execute(ctx, []string{
			"remediate",
			"--policy", policyPath,
			"--plan", planPath,
			"--tf-dir", tfDir,
			"--format", "markdown",
		}, &stdout, &stderr)

		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s", ExitOK, code, stderr.String())
		}

		out := stdout.String()
		if !strings.Contains(out, "```diff") {
			t.Errorf("expected markdown output to contain ```diff fenced block, got:\n%s", out)
		}
		if !strings.Contains(out, `sse_algorithm = "aws:kms"`) {
			t.Errorf("expected diff output to contain sse_algorithm = \"aws:kms\", got:\n%s", out)
		}

		afterBytes, err := os.ReadFile(tfFile)
		if err != nil {
			t.Fatalf("failed to read %s after test: %v", tfFile, err)
		}
		if !bytes.Equal(beforeBytes, afterBytes) {
			t.Errorf("dry-run remediate unexpectedly modified %s on disk", tfFile)
		}
	})

	t.Run("WriteInPlace_UpdatesHCLFile", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		planPath := filepath.Join("..", "..", "testdata", "plans", "repo_data_azure.json")
		srcTfFile := filepath.Join("..", "..", "testdata", "repos", "data-azure", "main.tf")

		srcBytes, err := os.ReadFile(srcTfFile)
		if err != nil {
			t.Fatalf("failed to read %s: %v", srcTfFile, err)
		}

		tmpDir := t.TempDir()
		dstTfFile := filepath.Join(tmpDir, "main.tf")
		if err := os.WriteFile(dstTfFile, srcBytes, 0o600); err != nil {
			t.Fatalf("failed to write temp main.tf: %v", err)
		}

		code := Execute(ctx, []string{
			"remediate",
			"--policy", policyPath,
			"--plan", planPath,
			"--tf-dir", tmpDir,
			"--write",
			"--format", "json",
		}, &stdout, &stderr)

		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s", ExitOK, code, stderr.String())
		}

		updatedBytes, err := os.ReadFile(dstTfFile)
		if err != nil {
			t.Fatalf("failed to read updated main.tf: %v", err)
		}
		if strings.Contains(string(updatedBytes), "https_traffic_only_enabled = false") {
			t.Errorf("expected https_traffic_only_enabled = false to be remediated on disk, got:\n%s", string(updatedBytes))
		}
		if !strings.Contains(string(updatedBytes), "https_traffic_only_enabled = true") {
			t.Errorf("expected https_traffic_only_enabled = true on disk, got:\n%s", string(updatedBytes))
		}
	})
}

// TestCLI_MissingRequiredFlags validates that omitting required CLI flags returns ExitError (2).
func TestCLI_MissingRequiredFlags(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")

	tests := []struct {
		name string
		args []string
	}{
		{
			name: "Verify_MissingPolicy",
			args: []string{"verify"},
		},
		{
			name: "Eval_MissingPlan",
			args: []string{"eval", "--policy", policyPath},
		},
		{
			name: "Eval_MissingPolicy",
			args: []string{"eval", "--plan", planPath},
		},
		{
			name: "Backtest_MissingPlansDir",
			args: []string{"backtest", "--policy", policyPath},
		},
		{
			name: "Remediate_MissingTfDir",
			args: []string{"remediate", "--policy", policyPath, "--plan", planPath},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, tc.args, &stdout, &stderr)
			if code != ExitError {
				t.Errorf("expected ExitError (%d) for %v, got %d", ExitError, tc.args, code)
			}
			if stderr.Len() == 0 {
				t.Errorf("expected non-empty error message on stderr for %v", tc.args)
			}
		})
	}
}

// TestCLI_UnsupportedFormatAndMissingFiles validates that bad format flags or unreadable files return ExitError (2).
func TestCLI_UnsupportedFormatAndMissingFiles(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")

	tests := []struct {
		name string
		args []string
	}{
		{
			name: "Verify_UnsupportedFormatYAML",
			args: []string{"verify", "--policy", policyPath, "--format", "yaml"},
		},
		{
			name: "Verify_MissingPolicyFile",
			args: []string{"verify", "--policy", "nonexistent_policy.rego"},
		},
		{
			name: "Verify_MissingSchemaFile",
			args: []string{"verify", "--policy", policyPath, "--schema", "nonexistent_schema.json"},
		},
		{
			name: "Eval_MissingPlanFile",
			args: []string{"eval", "--policy", policyPath, "--plan", "nonexistent_plan.json"},
		},
		{
			name: "Eval_UnsupportedFormatYAML",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--format", "yaml"},
		},
		{
			name: "Backtest_MissingPlansDir",
			args: []string{"backtest", "--policy", policyPath, "--plans-dir", "nonexistent_dir"},
		},
		{
			name: "Remediate_MissingTfDir",
			args: []string{"remediate", "--policy", policyPath, "--plan", planPath, "--tf-dir", "nonexistent_tf_dir"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, tc.args, &stdout, &stderr)
			if code != ExitError {
				t.Errorf("expected ExitError (%d) for %v, got %d", ExitError, tc.args, code)
			}
		})
	}
}

// TestCLI_HelpAndUnknownCommand tests `--help` and unknown subcommands.
func TestCLI_HelpAndUnknownCommand(t *testing.T) {
	ctx := context.Background()

	t.Run("HelpFlag_ReturnsExitOK", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"--help"}, &stdout, &stderr)
		if code != ExitOK {
			t.Errorf("expected ExitOK (%d) for --help, got %d", ExitOK, code)
		}
		if !strings.Contains(stdout.String(), "tf-sim") {
			t.Errorf("expected help output to mention tf-sim, got:\n%s", stdout.String())
		}
	})

	t.Run("UnknownCommand_ReturnsExitError", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"unknown-subcommand"}, &stdout, &stderr)
		if code != ExitError {
			t.Errorf("expected ExitError (%d) for unknown-subcommand, got %d", ExitError, code)
		}
	})
}

// TestCLI_Verify_MultiFilePolicies tests `tf-sim verify` with multiple `--policy` flags.
func TestCLI_Verify_MultiFilePolicies(t *testing.T) {
	ctx := context.Background()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")

	validHelpers := `package tfsim

import rego.v1

is_delete(rc) if {
	rc.change.actions == ["delete"]
}

has_s3_encryption(rc) if {
	some ssec in rc.change.after.server_side_encryption_configuration
	some r in ssec.rule
	some d in r.apply_server_side_encryption_by_default
	d.sse_algorithm in ["aws:kms", "AES256"]
}
`

	rulesContent := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	not is_delete(rc)
	not has_s3_encryption(rc)
	violation := {
		"rule_id": "AWS-S3-MULTI-CLI-001",
		"severity": "HIGH",
		"message": "S3 bucket missing encryption",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": [
				"server_side_encryption_configuration",
				"rule",
				"apply_server_side_encryption_by_default",
				"sse_algorithm",
			],
			"suggested_value": "aws:kms",
		},
	}
}
`

	t.Run("ValidMultiFilePolicies_ReturnsExitOK", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		tmpDir := t.TempDir()
		helpersPath := filepath.Join(tmpDir, "helpers.rego")
		rulesPath := filepath.Join(tmpDir, "rules.rego")
		if err := os.WriteFile(helpersPath, []byte(validHelpers), 0o600); err != nil {
			t.Fatalf("failed to write helpers.rego: %v", err)
		}
		if err := os.WriteFile(rulesPath, []byte(rulesContent), 0o600); err != nil {
			t.Fatalf("failed to write rules.rego: %v", err)
		}

		code := Execute(ctx, []string{
			"verify",
			"--policy", helpersPath,
			"--policy", rulesPath,
			"--schema", schemaPath,
			"--format", "json",
		}, &stdout, &stderr)

		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s; stdout: %s", ExitOK, code, stderr.String(), stdout.String())
		}

		var res model.VerificationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("failed to unmarshal VerificationResult JSON: %v\nOutput: %s", err, stdout.String())
		}
		if !res.Valid || len(res.Diagnostics) != 0 {
			t.Errorf("expected Valid == true and 0 diagnostics, got: %+v", res)
		}
	})

	t.Run("BrokenHelperInMultiFileBundle_ReturnsExitViolation", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		tmpDir := t.TempDir()
		helpersPath := filepath.Join(tmpDir, "helpers.rego")
		rulesPath := filepath.Join(tmpDir, "rules.rego")

		brokenHelpers := strings.ReplaceAll(validHelpers, "sse_algorithm", "sse_algorithm_typo")
		if err := os.WriteFile(helpersPath, []byte(brokenHelpers), 0o600); err != nil {
			t.Fatalf("failed to write broken helpers.rego: %v", err)
		}
		if err := os.WriteFile(rulesPath, []byte(rulesContent), 0o600); err != nil {
			t.Fatalf("failed to write rules.rego: %v", err)
		}

		code := Execute(ctx, []string{
			"verify",
			"--policy", helpersPath,
			"--policy", rulesPath,
			"--schema", schemaPath,
			"--format", "json",
		}, &stdout, &stderr)

		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s; stdout: %s", ExitViolation, code, stderr.String(), stdout.String())
		}

		var res model.VerificationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("failed to unmarshal VerificationResult JSON: %v\nOutput: %s", err, stdout.String())
		}
		if res.Valid || len(res.Diagnostics) == 0 {
			t.Fatalf("expected Valid == false with diagnostics, got: %+v", res)
		}
		if res.Diagnostics[0].PolicyFile != helpersPath || res.Diagnostics[0].InvalidPath != "sse_algorithm_typo" {
			t.Errorf("expected diagnostic on PolicyFile %q with InvalidPath 'sse_algorithm_typo', got: %+v", helpersPath, res.Diagnostics[0])
		}
	})
}

// TestCLI_Remediate_ModuleAndForEachEndToEnd tests end-to-end `tf-sim remediate --write` with a module-scoped and count/for_each-indexed resource address.
func TestCLI_Remediate_ModuleAndForEachEndToEnd(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	tmpDir := t.TempDir()

	planJSON := `{
  "format_version": "1.2",
  "terraform_version": "1.8.0",
  "resource_changes": [
    {
      "address": "module.storage[\"us-east-1.prod\"].aws_s3_bucket.logs[0]",
      "module_address": "module.storage[\"us-east-1.prod\"]",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "logs[0]",
      "provider_name": "registry.terraform.io/hashicorp/aws",
      "change": {
        "actions": ["create"],
        "before": null,
        "after": {
          "bucket": "company-prod-logs-0",
          "server_side_encryption_configuration": []
        }
      }
    }
  ]
}`

	planPath := filepath.Join(tmpDir, "plan.json")
	if err := os.WriteFile(planPath, []byte(planJSON), 0o600); err != nil {
		t.Fatalf("failed to write plan.json: %v", err)
	}

	tfDir := filepath.Join(tmpDir, "infra")
	storageModDir := filepath.Join(tfDir, "modules", "storage")
	if err := os.MkdirAll(storageModDir, 0o755); err != nil {
		t.Fatalf("failed to mkdir storageModDir: %v", err)
	}

	rootHCL := `module "storage" {
  for_each = toset(["us-east-1.prod", "us-west-2.prod"])
  source   = "./modules/storage"
}

resource "aws_s3_bucket" "logs" {
  bucket = "root-logs-bucket"
}
`
	storageHCL := `resource "aws_s3_bucket" "logs" {
  count  = 2
  bucket = "company-prod-logs-${count.index}"
}
`

	rootTfFile := filepath.Join(tfDir, "main.tf")
	storageTfFile := filepath.Join(storageModDir, "main.tf")
	if err := os.WriteFile(rootTfFile, []byte(rootHCL), 0o600); err != nil {
		t.Fatalf("failed to write root main.tf: %v", err)
	}
	if err := os.WriteFile(storageTfFile, []byte(storageHCL), 0o600); err != nil {
		t.Fatalf("failed to write modules/storage/main.tf: %v", err)
	}

	code := Execute(ctx, []string{
		"remediate",
		"--policy", policyPath,
		"--plan", planPath,
		"--tf-dir", tfDir,
		"--write",
		"--format", "json",
	}, &stdout, &stderr)

	if code != ExitOK {
		t.Fatalf("expected ExitOK (%d), got %d; stderr: %s; stdout: %s", ExitOK, code, stderr.String(), stdout.String())
	}

	var patches []model.RemediationPatch
	if err := json.Unmarshal(stdout.Bytes(), &patches); err != nil {
		t.Fatalf("failed to unmarshal RemediationPatch slice JSON: %v\nOutput: %s", err, stdout.String())
	}
	if len(patches) != 1 {
		t.Fatalf("expected 1 RemediationPatch, got %d", len(patches))
	}
	if patches[0].FilePath != "modules/storage/main.tf" {
		t.Errorf("expected patch FilePath == \"modules/storage/main.tf\", got %q", patches[0].FilePath)
	}

	gotRootBytes, err := os.ReadFile(rootTfFile)
	if err != nil {
		t.Fatalf("failed to read root main.tf after remediate: %v", err)
	}
	if string(gotRootBytes) != rootHCL {
		t.Errorf("expected root main.tf to remain unmodified, got:\n%s", string(gotRootBytes))
	}

	gotStorageBytes, err := os.ReadFile(storageTfFile)
	if err != nil {
		t.Fatalf("failed to read modules/storage/main.tf after remediate: %v", err)
	}
	gotStorageStr := string(gotStorageBytes)
	if !strings.Contains(gotStorageStr, `sse_algorithm = "aws:kms"`) {
		t.Errorf("expected modules/storage/main.tf to contain sse_algorithm = \"aws:kms\", got:\n%s", gotStorageStr)
	}
	if !strings.Contains(gotStorageStr, "count  = 2") {
		t.Errorf("expected modules/storage/main.tf to preserve count = 2, got:\n%s", gotStorageStr)
	}
}

// TestCLI_Verify_WithPassAndFailFixtures tests `tf-sim verify` with `--pass-fixtures` and `--fail-fixtures`.
func TestCLI_Verify_WithPassAndFailFixtures(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	failFixturePath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")

	tmpDir := t.TempDir()
	passFixturePath := filepath.Join(tmpDir, "compliant_plan.json")
	if err := os.WriteFile(passFixturePath, []byte(compliantPlanJSON), 0o600); err != nil {
		t.Fatalf("failed to write compliant_plan.json: %v", err)
	}

	t.Run("MatchingPassAndFailFixtures_ReturnsExitOK", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"verify",
			"--policy", policyPath,
			"--schema", schemaPath,
			"--pass-fixtures", passFixturePath,
			"--fail-fixtures", failFixturePath,
			"--format", "json",
		}, &stdout, &stderr)

		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s; stdout: %s", ExitOK, code, stderr.String(), stdout.String())
		}
		var res model.VerificationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("failed to unmarshal VerificationResult JSON: %v", err)
		}
		if !res.Valid || len(res.Diagnostics) != 0 {
			t.Errorf("expected Valid == true and 0 diagnostics, got: %+v", res)
		}
	})

	t.Run("PassFixtureWithViolations_ReturnsExitViolation", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"verify",
			"--policy", policyPath,
			"--schema", schemaPath,
			"--pass-fixtures", failFixturePath,
			"--format", "json",
		}, &stdout, &stderr)

		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s; stdout: %s", ExitViolation, code, stderr.String(), stdout.String())
		}
		var res model.VerificationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("failed to unmarshal VerificationResult JSON: %v", err)
		}
		if res.Valid || len(res.Diagnostics) == 0 || res.Diagnostics[0].ResourceType != "fixture:pass" {
			t.Errorf("expected fixture:pass diagnostic with Valid == false, got: %+v", res)
		}
	})

	t.Run("FailFixturePassingSilently_ReturnsExitViolation", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"verify",
			"--policy", policyPath,
			"--schema", schemaPath,
			"--fail-fixtures", passFixturePath,
			"--format", "json",
		}, &stdout, &stderr)

		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s; stdout: %s", ExitViolation, code, stderr.String(), stdout.String())
		}
		var res model.VerificationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("failed to unmarshal VerificationResult JSON: %v", err)
		}
		if res.Valid || len(res.Diagnostics) == 0 || res.Diagnostics[0].ResourceType != "fixture:fail" {
			t.Errorf("expected fixture:fail diagnostic with Valid == false, got: %+v", res)
		}
	})
}

// TestCLI_AllCommands_SARIFFormat tests `--format sarif` across `verify`, `eval`, `backtest`, and `remediate`.
func TestCLI_AllCommands_SARIFFormat(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	brokenPolicyPath := filepath.Join("..", "..", "testdata", "policies", "broken_fail_open.rego")
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	plansDir := filepath.Join("..", "..", "testdata", "plans")
	tfDir := filepath.Join("..", "..", "testdata", "repos", "payments-aws")

	assertValidSARIF := func(t *testing.T, raw string, wantMinResults int) {
		t.Helper()
		var parsed struct {
			Schema  string `json:"$schema"`
			Version string `json:"version"`
			Runs    []struct {
				Tool struct {
					Driver struct {
						Name string `json:"name"`
					} `json:"driver"`
				} `json:"tool"`
				Results []map[string]any `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatalf("invalid SARIF JSON: %v\nOutput:\n%s", err, raw)
		}
		if parsed.Version != "2.1.0" {
			t.Errorf("expected SARIF version 2.1.0, got %q", parsed.Version)
		}
		if parsed.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
			t.Errorf("expected SARIF $schema https://json.schemastore.org/sarif-2.1.0.json, got %q", parsed.Schema)
		}
		if len(parsed.Runs) != 1 || parsed.Runs[0].Tool.Driver.Name != "tf-sim" {
			t.Fatalf("unexpected SARIF runs/driver: %+v", parsed.Runs)
		}
		if len(parsed.Runs[0].Results) < wantMinResults {
			t.Errorf("expected at least %d SARIF results, got %d", wantMinResults, len(parsed.Runs[0].Results))
		}
	}

	t.Run("Verify_SARIF", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"verify",
			"--policy", brokenPolicyPath,
			"--schema", schemaPath,
			"--format", "sarif",
		}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s", ExitViolation, code, stderr.String())
		}
		assertValidSARIF(t, stdout.String(), 2)
	})

	t.Run("Eval_SARIF", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"eval",
			"--policy", policyPath,
			"--plan", planPath,
			"--format", "sarif",
		}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s", ExitViolation, code, stderr.String())
		}
		assertValidSARIF(t, stdout.String(), 1)
	})

	t.Run("Backtest_SARIF", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"backtest",
			"--policy", policyPath,
			"--plans-dir", plansDir,
			"--format", "sarif",
		}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s", ExitViolation, code, stderr.String())
		}
		assertValidSARIF(t, stdout.String(), 3)
	})

	t.Run("Remediate_SARIF", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"remediate",
			"--policy", policyPath,
			"--plan", planPath,
			"--tf-dir", tfDir,
			"--format", "sarif",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s", ExitOK, code, stderr.String())
		}
		assertValidSARIF(t, stdout.String(), 1)
	})
}

// TestCLI_Verify_FixtureErrorsReturnExitError validates that missing or empty fixture directories return ExitError (2).
func TestCLI_Verify_FixtureErrorsReturnExitError(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	t.Run("NonexistentPassFixture_ReturnsExitError", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		missingPath := filepath.Join(t.TempDir(), "nonexistent_fixture.json")
		code := Execute(ctx, []string{
			"verify",
			"--policy", policyPath,
			"--pass-fixtures", missingPath,
		}, &stdout, &stderr)
		if code != ExitError {
			t.Errorf("expected ExitError (%d), got %d", ExitError, code)
		}
		if stderr.Len() == 0 {
			t.Error("expected non-empty stderr")
		}
	})

	t.Run("EmptyFailFixtureDir_ReturnsExitError", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		emptyDir := t.TempDir()
		code := Execute(ctx, []string{
			"verify",
			"--policy", policyPath,
			"--fail-fixtures", emptyDir,
		}, &stdout, &stderr)
		if code != ExitError {
			t.Errorf("expected ExitError (%d), got %d", ExitError, code)
		}
		if stderr.Len() == 0 {
			t.Error("expected non-empty stderr")
		}
	})
}

const nonCompliantNoOpPlanJSON = `{
  "format_version": "1.2",
  "terraform_version": "1.8.0",
  "resource_changes": [
    {
      "address": "azurerm_storage_account.legacy_noop",
      "mode": "managed",
      "type": "azurerm_storage_account",
      "name": "legacy_noop",
      "provider_name": "registry.terraform.io/hashicorp/azurerm",
      "change": {
        "actions": ["no-op"],
        "before": {
          "name": "legacynoop",
          "https_traffic_only_enabled": false
        },
        "after": {
          "name": "legacynoop",
          "https_traffic_only_enabled": false
        }
      }
    }
  ]
}`

const nonCompliantNoOpTF = `resource "azurerm_storage_account" "legacy_noop" {
  name                       = "legacynoop"
  https_traffic_only_enabled = false
}
`

// TestCLI_IncludeNoOp verifies --include-no-op (default false vs opt-in true) across eval, backtest, and remediate.
func TestCLI_IncludeNoOp(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	tmpDir := t.TempDir()
	plansDir := filepath.Join(tmpDir, "plans")
	if err := os.MkdirAll(plansDir, 0o755); err != nil {
		t.Fatalf("mkdir plansDir: %v", err)
	}
	planPath := filepath.Join(plansDir, "noop_plan.json")
	if err := os.WriteFile(planPath, []byte(nonCompliantNoOpPlanJSON), 0o600); err != nil {
		t.Fatalf("write noop plan: %v", err)
	}

	tfDir := filepath.Join(tmpDir, "tf")
	if err := os.MkdirAll(tfDir, 0o755); err != nil {
		t.Fatalf("mkdir tfDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tfDir, "main.tf"), []byte(nonCompliantNoOpTF), 0o600); err != nil {
		t.Fatalf("write main.tf: %v", err)
	}

	t.Run("Eval_DefaultExcludesNoOp", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"eval",
			"--policy", policyPath,
			"--plan", planPath,
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s; stdout: %s", ExitOK, code, stderr.String(), stdout.String())
		}
		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal EvalResult: %v", err)
		}
		if !res.Passed || len(res.Violations) != 0 {
			t.Errorf("expected Passed=true and 0 violations, got %+v", res)
		}
	})

	t.Run("Eval_IncludeNoOpFlagsViolation", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"eval",
			"--policy", policyPath,
			"--plan", planPath,
			"--include-no-op",
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s; stdout: %s", ExitViolation, code, stderr.String(), stdout.String())
		}
		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal EvalResult: %v", err)
		}
		if res.Passed || len(res.Violations) != 1 {
			t.Fatalf("expected Passed=false and 1 violation, got %+v", res)
		}
		if res.Violations[0].RuleID != "AZURE-STORAGE-HTTPS-001" || res.Violations[0].ResourceAddress != "azurerm_storage_account.legacy_noop" {
			t.Errorf("unexpected violation: %+v", res.Violations[0])
		}
	})

	t.Run("Backtest_DefaultExcludesNoOp", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"backtest",
			"--policy", policyPath,
			"--plans-dir", plansDir,
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s; stdout: %s", ExitOK, code, stderr.String(), stdout.String())
		}
		var rep model.BlastRadiusReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal BlastRadiusReport: %v", err)
		}
		if rep.TotalResources != 0 || rep.TotalViolations != 0 || rep.BlockedPlansCount != 0 {
			t.Errorf("expected 0 resources/violations/blocked plans, got resources=%d violations=%d blocked=%d", rep.TotalResources, rep.TotalViolations, rep.BlockedPlansCount)
		}
	})

	t.Run("Backtest_IncludeNoOpFlagsViolation", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"backtest",
			"--policy", policyPath,
			"--plans-dir", plansDir,
			"--include-no-op",
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s; stdout: %s", ExitViolation, code, stderr.String(), stdout.String())
		}
		var rep model.BlastRadiusReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal BlastRadiusReport: %v", err)
		}
		if rep.TotalResources != 1 || rep.TotalViolations != 1 || rep.BlockedPlansCount != 1 {
			t.Errorf("expected 1 resource/violation/blocked plan, got resources=%d violations=%d blocked=%d", rep.TotalResources, rep.TotalViolations, rep.BlockedPlansCount)
		}
	})

	t.Run("Remediate_DefaultExcludesNoOp", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"remediate",
			"--policy", policyPath,
			"--plan", planPath,
			"--tf-dir", tfDir,
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s; stdout: %s", ExitOK, code, stderr.String(), stdout.String())
		}
		var patches []model.RemediationPatch
		if err := json.Unmarshal(stdout.Bytes(), &patches); err != nil {
			t.Fatalf("unmarshal patches: %v", err)
		}
		if len(patches) != 0 {
			t.Errorf("expected 0 patches without --include-no-op, got %d", len(patches))
		}
	})

	t.Run("Remediate_IncludeNoOpGeneratesPatch", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"remediate",
			"--policy", policyPath,
			"--plan", planPath,
			"--tf-dir", tfDir,
			"--include-no-op",
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s; stdout: %s", ExitOK, code, stderr.String(), stdout.String())
		}
		var patches []model.RemediationPatch
		if err := json.Unmarshal(stdout.Bytes(), &patches); err != nil {
			t.Fatalf("unmarshal patches: %v", err)
		}
		if len(patches) != 1 {
			t.Fatalf("expected 1 patch with --include-no-op, got %d (%s)", len(patches), stdout.String())
		}
		if patches[0].ResourceAddress != "azurerm_storage_account.legacy_noop" {
			t.Errorf("unexpected patch resource address: %q", patches[0].ResourceAddress)
		}
	})
}

func TestCLI_Remediate_RepoRootMonorepo(t *testing.T) {
	ctx := context.Background()
	repoRoot := t.TempDir()
	layersProd := filepath.Join(repoRoot, "layers", "prod")
	modStorage := filepath.Join(repoRoot, "modules", "storage")
	for _, dir := range []string{layersProd, modStorage} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	rootTF := `resource "azurerm_storage_account" "root_acct" {
  name                       = "prodrootacct"
  https_traffic_only_enabled = false
}

module "storage" {
  source = "../../modules/storage"
}
`
	modTF := `resource "azurerm_storage_account" "this" {
  name                       = "prodstorageacct"
  https_traffic_only_enabled = false
}
`
	if err := os.WriteFile(filepath.Join(layersProd, "main.tf"), []byte(rootTF), 0o600); err != nil {
		t.Fatalf("write layers/prod/main.tf: %v", err)
	}
	if err := os.WriteFile(filepath.Join(modStorage, "main.tf"), []byte(modTF), 0o600); err != nil {
		t.Fatalf("write modules/storage/main.tf: %v", err)
	}

	planJSON := `{
  "format_version": "1.2",
  "terraform_version": "1.8.0",
  "resource_changes": [
    {
      "address": "azurerm_storage_account.root_acct",
      "mode": "managed",
      "type": "azurerm_storage_account",
      "name": "root_acct",
      "provider_name": "registry.terraform.io/hashicorp/azurerm",
      "change": {
        "actions": ["create"],
        "before": null,
        "after": {
          "name": "prodrootacct",
          "https_traffic_only_enabled": false
        }
      }
    },
    {
      "address": "module.storage.azurerm_storage_account.this",
      "mode": "managed",
      "type": "azurerm_storage_account",
      "name": "this",
      "provider_name": "registry.terraform.io/hashicorp/azurerm",
      "change": {
        "actions": ["create"],
        "before": null,
        "after": {
          "name": "prodstorageacct",
          "https_traffic_only_enabled": false
        }
      }
    }
  ]
}`
	planPath := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(planPath, []byte(planJSON), 0o600); err != nil {
		t.Fatalf("write plan.json: %v", err)
	}
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	var stdout, stderr bytes.Buffer
	code := Execute(ctx, []string{
		"remediate",
		"--policy", policyPath,
		"--plan", planPath,
		"--tf-dir", layersProd,
		"--repo-root", repoRoot,
		"--write",
		"--format", "json",
	}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("expected ExitOK (%d), got %d; stderr: %s; stdout: %s", ExitOK, code, stderr.String(), stdout.String())
	}

	var patches []model.RemediationPatch
	if err := json.Unmarshal(stdout.Bytes(), &patches); err != nil {
		t.Fatalf("unmarshal patches JSON: %v\noutput: %s", err, stdout.String())
	}
	if len(patches) != 2 {
		t.Fatalf("expected 2 patches, got %d (%s)", len(patches), stdout.String())
	}

	gotPaths := map[string]bool{}
	for _, p := range patches {
		gotPaths[p.FilePath] = true
	}
	for _, want := range []string{"layers/prod/main.tf", "modules/storage/main.tf"} {
		if !gotPaths[want] {
			t.Errorf("expected patch FilePath %q in %+v", want, patches)
		}
	}

	for _, rel := range []string{"layers/prod/main.tf", "modules/storage/main.tf"} {
		b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if !strings.Contains(string(b), "https_traffic_only_enabled = true") {
			t.Errorf("expected %s to be updated on disk, got:\n%s", rel, string(b))
		}
	}
}

func TestCLI_Remediate_InvalidRepoRootReturnsExitError(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")

	t.Run("TFDirOutsideRepoRoot", func(t *testing.T) {
		parent := t.TempDir()
		repoRoot := filepath.Join(parent, "repo")
		outsideTFDir := filepath.Join(parent, "outside")
		if err := os.MkdirAll(repoRoot, 0o755); err != nil {
			t.Fatalf("mkdir repoRoot: %v", err)
		}
		if err := os.MkdirAll(outsideTFDir, 0o755); err != nil {
			t.Fatalf("mkdir outsideTFDir: %v", err)
		}

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"remediate",
			"--policy", policyPath,
			"--plan", planPath,
			"--tf-dir", outsideTFDir,
			"--repo-root", repoRoot,
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected ExitError (%d), got %d; stderr: %s", ExitError, code, stderr.String())
		}
		if stderr.Len() == 0 {
			t.Errorf("expected descriptive error on stderr, got empty")
		}
	})

	t.Run("MissingRepoRoot", func(t *testing.T) {
		tfDir := t.TempDir()
		missingRepoRoot := filepath.Join(t.TempDir(), "does-not-exist")

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"remediate",
			"--policy", policyPath,
			"--plan", planPath,
			"--tf-dir", tfDir,
			"--repo-root", missingRepoRoot,
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected ExitError (%d), got %d; stderr: %s", ExitError, code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "repoRoot") {
			t.Errorf("expected stderr to mention repoRoot, got: %s", stderr.String())
		}
	})
}

func TestCLI_SeverityThresholdAndExceptions_EvalBacktestRemediate(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	tfDir := filepath.Join("..", "..", "testdata", "repos", "payments-aws")

	t.Run("Eval_FailOnSeverityCritical_PassesOnHighViolation", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"eval",
			"--policy", policyPath,
			"--plan", planPath,
			"--fail-on-severity", "CRITICAL",
			"--format", "table",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s", ExitOK, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "AWS-S3-ENCRYPT-001") {
			t.Errorf("expected advisory HIGH violation to still be printed, got:\n%s", stdout.String())
		}
	})

	tmpDir := t.TempDir()
	activeExcPath := filepath.Join(tmpDir, "active.yaml")
	if err := os.WriteFile(activeExcPath, []byte(`exceptions:
  - rule_id: AWS-S3-ENCRYPT-001
    resource_address: aws_s3_bucket.unencrypted_reports
    reason: Approved temporary exception
    expires: "2099-01-01"
`), 0o600); err != nil {
		t.Fatalf("write active.yaml: %v", err)
	}

	expiredExcPath := filepath.Join(tmpDir, "expired.yaml")
	if err := os.WriteFile(expiredExcPath, []byte(`exceptions:
  - rule_id: AWS-S3-ENCRYPT-001
    resource_address: aws_s3_bucket.unencrypted_reports
    reason: Lapsed exception
    expires: "2020-01-01"
`), 0o600); err != nil {
		t.Fatalf("write expired.yaml: %v", err)
	}

	plansDir := filepath.Join(tmpDir, "plans")
	if err := os.MkdirAll(plansDir, 0o755); err != nil {
		t.Fatalf("mkdir plansDir: %v", err)
	}
	planBytes, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatalf("read planPath: %v", err)
	}
	if err := os.WriteFile(filepath.Join(plansDir, "payments-aws.json"), planBytes, 0o600); err != nil {
		t.Fatalf("write copied plan: %v", err)
	}

	t.Run("ActiveWaiver_EvalBacktestPass_RemediateProducesZeroPatches", func(t *testing.T) {
		// eval
		var evalOut, evalErr bytes.Buffer
		if code := Execute(ctx, []string{
			"eval", "--policy", policyPath, "--plan", planPath, "--exceptions", activeExcPath, "--format", "json",
		}, &evalOut, &evalErr); code != ExitOK {
			t.Fatalf("eval expected ExitOK, got %d; stderr: %s", code, evalErr.String())
		}
		var er model.EvalResult
		if err := json.Unmarshal(evalOut.Bytes(), &er); err != nil {
			t.Fatalf("unmarshal eval json: %v", err)
		}
		if !er.Passed || len(er.Violations) != 0 || len(er.WaivedViolations) != 1 {
			t.Errorf("unexpected eval result with active waiver: %+v", er)
		}

		// backtest
		var btOut, btErr bytes.Buffer
		if code := Execute(ctx, []string{
			"backtest", "--policy", policyPath, "--plans-dir", plansDir, "--exceptions", activeExcPath, "--format", "json",
		}, &btOut, &btErr); code != ExitOK {
			t.Fatalf("backtest expected ExitOK, got %d; stderr: %s", code, btErr.String())
		}
		var br model.BlastRadiusReport
		if err := json.Unmarshal(btOut.Bytes(), &br); err != nil {
			t.Fatalf("unmarshal backtest json: %v", err)
		}
		if br.BlockedPlansCount != 0 || br.WaivedViolationsCount != 1 {
			t.Errorf("unexpected backtest report with active waiver: %+v", br)
		}

		// remediate
		var remOut, remErr bytes.Buffer
		if code := Execute(ctx, []string{
			"remediate", "--policy", policyPath, "--plan", planPath, "--tf-dir", tfDir, "--exceptions", activeExcPath, "--format", "json",
		}, &remOut, &remErr); code != ExitOK {
			t.Fatalf("remediate expected ExitOK, got %d; stderr: %s", code, remErr.String())
		}
		var patches []model.RemediationPatch
		if err := json.Unmarshal(remOut.Bytes(), &patches); err != nil {
			t.Fatalf("unmarshal remediate json: %v\nout: %s", err, remOut.String())
		}
		if len(patches) != 0 {
			t.Errorf("expected 0 patches when violation is actively waived, got %d", len(patches))
		}
	})

	t.Run("ExpiredWaiver_EvalBacktestFail_RemediateGeneratesPatch", func(t *testing.T) {
		// eval
		var evalOut, evalErr bytes.Buffer
		if code := Execute(ctx, []string{
			"eval", "--policy", policyPath, "--plan", planPath, "--exceptions", expiredExcPath, "--format", "json",
		}, &evalOut, &evalErr); code != ExitViolation {
			t.Fatalf("eval expected ExitViolation (1), got %d; stderr: %s", code, evalErr.String())
		}
		var er model.EvalResult
		if err := json.Unmarshal(evalOut.Bytes(), &er); err != nil {
			t.Fatalf("unmarshal eval json: %v", err)
		}
		if er.Passed || len(er.Violations) != 1 || er.Violations[0].Waiver == nil || er.Violations[0].Waiver.Status != model.WaiverStatusExpired {
			t.Errorf("unexpected eval result with expired waiver: %+v", er)
		}

		// backtest
		var btOut, btErr bytes.Buffer
		if code := Execute(ctx, []string{
			"backtest", "--policy", policyPath, "--plans-dir", plansDir, "--exceptions", expiredExcPath, "--format", "json",
		}, &btOut, &btErr); code != ExitViolation {
			t.Fatalf("backtest expected ExitViolation (1), got %d; stderr: %s", code, btErr.String())
		}
		var br model.BlastRadiusReport
		if err := json.Unmarshal(btOut.Bytes(), &br); err != nil {
			t.Fatalf("unmarshal backtest json: %v", err)
		}
		if br.BlockedPlansCount != 1 {
			t.Errorf("expected BlockedPlansCount=1 with expired waiver, got %d", br.BlockedPlansCount)
		}

		// remediate
		var remOut, remErr bytes.Buffer
		if code := Execute(ctx, []string{
			"remediate", "--policy", policyPath, "--plan", planPath, "--tf-dir", tfDir, "--exceptions", expiredExcPath, "--format", "json",
		}, &remOut, &remErr); code != ExitOK {
			t.Fatalf("remediate expected ExitOK, got %d; stderr: %s", code, remErr.String())
		}
		var patches []model.RemediationPatch
		if err := json.Unmarshal(remOut.Bytes(), &patches); err != nil {
			t.Fatalf("unmarshal remediate json: %v", err)
		}
		if len(patches) != 1 {
			t.Errorf("expected 1 patch for expired waiver, got %d", len(patches))
		}
	})
}

func TestCLI_SeverityRank_FailClosedUnknownOrEmpty(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	regoPolicy := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.name == "empty_sev"
	violation := {
		"rule_id": "CUSTOM-EMPTY-001",
		"severity": "",
		"message": "empty severity must fail closed",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.name == "typo_sev"
	violation := {
		"rule_id": "CUSTOM-TYPO-001",
		"severity": "CRITCAL",
		"message": "typo severity must fail closed",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	policyPath := filepath.Join(tmpDir, "fail_closed.rego")
	if err := os.WriteFile(policyPath, []byte(regoPolicy), 0o600); err != nil {
		t.Fatalf("write fail_closed.rego: %v", err)
	}

	planJSON := `{
  "format_version": "1.2",
  "terraform_version": "1.8.0",
  "resource_changes": [
    {
      "address": "aws_s3_bucket.empty_sev",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "empty_sev",
      "provider_name": "registry.terraform.io/hashicorp/aws",
      "change": {"actions": ["create"], "before": null, "after": {"bucket": "a"}}
    },
    {
      "address": "aws_s3_bucket.typo_sev",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "typo_sev",
      "provider_name": "registry.terraform.io/hashicorp/aws",
      "change": {"actions": ["create"], "before": null, "after": {"bucket": "b"}}
    }
  ]
}`
	planPath := filepath.Join(tmpDir, "plan.json")
	if err := os.WriteFile(planPath, []byte(planJSON), 0o600); err != nil {
		t.Fatalf("write plan.json: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := Execute(ctx, []string{
		"eval",
		"--policy", policyPath,
		"--plan", planPath,
		"--fail-on-severity", "CRITICAL",
		"--format", "json",
	}, &stdout, &stderr)
	if code != ExitViolation {
		t.Fatalf("expected ExitViolation (%d) for unknown/empty Rego severity at CRITICAL threshold, got %d; stderr: %s; stdout: %s",
			ExitViolation, code, stderr.String(), stdout.String())
	}
}

func TestCLI_InvalidSeverityAndExceptionsFlags_ReturnExitError2(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	plansDir := filepath.Join("..", "..", "testdata", "plans")
	tfDir := filepath.Join("..", "..", "testdata", "repos", "payments-aws")

	tmpDir := t.TempDir()
	badYAML := filepath.Join(tmpDir, "bad.yaml")
	if err := os.WriteFile(badYAML, []byte("exceptions:\n  - rule_id: R1\n    resource_address: aws_s3_bucket.a\n    expire: \"2027-01-01\"\n"), 0o600); err != nil {
		t.Fatalf("write bad.yaml: %v", err)
	}
	missingYAML := filepath.Join(tmpDir, "nonexistent.yaml")

	cases := []struct {
		name string
		args []string
	}{
		{name: "Eval_InvalidSeverity", args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--fail-on-severity", "INVALID"}},
		{name: "Eval_EmptySeverity", args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--fail-on-severity", ""}},
		{name: "Eval_EmptyExceptions", args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--exceptions", ""}},
		{name: "Eval_MissingExceptions", args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--exceptions", missingYAML}},
		{name: "Eval_UnknownKeyExceptions", args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--exceptions", badYAML}},
		{name: "Backtest_InvalidSeverity", args: []string{"backtest", "--policy", policyPath, "--plans-dir", plansDir, "--fail-on-severity", "INVALID"}},
		{name: "Backtest_EmptySeverity", args: []string{"backtest", "--policy", policyPath, "--plans-dir", plansDir, "--fail-on-severity", ""}},
		{name: "Backtest_EmptyExceptions", args: []string{"backtest", "--policy", policyPath, "--plans-dir", plansDir, "--exceptions", ""}},
		{name: "Backtest_MissingExceptions", args: []string{"backtest", "--policy", policyPath, "--plans-dir", plansDir, "--exceptions", missingYAML}},
		{name: "Backtest_UnknownKeyExceptions", args: []string{"backtest", "--policy", policyPath, "--plans-dir", plansDir, "--exceptions", badYAML}},
		{name: "Remediate_EmptyExceptions", args: []string{"remediate", "--policy", policyPath, "--plan", planPath, "--tf-dir", tfDir, "--exceptions", ""}},
		{name: "Remediate_MissingExceptions", args: []string{"remediate", "--policy", policyPath, "--plan", planPath, "--tf-dir", tfDir, "--exceptions", missingYAML}},
		{name: "Remediate_UnknownKeyExceptions", args: []string{"remediate", "--policy", policyPath, "--plan", planPath, "--tf-dir", tfDir, "--exceptions", badYAML}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, tc.args, &stdout, &stderr)
			if code != ExitError {
				t.Errorf("%s: expected ExitError (%d), got %d; stderr: %s", tc.name, ExitError, code, stderr.String())
			}
			if stderr.Len() == 0 {
				t.Errorf("%s: expected non-empty stderr", tc.name)
			}
		})
	}
}

func TestCLI_SeverityValidatedBeforeExceptions(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	planPath := filepath.Join("..", "..", "testdata", "plans", "aws_s3_unencrypted.json")
	plansDir := filepath.Join("..", "..", "testdata", "plans")
	missingYAML := filepath.Join(t.TempDir(), "nonexistent.yaml")

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "Eval_InvalidSeverityBeforeMissingExceptions",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--fail-on-severity", "INVALID", "--exceptions", missingYAML},
		},
		{
			name: "Backtest_InvalidSeverityBeforeMissingExceptions",
			args: []string{"backtest", "--policy", policyPath, "--plans-dir", plansDir, "--fail-on-severity", "INVALID", "--exceptions", missingYAML},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, tc.args, &stdout, &stderr)
			if code != ExitError {
				t.Fatalf("%s: expected ExitError (%d), got %d; stderr: %s", tc.name, ExitError, code, stderr.String())
			}
			errMsg := stderr.String()
			if !strings.Contains(errMsg, "severity") {
				t.Errorf("%s: expected severity threshold error first, got: %s", tc.name, errMsg)
			}
			if strings.Contains(errMsg, "loading exceptions") {
				t.Errorf("%s: expected severity error before exceptions error, got: %s", tc.name, errMsg)
			}
		})
	}
}

func TestCLI_WarnEntrypointAndFailOnWarn(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")

	warnOnlyPolicy := filepath.Join(tmpDir, "warn_only.rego")
	if err := os.WriteFile(warnOnlyPolicy, []byte(`package tfsim

import rego.v1

warn contains w if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	not rc.change.after.tags
	w := {
		"rule_id": "AWS-S3-TAG-WARN-001",
		"severity": "LOW",
		"message": "S3 bucket should define tags",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["bucket"],
			"suggested_value": "should-not-patch",
			"description": "Advisory only"
		}
	}
}
`), 0o600); err != nil {
		t.Fatalf("write warn_only.rego: %v", err)
	}

	mixedPolicy := filepath.Join(tmpDir, "mixed.rego")
	if err := os.WriteFile(mixedPolicy, []byte(`package tfsim

import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.name == "blocked"
	v := {
		"rule_id": "AWS-S3-DENY-001",
		"severity": "HIGH",
		"message": "Blocking rule triggered",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

warn contains w if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	not rc.change.after.tags
	w := {
		"rule_id": "AWS-S3-TAG-WARN-001",
		"severity": "LOW",
		"message": "S3 bucket should define tags",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`), 0o600); err != nil {
		t.Fatalf("write mixed.rego: %v", err)
	}

	plansDir := filepath.Join(tmpDir, "plans")
	if err := os.MkdirAll(plansDir, 0o755); err != nil {
		t.Fatalf("mkdir plans: %v", err)
	}
	warnPlan := filepath.Join(plansDir, "warn_repo.json")
	if err := os.WriteFile(warnPlan, []byte(`{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "resource_changes": [{
    "address": "aws_s3_bucket.untagged",
    "mode": "managed",
    "type": "aws_s3_bucket",
    "name": "untagged",
    "provider_name": "registry.terraform.io/hashicorp/aws",
    "change": {"actions": ["create"], "before": null, "after": {"bucket": "untagged"}}
  }]
}`), 0o600); err != nil {
		t.Fatalf("write warn_repo.json: %v", err)
	}
	passPlan := filepath.Join(tmpDir, "pass_plan.json")
	if err := os.WriteFile(passPlan, []byte(`{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "resource_changes": [{
    "address": "aws_s3_bucket.tagged",
    "mode": "managed",
    "type": "aws_s3_bucket",
    "name": "tagged",
    "provider_name": "registry.terraform.io/hashicorp/aws",
    "change": {"actions": ["create"], "before": null, "after": {"bucket": "tagged", "tags": {"env": "prod"}}}
  }]
}`), 0o600); err != nil {
		t.Fatalf("write pass_plan.json: %v", err)
	}
	mixedPlan := filepath.Join(tmpDir, "mixed_plan.json")
	if err := os.WriteFile(mixedPlan, []byte(`{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "resource_changes": [{
    "address": "aws_s3_bucket.blocked",
    "mode": "managed",
    "type": "aws_s3_bucket",
    "name": "blocked",
    "provider_name": "registry.terraform.io/hashicorp/aws",
    "change": {"actions": ["create"], "before": null, "after": {"bucket": "blocked"}}
  }]
}`), 0o600); err != nil {
		t.Fatalf("write mixed_plan.json: %v", err)
	}

	waiverFile := filepath.Join(tmpDir, "waivers.yaml")
	if err := os.WriteFile(waiverFile, []byte(`exceptions:
  - rule_id: "AWS-S3-TAG-WARN-001"
    resource_address: "aws_s3_bucket.untagged"
    reason: "Waived advisory tagging rule"
    expires: "2099-01-01"
`), 0o600); err != nil {
		t.Fatalf("write waivers.yaml: %v", err)
	}

	tfDir := filepath.Join(tmpDir, "tf")
	if err := os.MkdirAll(tfDir, 0o755); err != nil {
		t.Fatalf("mkdir tf: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tfDir, "main.tf"), []byte(`resource "aws_s3_bucket" "untagged" {
  bucket = "untagged"
}
`), 0o600); err != nil {
		t.Fatalf("write main.tf: %v", err)
	}

	// 1. tf-sim verify on warn-only policy with schema + pass/fail fixtures exits 0.
	t.Run("Verify_WarnOnlyWithFixtures_Exits0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"verify", "--policy", warnOnlyPolicy, "--schema", schemaPath,
			"--pass-fixtures", passPlan, "--fail-fixtures", warnPlan,
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK (0), got %d; stdout: %s; stderr: %s", code, stdout.String(), stderr.String())
		}
	})

	// 2. tf-sim eval on warn-only policy exits 0 by default and prints warnings.
	t.Run("Eval_WarnOnly_DefaultExits0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"eval", "--policy", warnOnlyPolicy, "--plan", warnPlan, "--format", "json",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK (0), got %d; stderr: %s", code, stderr.String())
		}
		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal eval json: %v", err)
		}
		if !res.Passed || len(res.Violations) != 0 || len(res.Warnings) != 1 {
			t.Errorf("unexpected eval result: %+v", res)
		}
	})

	// 3. tf-sim eval --fail-on-warn on warn-only policy exits 1.
	t.Run("Eval_WarnOnly_FailOnWarnExits1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"eval", "--policy", warnOnlyPolicy, "--plan", warnPlan, "--fail-on-warn", "--format", "json",
		}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (1), got %d; stderr: %s", code, stderr.String())
		}
	})

	// 4. tf-sim eval --fail-on-warn --exceptions suppresses matching warning and exits 0.
	t.Run("Eval_WarnOnly_FailOnWarnWithActiveWaiverExits0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"eval", "--policy", warnOnlyPolicy, "--plan", warnPlan, "--fail-on-warn", "--exceptions", waiverFile, "--format", "json",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK (0), got %d; stderr: %s", code, stderr.String())
		}
		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal eval json: %v", err)
		}
		if !res.Passed || len(res.Warnings) != 0 || len(res.WaivedWarnings) != 1 {
			t.Errorf("unexpected waived eval result: %+v", res)
		}
	})

	// 5. Mixed deny + warn across all 4 formats.
	t.Run("Eval_MixedPolicy_AllFormats", func(t *testing.T) {
		for _, format := range []string{"table", "json", "markdown", "sarif"} {
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, []string{
				"eval", "--policy", mixedPolicy, "--plan", mixedPlan, "--format", format,
			}, &stdout, &stderr)
			if code != ExitViolation {
				t.Fatalf("format %s: expected ExitViolation (1), got %d; stderr: %s", format, code, stderr.String())
			}
			out := stdout.String()
			if !strings.Contains(out, "AWS-S3-DENY-001") || !strings.Contains(out, "AWS-S3-TAG-WARN-001") {
				t.Errorf("format %s: expected both deny and warn rule IDs in output, got:\n%s", format, out)
			}
		}
	})

	// 6. Backtest: warn-only exits 0 by default (BlockedPlansCount=0, TotalWarnings=1) and exits 1 with --fail-on-warn.
	t.Run("Backtest_WarnOnly_DefaultVsFailOnWarn", func(t *testing.T) {
		var outDefault, errDefault bytes.Buffer
		code := Execute(ctx, []string{
			"backtest", "--policy", warnOnlyPolicy, "--plans-dir", plansDir, "--format", "json",
		}, &outDefault, &errDefault)
		if code != ExitOK {
			t.Fatalf("backtest default expected ExitOK (0), got %d; stderr: %s", code, errDefault.String())
		}
		var repDefault model.BlastRadiusReport
		if err := json.Unmarshal(outDefault.Bytes(), &repDefault); err != nil {
			t.Fatalf("unmarshal backtest default json: %v", err)
		}
		if repDefault.BlockedPlansCount != 0 || repDefault.TotalWarnings != 1 || repDefault.WarnedPlansCount != 1 {
			t.Errorf("unexpected default backtest report: %+v", repDefault)
		}

		var outFail, errFail bytes.Buffer
		code = Execute(ctx, []string{
			"backtest", "--policy", warnOnlyPolicy, "--plans-dir", plansDir, "--fail-on-warn", "--format", "json",
		}, &outFail, &errFail)
		if code != ExitViolation {
			t.Fatalf("backtest --fail-on-warn expected ExitViolation (1), got %d; stderr: %s", code, errFail.String())
		}
		var repFail model.BlastRadiusReport
		if err := json.Unmarshal(outFail.Bytes(), &repFail); err != nil {
			t.Fatalf("unmarshal backtest --fail-on-warn json: %v", err)
		}
		if repFail.BlockedPlansCount != 1 || !repFail.FailOnWarn {
			t.Errorf("unexpected --fail-on-warn backtest report: %+v", repFail)
		}
	})

	// 7. Remediate ignores advisory warnings and generates 0 patches.
	t.Run("Remediate_WarnOnly_DoesNotPatch", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"remediate", "--policy", warnOnlyPolicy, "--plan", warnPlan, "--tf-dir", tfDir, "--format", "json",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("remediate expected ExitOK (0), got %d; stderr: %s", code, stderr.String())
		}
		var patches []model.RemediationPatch
		if err := json.Unmarshal(stdout.Bytes(), &patches); err != nil {
			t.Fatalf("unmarshal remediate json: %v", err)
		}
		if len(patches) != 0 {
			t.Errorf("expected 0 patches for advisory warn rules, got %d: %+v", len(patches), patches)
		}
	})
}

type cliJUnitTestSuites struct {
	XMLName  xml.Name `xml:"testsuites"`
	Tests    int      `xml:"tests,attr"`
	Failures int      `xml:"failures,attr"`
	Skipped  int      `xml:"skipped,attr"`
}

func TestCLI_MultiOutputAndJUnit(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	brokenPolicyPath := filepath.Join("..", "..", "testdata", "policies", "broken_fail_open.rego")
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	plansDir := filepath.Join("..", "..", "testdata", "plans")
	tfDir := filepath.Join("..", "..", "testdata", "repos", "payments-aws")

	t.Run("Eval_MultipleFilesOnly_NoStdout", func(t *testing.T) {
		tmpDir := t.TempDir()
		mdPath := filepath.Join(tmpDir, "nested", "reports", "eval.md")
		sarifPath := filepath.Join(tmpDir, "nested", "reports", "eval.sarif")
		junitPath := filepath.Join(tmpDir, "nested", "reports", "eval-junit.xml")

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"eval",
			"--policy", policyPath,
			"--plan", planPath,
			"--output", "markdown=" + mdPath,
			"--output", "sarif=" + sarifPath,
			"--output", "junit=" + junitPath,
		}, &stdout, &stderr)

		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s", ExitViolation, code, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("expected empty stdout when --output is set without --format or stdout target, got:\n%s", stdout.String())
		}

		mdBytes, err := os.ReadFile(mdPath)
		if err != nil {
			t.Fatalf("read markdown output: %v", err)
		}
		if !strings.Contains(string(mdBytes), "AWS-S3-ENCRYPT-001") {
			t.Errorf("expected markdown file to contain AWS-S3-ENCRYPT-001, got:\n%s", string(mdBytes))
		}

		sarifBytes, err := os.ReadFile(sarifPath)
		if err != nil {
			t.Fatalf("read sarif output: %v", err)
		}
		if !strings.Contains(string(sarifBytes), `"version": "2.1.0"`) {
			t.Errorf("expected SARIF 2.1.0 content, got:\n%s", string(sarifBytes))
		}

		junitBytes, err := os.ReadFile(junitPath)
		if err != nil {
			t.Fatalf("read junit output: %v", err)
		}
		var suites cliJUnitTestSuites
		if err := xml.Unmarshal(junitBytes, &suites); err != nil {
			t.Fatalf("unmarshal junit XML: %v\n%s", err, string(junitBytes))
		}
		if suites.Failures < 1 {
			t.Errorf("expected >= 1 JUnit failure, got %+v", suites)
		}
	})

	t.Run("Eval_FormatPlusFileOutput_WritesBoth", func(t *testing.T) {
		tmpDir := t.TempDir()
		junitPath := filepath.Join(tmpDir, "junit.xml")

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"eval",
			"--policy", policyPath,
			"--plan", planPath,
			"--format", "table",
			"--output", "junit=" + junitPath,
		}, &stdout, &stderr)

		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s", ExitViolation, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "AWS-S3-ENCRYPT-001") {
			t.Errorf("expected table output on stdout, got:\n%s", stdout.String())
		}
		if _, err := os.Stat(junitPath); err != nil {
			t.Errorf("expected junit file to exist: %v", err)
		}
	})

	t.Run("Verify_OutputStdoutDashAndFile", func(t *testing.T) {
		tmpDir := t.TempDir()
		junitPath := filepath.Join(tmpDir, "verify.xml")

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"verify",
			"--policy", brokenPolicyPath,
			"--schema", schemaPath,
			"--output", "json=-",
			"--output", "junit=" + junitPath,
		}, &stdout, &stderr)

		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s", ExitViolation, code, stderr.String())
		}
		var res model.VerificationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("expected JSON on stdout, got error %v:\n%s", err, stdout.String())
		}
		if res.Valid {
			t.Errorf("expected invalid verification result")
		}
		junitBytes, err := os.ReadFile(junitPath)
		if err != nil {
			t.Fatalf("read verify junit: %v", err)
		}
		var suites cliJUnitTestSuites
		if err := xml.Unmarshal(junitBytes, &suites); err != nil {
			t.Fatalf("unmarshal verify junit XML: %v", err)
		}
		if suites.Failures < 1 {
			t.Errorf("expected >= 1 verify JUnit failure, got %+v", suites)
		}
	})

	t.Run("Backtest_OutputOmittedPathStdoutAndJUnitFile", func(t *testing.T) {
		tmpDir := t.TempDir()
		junitPath := filepath.Join(tmpDir, "backtest.xml")

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"backtest",
			"--policy", policyPath,
			"--plans-dir", plansDir,
			"--output", "table",
			"--output", "junit=" + junitPath,
		}, &stdout, &stderr)

		if code != ExitViolation {
			t.Fatalf("expected ExitViolation (%d), got %d; stderr: %s", ExitViolation, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "BLAST-RADIUS SIMULATION REPORT") {
			t.Errorf("expected table report on stdout, got:\n%s", stdout.String())
		}
		junitBytes, err := os.ReadFile(junitPath)
		if err != nil {
			t.Fatalf("read backtest junit: %v", err)
		}
		var suites cliJUnitTestSuites
		if err := xml.Unmarshal(junitBytes, &suites); err != nil {
			t.Fatalf("unmarshal backtest junit XML: %v", err)
		}
		if suites.Failures != 3 {
			t.Errorf("expected 3 backtest JUnit failures, got %+v", suites)
		}
	})

	t.Run("Remediate_MultiOutput_MarkdownAndJUnit", func(t *testing.T) {
		tmpDir := t.TempDir()
		mdPath := filepath.Join(tmpDir, "remediate.md")
		junitPath := filepath.Join(tmpDir, "remediate.xml")

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{
			"remediate",
			"--policy", policyPath,
			"--plan", planPath,
			"--tf-dir", tfDir,
			"--output", "markdown=" + mdPath,
			"--output", "junit=" + junitPath,
		}, &stdout, &stderr)

		if code != ExitOK {
			t.Fatalf("expected ExitOK (%d), got %d; stderr: %s", ExitOK, code, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("expected empty stdout, got:\n%s", stdout.String())
		}
		mdBytes, err := os.ReadFile(mdPath)
		if err != nil {
			t.Fatalf("read remediate markdown: %v", err)
		}
		if !strings.Contains(string(mdBytes), "```diff") {
			t.Errorf("expected diff block in remediate markdown, got:\n%s", string(mdBytes))
		}
		junitBytes, err := os.ReadFile(junitPath)
		if err != nil {
			t.Fatalf("read remediate junit: %v", err)
		}
		var suites cliJUnitTestSuites
		if err := xml.Unmarshal(junitBytes, &suites); err != nil {
			t.Fatalf("unmarshal remediate junit XML: %v", err)
		}
		if suites.Tests < 1 || suites.Failures != 0 {
			t.Errorf("expected passing remediate JUnit cases, got %+v", suites)
		}
	})
}

func TestCLI_InvalidOutputTargets_ReturnExitError2(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	planPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	tmpDir := t.TempDir()
	dupFile := filepath.Join(tmpDir, "dup.json")
	existingDir := filepath.Join(tmpDir, "existing_dir")
	if err := os.MkdirAll(existingDir, 0o755); err != nil {
		t.Fatalf("mkdir existing_dir: %v", err)
	}

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "BadFormatInOutput",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--output", "yaml=" + filepath.Join(tmpDir, "out.yaml")},
		},
		{
			name: "EmptyOutputValue",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--output", ""},
		},
		{
			name: "EmptyPathAfterEquals",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--output", "json="},
		},
		{
			name: "DuplicateFilePath",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--output", "json=" + dupFile, "--output", "sarif=" + dupFile},
		},
		{
			name: "DuplicateNormalizedFilePath",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--output", "json=" + dupFile, "--output", "sarif=" + filepath.Join(tmpDir, ".", "dup.json")},
		},
		{
			name: "MultipleStdoutTargets",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--output", "table", "--output", "json=-"},
		},
		{
			name: "FormatAndStdoutOutputConflict",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--format", "table", "--output", "json"},
		},
		{
			name: "FormatAndDashOutputConflict",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--format", "table", "--output", "json=-"},
		},
		{
			name: "UnwritableTargetIsDirectory",
			args: []string{"eval", "--policy", policyPath, "--plan", planPath, "--output", "json=" + existingDir},
		},
		{
			name: "PreEvalValidationFailsBeforeMissingPlanRead",
			args: []string{"eval", "--policy", "nonexistent.rego", "--plan", "nonexistent.json", "--output", "bogus=out.txt"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, tc.args, &stdout, &stderr)
			if code != ExitError {
				t.Errorf("%s: expected ExitError (%d), got %d; stderr: %s; stdout: %s", tc.name, ExitError, code, stderr.String(), stdout.String())
			}
			if stderr.Len() == 0 {
				t.Errorf("%s: expected non-empty stderr", tc.name)
			}
		})
	}
}

func TestCLI_Eval_StdinPiping(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	violatingPlanBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json"))
	if err != nil {
		t.Fatalf("failed to read repo_payments_aws.json: %v", err)
	}

	t.Run("CompliantPlan_DefaultRepoStdin", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rootCmd := NewRootCmd(&stdout, &stderr)
		rootCmd.SetIn(strings.NewReader(compliantPlanJSON))
		rootCmd.SetArgs([]string{"eval", "--policy", policyPath, "--plan", "-", "--format", "json"})

		if err := rootCmd.ExecuteContext(ctx); err != nil {
			t.Fatalf("expected nil error for compliant stdin plan, got: %v; stderr: %s", err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("expected empty stderr, got: %s", stderr.String())
		}

		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("failed to unmarshal EvalResult JSON: %v\nOutput: %s", err, stdout.String())
		}
		if !res.Passed || len(res.Violations) != 0 {
			t.Errorf("expected Passed == true and 0 violations, got: %+v", res)
		}
		if res.RepoName != "stdin" {
			t.Errorf("expected default RepoName == %q, got %q", "stdin", res.RepoName)
		}
		if res.SnapshotID != "stdin-stdin" {
			t.Errorf("expected SnapshotID == %q, got %q", "stdin-stdin", res.SnapshotID)
		}
	})

	t.Run("ViolatingPlan_DefaultRepoStdin", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rootCmd := NewRootCmd(&stdout, &stderr)
		rootCmd.SetIn(bytes.NewReader(violatingPlanBytes))
		rootCmd.SetArgs([]string{"eval", "--policy", policyPath, "--plan", "-", "--format", "json"})

		err := rootCmd.ExecuteContext(ctx)
		if !errors.Is(err, errExitViolation) {
			t.Fatalf("expected errExitViolation, got: %v; stderr: %s", err, stderr.String())
		}

		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("failed to unmarshal EvalResult JSON: %v\nOutput: %s", err, stdout.String())
		}
		if res.Passed || len(res.Violations) == 0 {
			t.Fatalf("expected Passed == false with violations, got: %+v", res)
		}
		if res.RepoName != "stdin" {
			t.Errorf("expected default RepoName == %q, got %q", "stdin", res.RepoName)
		}
		if res.Violations[0].RuleID != "AWS-S3-ENCRYPT-001" {
			t.Errorf("expected violation rule AWS-S3-ENCRYPT-001, got %q", res.Violations[0].RuleID)
		}
	})

	t.Run("ViolatingPlan_ExplicitRepoOverride", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rootCmd := NewRootCmd(&stdout, &stderr)
		rootCmd.SetIn(bytes.NewReader(violatingPlanBytes))
		rootCmd.SetArgs([]string{"eval", "--policy", policyPath, "--plan", "-", "--repo", "payments-aws", "--format", "json"})

		err := rootCmd.ExecuteContext(ctx)
		if !errors.Is(err, errExitViolation) {
			t.Fatalf("expected errExitViolation, got: %v; stderr: %s", err, stderr.String())
		}

		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("failed to unmarshal EvalResult JSON: %v\nOutput: %s", err, stdout.String())
		}
		if res.RepoName != "payments-aws" {
			t.Errorf("expected overridden RepoName == %q, got %q", "payments-aws", res.RepoName)
		}
		if res.SnapshotID != "payments-aws-stdin" {
			t.Errorf("expected SnapshotID == %q, got %q", "payments-aws-stdin", res.SnapshotID)
		}
	})

	t.Run("EmptyAndMalformedStdin_ReturnsParseError", func(t *testing.T) {
		cases := []struct {
			name  string
			input string
		}{
			{name: "EmptyStdin", input: ""},
			{name: "MalformedJSON", input: "{not-valid-json"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				rootCmd := NewRootCmd(&stdout, &stderr)
				rootCmd.SetIn(strings.NewReader(tc.input))
				rootCmd.SetArgs([]string{"eval", "--policy", policyPath, "--plan", "-"})

				err := rootCmd.ExecuteContext(ctx)
				if err == nil {
					t.Fatalf("expected parse error for %s, got nil", tc.name)
				}
				if errors.Is(err, errExitViolation) {
					t.Fatalf("expected ExitError-mapped error, not errExitViolation, got: %v", err)
				}
				if !strings.Contains(err.Error(), "parsing plan from stdin:") {
					t.Errorf("expected error to contain %q, got: %v", "parsing plan from stdin:", err)
				}
			})
		}
	})

	t.Run("ChainedScrubToEval_ViaStdin", func(t *testing.T) {
		rawPlanWithSecret := `{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "prior_state": {"secret": "super-secret-prior-state"},
  "resource_changes": [
    {
      "address": "aws_s3_bucket.payments_archive",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "payments_archive",
      "provider_name": "registry.terraform.io/hashicorp/aws",
      "change": {
        "actions": ["create"],
        "before": null,
        "after": {
          "bucket": "payments-archive-prod",
          "password": "super-secret-password",
          "server_side_encryption_configuration": []
        }
      }
    }
  ]
}`

		// Stage 1: scrub --plan - --out -
		var scrubbedOut, scrubErr bytes.Buffer
		scrubCmd := NewRootCmd(&scrubbedOut, &scrubErr)
		scrubCmd.SetIn(strings.NewReader(rawPlanWithSecret))
		scrubCmd.SetArgs([]string{"scrub", "--plan", "-", "--out", "-"})
		if err := scrubCmd.ExecuteContext(ctx); err != nil {
			t.Fatalf("scrub --plan - failed: %v; stderr: %s", err, scrubErr.String())
		}
		if strings.Contains(scrubbedOut.String(), "super-secret-prior-state") || strings.Contains(scrubbedOut.String(), "super-secret-password") {
			t.Fatalf("scrubbed output leaked secrets: %s", scrubbedOut.String())
		}

		// Stage 2: pipe scrubbed output directly into eval --plan -
		var evalOut, evalErr bytes.Buffer
		evalCmd := NewRootCmd(&evalOut, &evalErr)
		evalCmd.SetIn(bytes.NewReader(scrubbedOut.Bytes()))
		evalCmd.SetArgs([]string{"eval", "--policy", policyPath, "--plan", "-", "--repo", "piped-payments", "--format", "json"})

		err := evalCmd.ExecuteContext(ctx)
		if !errors.Is(err, errExitViolation) {
			t.Fatalf("expected errExitViolation from chained eval, got: %v; stderr: %s", err, evalErr.String())
		}

		var res model.EvalResult
		if err := json.Unmarshal(evalOut.Bytes(), &res); err != nil {
			t.Fatalf("failed to unmarshal chained EvalResult JSON: %v\nOutput: %s", err, evalOut.String())
		}
		if res.RepoName != "piped-payments" {
			t.Errorf("expected RepoName == %q, got %q", "piped-payments", res.RepoName)
		}
		if res.Passed || len(res.Violations) != 1 || res.Violations[0].RuleID != "AWS-S3-ENCRYPT-001" {
			t.Errorf("expected 1 AWS-S3-ENCRYPT-001 violation, got: %+v", res)
		}
	})
}

func TestCLI_Remediate_StdinPiping(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	tfDir := filepath.Join("..", "..", "testdata", "repos", "payments-aws")
	tfFile := filepath.Join(tfDir, "main.tf")

	violatingPlanBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json"))
	if err != nil {
		t.Fatalf("failed to read repo_payments_aws.json: %v", err)
	}

	t.Run("ViolatingPlan_DryRunMarkdown_DoesNotModifyDisk", func(t *testing.T) {
		beforeBytes, err := os.ReadFile(tfFile)
		if err != nil {
			t.Fatalf("failed to read %s before test: %v", tfFile, err)
		}

		var stdout, stderr bytes.Buffer
		rootCmd := NewRootCmd(&stdout, &stderr)
		rootCmd.SetIn(bytes.NewReader(violatingPlanBytes))
		rootCmd.SetArgs([]string{
			"remediate",
			"--policy", policyPath,
			"--plan", "-",
			"--tf-dir", tfDir,
			"--format", "markdown",
		})

		if err := rootCmd.ExecuteContext(ctx); err != nil {
			t.Fatalf("expected nil error, got: %v; stderr: %s", err, stderr.String())
		}

		out := stdout.String()
		if !strings.Contains(out, "```diff") {
			t.Errorf("expected markdown output to contain ```diff fenced block, got:\n%s", out)
		}
		if !strings.Contains(out, `sse_algorithm = "aws:kms"`) {
			t.Errorf("expected diff output to contain sse_algorithm = \"aws:kms\", got:\n%s", out)
		}

		afterBytes, err := os.ReadFile(tfFile)
		if err != nil {
			t.Fatalf("failed to read %s after test: %v", tfFile, err)
		}
		if !bytes.Equal(beforeBytes, afterBytes) {
			t.Errorf("dry-run remediate --plan - unexpectedly modified %s on disk", tfFile)
		}
	})

	t.Run("ViolatingPlan_ExplicitRepo_JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rootCmd := NewRootCmd(&stdout, &stderr)
		rootCmd.SetIn(bytes.NewReader(violatingPlanBytes))
		rootCmd.SetArgs([]string{
			"remediate",
			"--policy", policyPath,
			"--plan", "-",
			"--tf-dir", tfDir,
			"--repo", "payments-aws",
			"--format", "json",
		})

		if err := rootCmd.ExecuteContext(ctx); err != nil {
			t.Fatalf("expected nil error, got: %v; stderr: %s", err, stderr.String())
		}

		var patches []model.RemediationPatch
		if err := json.Unmarshal(stdout.Bytes(), &patches); err != nil {
			t.Fatalf("failed to unmarshal RemediationPatch slice JSON: %v\nOutput: %s", err, stdout.String())
		}
		if len(patches) != 1 {
			t.Fatalf("expected 1 RemediationPatch, got %d", len(patches))
		}
		if patches[0].RuleID != "AWS-S3-ENCRYPT-001" {
			t.Errorf("expected RuleID == %q, got %q", "AWS-S3-ENCRYPT-001", patches[0].RuleID)
		}
	})

	t.Run("CompliantPlan_NoPatches", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rootCmd := NewRootCmd(&stdout, &stderr)
		rootCmd.SetIn(strings.NewReader(compliantPlanJSON))
		rootCmd.SetArgs([]string{
			"remediate",
			"--policy", policyPath,
			"--plan", "-",
			"--tf-dir", tfDir,
			"--format", "json",
		})

		if err := rootCmd.ExecuteContext(ctx); err != nil {
			t.Fatalf("expected nil error for compliant stdin plan, got: %v; stderr: %s", err, stderr.String())
		}

		var patches []model.RemediationPatch
		if err := json.Unmarshal(stdout.Bytes(), &patches); err != nil {
			t.Fatalf("failed to unmarshal RemediationPatch slice JSON: %v\nOutput: %s", err, stdout.String())
		}
		if len(patches) != 0 {
			t.Errorf("expected 0 patches for compliant stdin plan, got %d: %+v", len(patches), patches)
		}
	})

	t.Run("EmptyAndMalformedStdin_ReturnsParseError", func(t *testing.T) {
		cases := []struct {
			name  string
			input string
		}{
			{name: "EmptyStdin", input: ""},
			{name: "MalformedJSON", input: "not-json"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				rootCmd := NewRootCmd(&stdout, &stderr)
				rootCmd.SetIn(strings.NewReader(tc.input))
				rootCmd.SetArgs([]string{
					"remediate",
					"--policy", policyPath,
					"--plan", "-",
					"--tf-dir", tfDir,
				})

				err := rootCmd.ExecuteContext(ctx)
				if err == nil {
					t.Fatalf("expected parse error for %s, got nil", tc.name)
				}
				if errors.Is(err, errExitViolation) {
					t.Fatalf("expected ExitError-mapped error, not errExitViolation, got: %v", err)
				}
				if !strings.Contains(err.Error(), "parsing plan from stdin:") {
					t.Errorf("expected error to contain %q, got: %v", "parsing plan from stdin:", err)
				}
			})
		}
	})
}

func TestCLI_EvalAndRemediate_HelpDocumentsStdin(t *testing.T) {
	ctx := context.Background()
	for _, subcmd := range []string{"eval", "remediate"} {
		t.Run(subcmd, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, []string{subcmd, "--help"}, &stdout, &stderr)
			if code != ExitOK {
				t.Fatalf("expected ExitOK for %s --help, got %d; stderr: %s", subcmd, code, stderr.String())
			}
			help := stdout.String()
			if !strings.Contains(help, "'-' for stdin") {
				t.Errorf("expected %s --help to document '-' for stdin, got:\n%s", subcmd, help)
			}
			if !strings.Contains(help, "'stdin'") {
				t.Errorf("expected %s --help to document 'stdin' default for --repo, got:\n%s", subcmd, help)
			}
		})
	}
}
