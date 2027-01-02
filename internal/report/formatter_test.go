package report_test

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/report"
)

// TestFormatVerificationResult tests table, JSON, and Markdown formatting for valid and invalid verification results.
func TestFormatVerificationResult(t *testing.T) {
	validRes := &model.VerificationResult{
		PolicyPath:  "policies/storage_encryption.rego",
		PackageName: "tfsim",
		Valid:       true,
		Diagnostics: []model.SchemaDiagnostic{},
	}

	invalidRes := &model.VerificationResult{
		PolicyPath:  "policies/broken_fail_open.rego",
		PackageName: "tfsim",
		Valid:       false,
		Diagnostics: []model.SchemaDiagnostic{
			{
				PolicyFile:   "policies/broken_fail_open.rego",
				Line:         15,
				ResourceType: "azurerm_storage_account",
				InvalidPath:  "https_only_enabled",
				Message:      "attribute https_only_enabled does not exist in schema for azurerm_storage_account",
				Severity:     "ERROR",
			},
			{
				PolicyFile:   "policies/broken_fail_open.rego",
				Line:         25,
				ResourceType: "aws_s3_bucket",
				InvalidPath:  "encrypt",
				Message:      "attribute encrypt does not exist in schema for aws_s3_bucket",
				Severity:     "WARNING",
			},
		},
	}

	// 1. Table format tests
	t.Run("Table_Valid", func(t *testing.T) {
		out, err := report.FormatVerificationResult(validRes, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "VALID") && !strings.Contains(out, "PASSED") {
			t.Errorf("expected output to contain VALID or PASSED, got:\n%s", out)
		}
		if !strings.Contains(out, "policies/storage_encryption.rego") {
			t.Errorf("expected output to contain policy path, got:\n%s", out)
		}
	})

	t.Run("Table_Invalid", func(t *testing.T) {
		out, err := report.FormatVerificationResult(invalidRes, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "INVALID") && !strings.Contains(out, "FAILED") {
			t.Errorf("expected output to contain INVALID, got:\n%s", out)
		}
		if !strings.Contains(out, "15") || !strings.Contains(out, "https_only_enabled") {
			t.Errorf("expected output to contain diagnostic details, got:\n%s", out)
		}
		if !strings.Contains(out, "azurerm_storage_account") {
			t.Errorf("expected output to contain resource type, got:\n%s", out)
		}
	})

	// 2. JSON format tests
	t.Run("JSON_Valid", func(t *testing.T) {
		out, err := report.FormatVerificationResult(validRes, report.FormatJSON)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed model.VerificationResult
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("failed to unmarshal JSON output: %v\nOutput: %s", err, out)
		}
		if !parsed.Valid {
			t.Errorf("expected parsed.Valid == true, got false")
		}
		if parsed.PolicyPath != validRes.PolicyPath {
			t.Errorf("expected PolicyPath %q, got %q", validRes.PolicyPath, parsed.PolicyPath)
		}
	})

	t.Run("JSON_Invalid", func(t *testing.T) {
		out, err := report.FormatVerificationResult(invalidRes, report.FormatJSON)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed model.VerificationResult
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("failed to unmarshal JSON output: %v\nOutput: %s", err, out)
		}
		if parsed.Valid {
			t.Errorf("expected parsed.Valid == false, got true")
		}
		if len(parsed.Diagnostics) != 2 {
			t.Errorf("expected 2 diagnostics, got %d", len(parsed.Diagnostics))
		}
	})

	// 3. Markdown format tests
	t.Run("Markdown_Valid", func(t *testing.T) {
		out, err := report.FormatVerificationResult(validRes, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "VALID") && !strings.Contains(out, "PASSED") {
			t.Errorf("expected markdown to indicate valid status, got:\n%s", out)
		}
	})

	t.Run("Markdown_Invalid", func(t *testing.T) {
		out, err := report.FormatVerificationResult(invalidRes, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "INVALID") && !strings.Contains(out, "FAILED") {
			t.Errorf("expected markdown to indicate invalid status, got:\n%s", out)
		}
		if !strings.Contains(out, "|") || !strings.Contains(out, "https_only_enabled") {
			t.Errorf("expected markdown table with diagnostic details, got:\n%s", out)
		}
	})
}

// TestFormatEvalResult tests table, JSON, and Markdown formatting for passing and blocked evaluation results.
func TestFormatEvalResult(t *testing.T) {
	passRes := &model.EvalResult{
		SnapshotID:     "snap-prod-101",
		RepoName:       "repo-payments",
		TotalResources: 5,
		Passed:         true,
		Violations:     []model.PolicyViolation{},
	}

	blockedRes := &model.EvalResult{
		SnapshotID:     "snap-staging-202",
		RepoName:       "repo-data",
		TotalResources: 8,
		Passed:         false,
		Violations: []model.PolicyViolation{
			{
				RuleID:          "AWS-S3-ENCRYPT-001",
				Severity:        "HIGH",
				Message:         "S3 bucket must have server-side encryption enabled",
				ResourceAddress: "aws_s3_bucket.unencrypted_reports",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "unencrypted_reports",
				Remediation: &model.RemediationSpec{
					AttributePath: []string{"server_side_encryption_configuration", "rule", "sse_algorithm"},
					SuggestedVal:  "aws:kms",
					Description:   "Enable KMS encryption",
				},
			},
			{
				RuleID:          "AZURE-STORAGE-HTTPS-001",
				Severity:        "CRITICAL",
				Message:         "Storage account must enforce HTTPS traffic only",
				ResourceAddress: "azurerm_storage_account.insecure_transfer",
				ResourceType:    "azurerm_storage_account",
				ResourceName:    "insecure_transfer",
			},
		},
	}

	// 1. Table format tests
	t.Run("Table_Passed", func(t *testing.T) {
		out, err := report.FormatEvalResult(passRes, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "PASSED") {
			t.Errorf("expected table output to contain PASSED, got:\n%s", out)
		}
		if !strings.Contains(out, "repo-payments") {
			t.Errorf("expected table output to contain repo name, got:\n%s", out)
		}
	})

	t.Run("Table_Blocked", func(t *testing.T) {
		out, err := report.FormatEvalResult(blockedRes, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "BLOCKED") {
			t.Errorf("expected table output to contain BLOCKED, got:\n%s", out)
		}
		if !strings.Contains(out, "AWS-S3-ENCRYPT-001") || !strings.Contains(out, "AZURE-STORAGE-HTTPS-001") {
			t.Errorf("expected table output to contain rule IDs, got:\n%s", out)
		}
		if !strings.Contains(out, "aws_s3_bucket.unencrypted_reports") {
			t.Errorf("expected table output to contain resource address, got:\n%s", out)
		}
	})

	// 2. JSON format tests
	t.Run("JSON_Passed", func(t *testing.T) {
		out, err := report.FormatEvalResult(passRes, report.FormatJSON)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed model.EvalResult
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("failed to unmarshal JSON: %v\nOutput: %s", err, out)
		}
		if !parsed.Passed {
			t.Errorf("expected Passed == true, got false")
		}
		if parsed.RepoName != "repo-payments" {
			t.Errorf("expected RepoName repo-payments, got %s", parsed.RepoName)
		}
	})

	t.Run("JSON_Blocked", func(t *testing.T) {
		out, err := report.FormatEvalResult(blockedRes, report.FormatJSON)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed model.EvalResult
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("failed to unmarshal JSON: %v\nOutput: %s", err, out)
		}
		if parsed.Passed {
			t.Errorf("expected Passed == false, got true")
		}
		if len(parsed.Violations) != 2 {
			t.Errorf("expected 2 violations, got %d", len(parsed.Violations))
		}
	})

	// 3. Markdown format tests
	t.Run("Markdown_Passed", func(t *testing.T) {
		out, err := report.FormatEvalResult(passRes, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "PASSED") {
			t.Errorf("expected markdown to indicate PASSED, got:\n%s", out)
		}
	})

	t.Run("Markdown_Blocked", func(t *testing.T) {
		out, err := report.FormatEvalResult(blockedRes, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "BLOCKED") {
			t.Errorf("expected markdown to indicate BLOCKED, got:\n%s", out)
		}
		if !strings.Contains(out, "|") || !strings.Contains(out, "AWS-S3-ENCRYPT-001") {
			t.Errorf("expected markdown table with violation rows, got:\n%s", out)
		}
		if !strings.Contains(out, "Enable KMS encryption") {
			t.Errorf("expected markdown to include remediation description, got:\n%s", out)
		}
	})
}

// TestFormatBlastRadiusReport tests table, JSON, and Markdown formatting for multi-repo and clean blast-radius reports.
func TestFormatBlastRadiusReport(t *testing.T) {
	multiRep := &model.BlastRadiusReport{
		PolicyPath:          "policies/storage_encryption.rego",
		TotalReposAnalyzed:  3,
		ImpactedReposCount:  2,
		TotalPlansAnalyzed:  5,
		BlockedPlansCount:   3,
		TotalResources:      20,
		TotalViolations:     3,
		BreakdownByProvider: map[string]int{"aws": 1, "azurerm": 1, "google": 1},
		RepoImpacts: []model.RepoImpact{
			{
				RepoName:          "repo-data-azure",
				TotalPlansTested:  2,
				BlockedPlansCount: 1,
				Violations: []model.PolicyViolation{
					{
						RuleID:          "AZURE-STORAGE-HTTPS-001",
						Severity:        "HIGH",
						Message:         "Storage account must enforce HTTPS traffic only",
						ResourceAddress: "azurerm_storage_account.insecure_transfer",
						ResourceType:    "azurerm_storage_account",
						ResourceName:    "insecure_transfer",
					},
				},
			},
			{
				RepoName:          "repo-payments-aws",
				TotalPlansTested:  3,
				BlockedPlansCount: 2,
				Violations: []model.PolicyViolation{
					{
						RuleID:          "AWS-S3-ENCRYPT-001",
						Severity:        "HIGH",
						Message:         "S3 bucket must have server-side encryption enabled",
						ResourceAddress: "aws_s3_bucket.unencrypted_reports",
						ResourceType:    "aws_s3_bucket",
						ResourceName:    "unencrypted_reports",
					},
				},
			},
		},
	}

	cleanRep := &model.BlastRadiusReport{
		PolicyPath:          "policies/clean_policy.rego",
		TotalReposAnalyzed:  1,
		ImpactedReposCount:  0,
		TotalPlansAnalyzed:  2,
		BlockedPlansCount:   0,
		TotalResources:      10,
		TotalViolations:     0,
		BreakdownByProvider: map[string]int{},
		RepoImpacts: []model.RepoImpact{
			{
				RepoName:          "repo-clean-aws",
				TotalPlansTested:  2,
				BlockedPlansCount: 0,
				Violations:        []model.PolicyViolation{},
			},
		},
	}

	// 1. Table format tests
	t.Run("Table_MultiRepo", func(t *testing.T) {
		out, err := report.FormatBlastRadiusReport(multiRep, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "storage_encryption.rego") {
			t.Errorf("expected table to contain policy path, got:\n%s", out)
		}
		if !strings.Contains(out, "repo-data-azure") || !strings.Contains(out, "repo-payments-aws") {
			t.Errorf("expected table to list impacted repos, got:\n%s", out)
		}
		if !strings.Contains(out, "aws") || !strings.Contains(out, "azurerm") {
			t.Errorf("expected table to display provider breakdown, got:\n%s", out)
		}
	})

	t.Run("Table_Clean", func(t *testing.T) {
		out, err := report.FormatBlastRadiusReport(cleanRep, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "clean_policy.rego") {
			t.Errorf("expected table to contain policy path, got:\n%s", out)
		}
	})

	// 2. JSON format tests
	t.Run("JSON_MultiRepo", func(t *testing.T) {
		out, err := report.FormatBlastRadiusReport(multiRep, report.FormatJSON)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed model.BlastRadiusReport
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("failed to unmarshal JSON: %v\nOutput: %s", err, out)
		}
		if parsed.TotalReposAnalyzed != 3 {
			t.Errorf("expected TotalReposAnalyzed=3, got %d", parsed.TotalReposAnalyzed)
		}
		if parsed.ImpactedReposCount != 2 {
			t.Errorf("expected ImpactedReposCount=2, got %d", parsed.ImpactedReposCount)
		}
		if parsed.BreakdownByProvider["aws"] != 1 {
			t.Errorf("expected aws provider count=1, got %d", parsed.BreakdownByProvider["aws"])
		}
		if len(parsed.RepoImpacts) != 2 {
			t.Errorf("expected 2 RepoImpacts, got %d", len(parsed.RepoImpacts))
		}
	})

	t.Run("JSON_Clean", func(t *testing.T) {
		out, err := report.FormatBlastRadiusReport(cleanRep, report.FormatJSON)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed model.BlastRadiusReport
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("failed to unmarshal JSON: %v\nOutput: %s", err, out)
		}
		if parsed.ImpactedReposCount != 0 {
			t.Errorf("expected ImpactedReposCount=0, got %d", parsed.ImpactedReposCount)
		}
		if parsed.TotalViolations != 0 {
			t.Errorf("expected TotalViolations=0, got %d", parsed.TotalViolations)
		}
	})

	// 3. Markdown format tests
	t.Run("Markdown_MultiRepo", func(t *testing.T) {
		out, err := report.FormatBlastRadiusReport(multiRep, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "storage_encryption.rego") {
			t.Errorf("expected markdown to contain policy path, got:\n%s", out)
		}
		if !strings.Contains(out, "|") {
			t.Errorf("expected markdown tables, got:\n%s", out)
		}
		// Collapsible details block for impacted repos
		if !strings.Contains(out, "<details>") || !strings.Contains(out, "</details>") {
			t.Errorf("expected markdown to contain <details> collapsible blocks, got:\n%s", out)
		}
		if !strings.Contains(out, "repo-data-azure") || !strings.Contains(out, "repo-payments-aws") {
			t.Errorf("expected markdown to contain repo names, got:\n%s", out)
		}
	})

	t.Run("Markdown_Clean", func(t *testing.T) {
		out, err := report.FormatBlastRadiusReport(cleanRep, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "clean_policy.rego") {
			t.Errorf("expected markdown to contain clean policy path, got:\n%s", out)
		}
	})
}

// TestFormatRemediationPatches tests formatting for single, multiple, empty, and nil remediation patches.
func TestFormatRemediationPatches(t *testing.T) {
	patch1 := model.RemediationPatch{
		FilePath:        "infra/main.tf",
		ResourceAddress: "aws_s3_bucket.unencrypted_reports",
		OriginalHCL:     "resource \"aws_s3_bucket\" \"unencrypted_reports\" {\n  bucket = \"my-bucket\"\n}\n",
		PatchedHCL:      "resource \"aws_s3_bucket\" \"unencrypted_reports\" {\n  bucket = \"my-bucket\"\n  server_side_encryption_configuration {\n  }\n}\n",
		UnifiedDiff:     "--- a/infra/main.tf\n+++ b/infra/main.tf\n@@ -1,3 +1,5 @@\n resource \"aws_s3_bucket\" \"unencrypted_reports\" {\n   bucket = \"my-bucket\"\n+  server_side_encryption_configuration {\n+  }\n }\n",
	}

	patch2 := model.RemediationPatch{
		FilePath:        "modules/storage/main.tf",
		ResourceAddress: "azurerm_storage_account.insecure_transfer",
		OriginalHCL:     "resource \"azurerm_storage_account\" \"insecure_transfer\" {\n  https_traffic_only_enabled = false\n}\n",
		PatchedHCL:      "resource \"azurerm_storage_account\" \"insecure_transfer\" {\n  https_traffic_only_enabled = true\n}\n",
		UnifiedDiff:     "--- a/modules/storage/main.tf\n+++ b/modules/storage/main.tf\n@@ -1,3 +1,3 @@\n resource \"azurerm_storage_account\" \"insecure_transfer\" {\n-  https_traffic_only_enabled = false\n+  https_traffic_only_enabled = true\n }\n",
	}

	// 1. Table format
	t.Run("Table_SingleAndMultiple", func(t *testing.T) {
		outSingle, err := report.FormatRemediationPatches([]model.RemediationPatch{patch1}, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(outSingle, "infra/main.tf") || !strings.Contains(outSingle, "aws_s3_bucket.unencrypted_reports") {
			t.Errorf("expected table to show file and address, got:\n%s", outSingle)
		}

		outMulti, err := report.FormatRemediationPatches([]model.RemediationPatch{patch1, patch2}, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(outMulti, "infra/main.tf") || !strings.Contains(outMulti, "modules/storage/main.tf") {
			t.Errorf("expected table to show both files, got:\n%s", outMulti)
		}
	})

	t.Run("Table_EmptyAndNil", func(t *testing.T) {
		outNil, err := report.FormatRemediationPatches(nil, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error for nil: %v", err)
		}
		if !strings.Contains(outNil, "No remediation patches generated.") {
			t.Errorf("expected 'No remediation patches generated.' for nil, got:\n%s", outNil)
		}

		outEmpty, err := report.FormatRemediationPatches([]model.RemediationPatch{}, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error for empty slice: %v", err)
		}
		if !strings.Contains(outEmpty, "No remediation patches generated.") {
			t.Errorf("expected 'No remediation patches generated.' for empty slice, got:\n%s", outEmpty)
		}
	})

	// 2. JSON format
	t.Run("JSON_Patches", func(t *testing.T) {
		out, err := report.FormatRemediationPatches([]model.RemediationPatch{patch1, patch2}, report.FormatJSON)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed []model.RemediationPatch
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("failed to unmarshal JSON: %v\nOutput: %s", err, out)
		}
		if len(parsed) != 2 {
			t.Errorf("expected 2 patches in JSON, got %d", len(parsed))
		}
	})

	t.Run("JSON_EmptyAndNil", func(t *testing.T) {
		outNil, err := report.FormatRemediationPatches(nil, report.FormatJSON)
		if err != nil {
			t.Fatalf("unexpected error for nil: %v", err)
		}
		if strings.TrimSpace(outNil) != "[]" {
			t.Errorf("expected '[]' for nil JSON patches, got %q", outNil)
		}

		outEmpty, err := report.FormatRemediationPatches([]model.RemediationPatch{}, report.FormatJSON)
		if err != nil {
			t.Fatalf("unexpected error for empty slice: %v", err)
		}
		if strings.TrimSpace(outEmpty) != "[]" {
			t.Errorf("expected '[]' for empty JSON patches, got %q", outEmpty)
		}
	})

	// 3. Markdown format
	t.Run("Markdown_DiffFencedCode", func(t *testing.T) {
		out, err := report.FormatRemediationPatches([]model.RemediationPatch{patch1}, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "```diff") {
			t.Errorf("expected markdown to contain ```diff fenced code block, got:\n%s", out)
		}
		if !strings.Contains(out, "+  server_side_encryption_configuration {") {
			t.Errorf("expected markdown to contain diff content, got:\n%s", out)
		}
	})

	t.Run("Markdown_EmptyAndNil", func(t *testing.T) {
		outNil, err := report.FormatRemediationPatches(nil, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("unexpected error for nil: %v", err)
		}
		if !strings.Contains(outNil, "No remediation patches generated.") {
			t.Errorf("expected 'No remediation patches generated.' for nil, got:\n%s", outNil)
		}

		outEmpty, err := report.FormatRemediationPatches([]model.RemediationPatch{}, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("unexpected error for empty: %v", err)
		}
		if !strings.Contains(outEmpty, "No remediation patches generated.") {
			t.Errorf("expected 'No remediation patches generated.' for empty, got:\n%s", outEmpty)
		}
	})
}

// TestFormatter_UnsupportedFormat validates error handling when an unsupported format string is provided.
func TestFormatter_UnsupportedFormat(t *testing.T) {
	vRes := &model.VerificationResult{}
	eRes := &model.EvalResult{}
	bRep := &model.BlastRadiusReport{}
	patches := []model.RemediationPatch{}

	unsupportedFormats := []string{"yaml", "xml", "csv", "invalid"}

	for _, f := range unsupportedFormats {
		t.Run("FormatVerificationResult_"+f, func(t *testing.T) {
			_, err := report.FormatVerificationResult(vRes, f)
			if err == nil || !strings.Contains(err.Error(), "unsupported output format") {
				t.Errorf("expected unsupported output format error for %q, got: %v", f, err)
			}
		})

		t.Run("FormatEvalResult_"+f, func(t *testing.T) {
			_, err := report.FormatEvalResult(eRes, f)
			if err == nil || !strings.Contains(err.Error(), "unsupported output format") {
				t.Errorf("expected unsupported output format error for %q, got: %v", f, err)
			}
		})

		t.Run("FormatBlastRadiusReport_"+f, func(t *testing.T) {
			_, err := report.FormatBlastRadiusReport(bRep, f)
			if err == nil || !strings.Contains(err.Error(), "unsupported output format") {
				t.Errorf("expected unsupported output format error for %q, got: %v", f, err)
			}
		})

		t.Run("FormatRemediationPatches_"+f, func(t *testing.T) {
			_, err := report.FormatRemediationPatches(patches, f)
			if err == nil || !strings.Contains(err.Error(), "unsupported output format") {
				t.Errorf("expected unsupported output format error for %q, got: %v", f, err)
			}
		})
	}
}

// TestFormatter_NilInputs validates error handling when nil model pointers are passed.
func TestFormatter_NilInputs(t *testing.T) {
	t.Run("Nil_VerificationResult", func(t *testing.T) {
		_, err := report.FormatVerificationResult(nil, report.FormatJSON)
		if err == nil {
			t.Error("expected error for nil VerificationResult, got nil")
		}
	})

	t.Run("Nil_EvalResult", func(t *testing.T) {
		_, err := report.FormatEvalResult(nil, report.FormatTable)
		if err == nil {
			t.Error("expected error for nil EvalResult, got nil")
		}
	})

	t.Run("Nil_BlastRadiusReport", func(t *testing.T) {
		_, err := report.FormatBlastRadiusReport(nil, report.FormatMarkdown)
		if err == nil {
			t.Error("expected error for nil BlastRadiusReport, got nil")
		}
	})
}

type testSARIFLog struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name           string `json:"name"`
				InformationURI string `json:"informationUri"`
				Rules          []struct {
					ID               string `json:"id"`
					ShortDescription *struct {
						Text string `json:"text"`
					} `json:"shortDescription"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Suppressions []struct {
				Kind          string `json:"kind"`
				Status        string `json:"status,omitempty"`
				Justification string `json:"justification,omitempty"`
			} `json:"suppressions,omitempty"`
			Locations []struct {
				PhysicalLocation *struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region *struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
				LogicalLocations []struct {
					Name               string `json:"name"`
					FullyQualifiedName string `json:"fullyQualifiedName"`
					Kind               string `json:"kind"`
				} `json:"logicalLocations"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

// TestFormatVerificationResult_SARIF tests SARIF v2.1.0 formatting for valid and invalid verification results.
func TestFormatVerificationResult_SARIF(t *testing.T) {
	validRes := &model.VerificationResult{
		PolicyPath:  `policies\storage_encryption.rego`,
		PackageName: "tfsim",
		Valid:       true,
		Diagnostics: []model.SchemaDiagnostic{},
	}

	invalidRes := &model.VerificationResult{
		PolicyPath:  `policies\broken_fail_open.rego`,
		PackageName: "tfsim",
		Valid:       false,
		Diagnostics: []model.SchemaDiagnostic{
			{
				PolicyFile:   `policies\broken_fail_open.rego`,
				Line:         15,
				ResourceType: "azurerm_storage_account",
				InvalidPath:  "https_only_enabled",
				Message:      "attribute https_only_enabled does not exist in schema for azurerm_storage_account",
				Severity:     "ERROR",
			},
			{
				PolicyFile:   `policies\broken_fail_open.rego`,
				Line:         25,
				ResourceType: "aws_s3_bucket",
				InvalidPath:  "encrypt",
				Message:      "attribute encrypt does not exist in schema for aws_s3_bucket",
				Severity:     "WARNING",
			},
			{
				PolicyFile:   `policies\broken_fail_open.rego`,
				Line:         1,
				ResourceType: "fixture:fail",
				InvalidPath:  "testdata/plans/repo_data_azure.json",
				Message:      `Fail fixture "testdata/plans/repo_data_azure.json" passed unexpectedly: expected at least 1 violation, got 0 — potential silent fail-open bug`,
				Severity:     "ERROR",
			},
		},
	}

	t.Run("SARIF_Valid", func(t *testing.T) {
		out, err := report.FormatVerificationResult(validRes, report.FormatSARIF)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, `"results": []`) || !strings.Contains(out, `"rules": []`) {
			t.Errorf("expected raw SARIF JSON to contain non-null empty arrays, got:\n%s", out)
		}

		var sarif testSARIFLog
		if err := json.Unmarshal([]byte(out), &sarif); err != nil {
			t.Fatalf("failed to unmarshal SARIF JSON: %v\nOutput:\n%s", err, out)
		}
		if sarif.Version != "2.1.0" {
			t.Errorf("expected version 2.1.0, got %q", sarif.Version)
		}
		if sarif.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
			t.Errorf("expected $schema https://json.schemastore.org/sarif-2.1.0.json, got %q", sarif.Schema)
		}
		if len(sarif.Runs) != 1 {
			t.Fatalf("expected 1 run, got %d", len(sarif.Runs))
		}
		if sarif.Runs[0].Tool.Driver.Name != "tf-sim" {
			t.Errorf("expected driver.name tf-sim, got %q", sarif.Runs[0].Tool.Driver.Name)
		}
		if len(sarif.Runs[0].Results) != 0 {
			t.Errorf("expected 0 results for valid verification, got %d", len(sarif.Runs[0].Results))
		}
	})

	t.Run("SARIF_Invalid", func(t *testing.T) {
		out, err := report.FormatVerificationResult(invalidRes, report.FormatSARIF)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		var sarif testSARIFLog
		if err := json.Unmarshal([]byte(out), &sarif); err != nil {
			t.Fatalf("failed to unmarshal SARIF JSON: %v\nOutput:\n%s", err, out)
		}
		if len(sarif.Runs) != 1 {
			t.Fatalf("expected 1 run, got %d", len(sarif.Runs))
		}
		run := sarif.Runs[0]
		if len(run.Results) != 3 {
			t.Fatalf("expected 3 results, got %d", len(run.Results))
		}
		if len(run.Tool.Driver.Rules) != 2 {
			t.Fatalf("expected 2 deduplicated rules (TFSIM-VERIFY-SCHEMA and TFSIM-VERIFY-FIXTURE), got %d", len(run.Tool.Driver.Rules))
		}

		if run.Results[0].RuleID != "TFSIM-VERIFY-SCHEMA" || run.Results[0].Level != "error" {
			t.Errorf("unexpected result[0] ruleId=%q level=%q", run.Results[0].RuleID, run.Results[0].Level)
		}
		if run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "policies/broken_fail_open.rego" {
			t.Errorf("expected forward-slash URI 'policies/broken_fail_open.rego', got %q", run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
		if run.Results[0].Locations[0].PhysicalLocation.Region.StartLine != 15 {
			t.Errorf("expected startLine 15, got %d", run.Results[0].Locations[0].PhysicalLocation.Region.StartLine)
		}
		if len(run.Results[0].Locations[0].LogicalLocations) != 1 || run.Results[0].Locations[0].LogicalLocations[0].FullyQualifiedName != "azurerm_storage_account.https_only_enabled" {
			t.Errorf("unexpected logicalLocations for result[0]: %+v", run.Results[0].Locations[0].LogicalLocations)
		}

		if run.Results[1].RuleID != "TFSIM-VERIFY-SCHEMA" || run.Results[1].Level != "warning" {
			t.Errorf("unexpected result[1] ruleId=%q level=%q", run.Results[1].RuleID, run.Results[1].Level)
		}
		if run.Results[1].Locations[0].PhysicalLocation.Region.StartLine != 25 {
			t.Errorf("expected startLine 25, got %d", run.Results[1].Locations[0].PhysicalLocation.Region.StartLine)
		}

		if run.Results[2].RuleID != "TFSIM-VERIFY-FIXTURE" || run.Results[2].Level != "error" {
			t.Errorf("unexpected result[2] ruleId=%q level=%q", run.Results[2].RuleID, run.Results[2].Level)
		}
		if run.Results[2].Locations[0].PhysicalLocation.Region.StartLine != 1 {
			t.Errorf("expected startLine 1, got %d", run.Results[2].Locations[0].PhysicalLocation.Region.StartLine)
		}
	})

	t.Run("SARIF_ExternalDataDiagnostic", func(t *testing.T) {
		dataRes := &model.VerificationResult{
			PolicyPath:  "policies/regions.rego",
			PackageName: "terraform.regions",
			Valid:       false,
			Diagnostics: []model.SchemaDiagnostic{
				{
					PolicyFile:   "policies/regions.rego",
					Line:         8,
					ResourceType: "data",
					InvalidPath:  "org.blocked_bukcets",
					Message:      `External data key "blocked_bukcets" does not exist at "data.org.blocked_bukcets" (did you mean "blocked_buckets"?) — potential silent fail-open bug`,
					Severity:     "ERROR",
				},
			},
		}

		out, err := report.FormatVerificationResult(dataRes, report.FormatSARIF)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		var sarif testSARIFLog
		if err := json.Unmarshal([]byte(out), &sarif); err != nil {
			t.Fatalf("failed to unmarshal SARIF JSON: %v\nOutput:\n%s", err, out)
		}
		if len(sarif.Runs) != 1 {
			t.Fatalf("expected 1 run, got %d", len(sarif.Runs))
		}
		run := sarif.Runs[0]
		if len(run.Tool.Driver.Rules) != 1 || run.Tool.Driver.Rules[0].ID != "TFSIM-VERIFY-DATA" {
			t.Fatalf("expected single rule TFSIM-VERIFY-DATA, got %+v", run.Tool.Driver.Rules)
		}
		if len(run.Results) != 1 {
			t.Fatalf("expected 1 result, got %d", len(run.Results))
		}
		if run.Results[0].RuleID != "TFSIM-VERIFY-DATA" || run.Results[0].Level != "error" {
			t.Errorf("unexpected result ruleId=%q level=%q", run.Results[0].RuleID, run.Results[0].Level)
		}
		if run.Results[0].Locations[0].PhysicalLocation.Region.StartLine != 8 {
			t.Errorf("expected startLine 8, got %d", run.Results[0].Locations[0].PhysicalLocation.Region.StartLine)
		}
		if len(run.Results[0].Locations[0].LogicalLocations) != 1 || run.Results[0].Locations[0].LogicalLocations[0].FullyQualifiedName != "data.org.blocked_bukcets" {
			t.Errorf("unexpected logicalLocations: %+v", run.Results[0].Locations[0].LogicalLocations)
		}
	})
}

// TestFormatEvalResult_SARIF tests SARIF v2.1.0 formatting for passing and blocked evaluation results.
func TestFormatEvalResult_SARIF(t *testing.T) {
	passRes := &model.EvalResult{
		SnapshotID:     "snap-prod-101",
		RepoName:       "repo-payments",
		TotalResources: 5,
		Passed:         true,
		Violations:     []model.PolicyViolation{},
	}

	blockedRes := &model.EvalResult{
		SnapshotID:     "snap-staging-202",
		RepoName:       `repos\repo-data`,
		TotalResources: 8,
		Passed:         false,
		Violations: []model.PolicyViolation{
			{
				RuleID:          "AWS-S3-ENCRYPT-001",
				Severity:        "HIGH",
				Message:         "S3 bucket must have server-side encryption enabled",
				ResourceAddress: "aws_s3_bucket.unencrypted_reports",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "unencrypted_reports",
				Remediation: &model.RemediationSpec{
					AttributePath: []string{"server_side_encryption_configuration", "rule", "sse_algorithm"},
					SuggestedVal:  "aws:kms",
					Description:   "Enable KMS encryption",
				},
			},
			{
				RuleID:          "AZURE-STORAGE-HTTPS-001",
				Severity:        "CRITICAL",
				Message:         "Storage account must enforce HTTPS traffic only",
				ResourceAddress: "azurerm_storage_account.insecure_transfer",
				ResourceType:    "azurerm_storage_account",
				ResourceName:    "insecure_transfer",
			},
			{
				RuleID:          "GCP-STORAGE-UBLA-001",
				Severity:        "MEDIUM",
				Message:         "Bucket must enable uniform bucket-level access",
				ResourceAddress: "google_storage_bucket.analytics_archive",
				ResourceType:    "google_storage_bucket",
				ResourceName:    "analytics_archive",
			},
			{
				RuleID:          "AWS-S3-ENCRYPT-001",
				Severity:        "LOW",
				Message:         "Secondary S3 bucket missing encryption",
				ResourceAddress: "aws_s3_bucket.secondary",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "secondary",
			},
		},
	}

	t.Run("SARIF_Passed", func(t *testing.T) {
		out, err := report.FormatEvalResult(passRes, report.FormatSARIF)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, `"results": []`) || !strings.Contains(out, `"rules": []`) {
			t.Errorf("expected empty results and rules arrays in SARIF output, got:\n%s", out)
		}

		var sarif testSARIFLog
		if err := json.Unmarshal([]byte(out), &sarif); err != nil {
			t.Fatalf("failed to unmarshal SARIF: %v", err)
		}
		if len(sarif.Runs[0].Results) != 0 || len(sarif.Runs[0].Tool.Driver.Rules) != 0 {
			t.Errorf("expected 0 results and 0 rules, got %d results and %d rules", len(sarif.Runs[0].Results), len(sarif.Runs[0].Tool.Driver.Rules))
		}
	})

	t.Run("SARIF_Blocked", func(t *testing.T) {
		out, err := report.FormatEvalResult(blockedRes, report.FormatSARIF)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		var sarif testSARIFLog
		if err := json.Unmarshal([]byte(out), &sarif); err != nil {
			t.Fatalf("failed to unmarshal SARIF: %v", err)
		}
		run := sarif.Runs[0]
		if len(run.Results) != 4 {
			t.Fatalf("expected 4 results, got %d", len(run.Results))
		}
		// 4 violations but only 3 distinct RuleIDs
		if len(run.Tool.Driver.Rules) != 3 {
			t.Errorf("expected 3 deduplicated rules, got %d", len(run.Tool.Driver.Rules))
		}

		expectedLevels := []string{"error", "error", "warning", "note"}
		for i, wantLevel := range expectedLevels {
			if run.Results[i].Level != wantLevel {
				t.Errorf("result[%d] expected level %q, got %q", i, wantLevel, run.Results[i].Level)
			}
			if run.Results[i].Locations[0].PhysicalLocation.ArtifactLocation.URI != "repos/repo-data" {
				t.Errorf("result[%d] expected URI 'repos/repo-data', got %q", i, run.Results[i].Locations[0].PhysicalLocation.ArtifactLocation.URI)
			}
			if run.Results[i].Locations[0].LogicalLocations[0].FullyQualifiedName != blockedRes.Violations[i].ResourceAddress {
				t.Errorf("result[%d] expected FQN %q, got %q", i, blockedRes.Violations[i].ResourceAddress, run.Results[i].Locations[0].LogicalLocations[0].FullyQualifiedName)
			}
		}

		if !strings.Contains(run.Results[0].Message.Text, "(Remediation: Enable KMS encryption)") {
			t.Errorf("expected result[0] message to include remediation description, got %q", run.Results[0].Message.Text)
		}
	})
}

// TestFormatBlastRadiusReport_SARIF tests SARIF v2.1.0 formatting for multi-repo and clean blast-radius reports.
func TestFormatBlastRadiusReport_SARIF(t *testing.T) {
	multiRep := &model.BlastRadiusReport{
		PolicyPath:         "policies/storage_encryption.rego",
		TotalReposAnalyzed: 2,
		ImpactedReposCount: 2,
		TotalPlansAnalyzed: 2,
		BlockedPlansCount:  2,
		TotalResources:     10,
		TotalViolations:    3,
		RepoImpacts: []model.RepoImpact{
			{
				RepoName:          "repo-data-azure",
				TotalPlansTested:  1,
				BlockedPlansCount: 1,
				Violations: []model.PolicyViolation{
					{
						RuleID:          "AZURE-STORAGE-HTTPS-001",
						Severity:        "HIGH",
						Message:         "Storage account must enforce HTTPS traffic only",
						ResourceAddress: "azurerm_storage_account.insecure_transfer",
						ResourceType:    "azurerm_storage_account",
						ResourceName:    "insecure_transfer",
					},
				},
			},
			{
				RepoName:          "repo-payments-aws",
				TotalPlansTested:  1,
				BlockedPlansCount: 1,
				Violations: []model.PolicyViolation{
					{
						RuleID:          "AWS-S3-ENCRYPT-001",
						Severity:        "HIGH",
						Message:         "S3 bucket must have server-side encryption enabled",
						ResourceAddress: "aws_s3_bucket.unencrypted_reports",
						ResourceType:    "aws_s3_bucket",
						ResourceName:    "unencrypted_reports",
					},
					{
						RuleID:          "AWS-S3-ENCRYPT-001",
						Severity:        "MEDIUM",
						Message:         "S3 bucket logs must have encryption enabled",
						ResourceAddress: "aws_s3_bucket.unencrypted_logs",
						ResourceType:    "aws_s3_bucket",
						ResourceName:    "unencrypted_logs",
					},
				},
			},
		},
	}

	cleanRep := &model.BlastRadiusReport{
		PolicyPath:         "policies/clean_policy.rego",
		TotalReposAnalyzed: 1,
		ImpactedReposCount: 0,
		TotalPlansAnalyzed: 1,
		BlockedPlansCount:  0,
		TotalResources:     5,
		TotalViolations:    0,
		RepoImpacts: []model.RepoImpact{
			{
				RepoName:          "repo-clean-aws",
				TotalPlansTested:  1,
				BlockedPlansCount: 0,
				Violations:        []model.PolicyViolation{},
			},
		},
	}

	t.Run("SARIF_MultiRepo", func(t *testing.T) {
		out, err := report.FormatBlastRadiusReport(multiRep, report.FormatSARIF)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		var sarif testSARIFLog
		if err := json.Unmarshal([]byte(out), &sarif); err != nil {
			t.Fatalf("failed to unmarshal SARIF: %v", err)
		}
		run := sarif.Runs[0]
		if len(run.Results) != 3 {
			t.Fatalf("expected 3 results across repos, got %d", len(run.Results))
		}
		if run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "repo-data-azure" {
			t.Errorf("expected result[0] URI 'repo-data-azure', got %q", run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
		if run.Results[1].Locations[0].PhysicalLocation.ArtifactLocation.URI != "repo-payments-aws" {
			t.Errorf("expected result[1] URI 'repo-payments-aws', got %q", run.Results[1].Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
		if run.Results[2].Locations[0].PhysicalLocation.ArtifactLocation.URI != "repo-payments-aws" {
			t.Errorf("expected result[2] URI 'repo-payments-aws', got %q", run.Results[2].Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
	})

	t.Run("SARIF_Clean", func(t *testing.T) {
		out, err := report.FormatBlastRadiusReport(cleanRep, report.FormatSARIF)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, `"results": []`) {
			t.Errorf("expected clean report SARIF to contain '\"results\": []', got:\n%s", out)
		}

		var sarif testSARIFLog
		if err := json.Unmarshal([]byte(out), &sarif); err != nil {
			t.Fatalf("failed to unmarshal SARIF: %v", err)
		}
		if len(sarif.Runs[0].Results) != 0 {
			t.Errorf("expected 0 results for clean blast radius report, got %d", len(sarif.Runs[0].Results))
		}
	})
}

// TestFormatRemediationPatches_SARIF tests SARIF v2.1.0 formatting for non-empty remediation patches.
func TestFormatRemediationPatches_SARIF(t *testing.T) {
	patch := model.RemediationPatch{
		FilePath:        `modules\storage\main.tf`,
		ResourceAddress: "azurerm_storage_account.insecure_transfer",
		OriginalHCL:     "resource \"azurerm_storage_account\" \"insecure_transfer\" {\n  https_traffic_only_enabled = false\n}\n",
		PatchedHCL:      "resource \"azurerm_storage_account\" \"insecure_transfer\" {\n  https_traffic_only_enabled = true\n}\n",
		UnifiedDiff:     "--- a/modules/storage/main.tf\n+++ b/modules/storage/main.tf\n@@ -1,3 +1,3 @@\n resource \"azurerm_storage_account\" \"insecure_transfer\" {\n-  https_traffic_only_enabled = false\n+  https_traffic_only_enabled = true\n }\n",
	}

	out, err := report.FormatRemediationPatches([]model.RemediationPatch{patch}, report.FormatSARIF)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var sarif testSARIFLog
	if err := json.Unmarshal([]byte(out), &sarif); err != nil {
		t.Fatalf("failed to unmarshal SARIF: %v\nOutput:\n%s", err, out)
	}
	if len(sarif.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(sarif.Runs))
	}
	run := sarif.Runs[0]
	if len(run.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(run.Results))
	}
	res := run.Results[0]
	if res.RuleID != "TFSIM-REMEDIATE" {
		t.Errorf("expected ruleId 'TFSIM-REMEDIATE', got %q", res.RuleID)
	}
	if res.Level != "note" {
		t.Errorf("expected level 'note', got %q", res.Level)
	}
	if res.Message.Text != patch.UnifiedDiff {
		t.Errorf("expected message.text to match UnifiedDiff, got %q", res.Message.Text)
	}
	if res.Locations[0].PhysicalLocation.ArtifactLocation.URI != "modules/storage/main.tf" {
		t.Errorf("expected normalized forward-slash URI 'modules/storage/main.tf', got %q", res.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	}
	if len(res.Locations[0].LogicalLocations) != 1 || res.Locations[0].LogicalLocations[0].FullyQualifiedName != patch.ResourceAddress {
		t.Errorf("expected logicalLocation FQN %q, got %+v", patch.ResourceAddress, res.Locations[0].LogicalLocations)
	}
}

// TestFormatRemediationPatches_SARIF_EmptyAndNil tests SARIF v2.1.0 formatting when remediation patches are nil or empty.
func TestFormatRemediationPatches_SARIF_EmptyAndNil(t *testing.T) {
	for _, tc := range []struct {
		name    string
		patches []model.RemediationPatch
		format  string
	}{
		{name: "NilSlice_LowercaseSARIF", patches: nil, format: "sarif"},
		{name: "EmptySlice_UppercaseSARIF", patches: []model.RemediationPatch{}, format: "SARIF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := report.FormatRemediationPatches(tc.patches, tc.format)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.Contains(out, `"results": []`) || !strings.Contains(out, `"rules": []`) {
				t.Errorf("expected SARIF output to contain '\"results\": []' and '\"rules\": []', got:\n%s", out)
			}

			var sarif testSARIFLog
			if err := json.Unmarshal([]byte(out), &sarif); err != nil {
				t.Fatalf("failed to unmarshal SARIF JSON: %v\nOutput:\n%s", err, out)
			}
			if sarif.Version != "2.1.0" {
				t.Errorf("expected version 2.1.0, got %q", sarif.Version)
			}
			if len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 0 {
				t.Errorf("expected 1 run with 0 results, got %+v", sarif.Runs)
			}
		})
	}
}

// TestFormatRemediationReport_AllFormats verifies table, json, markdown, and sarif output for RemediationReport.
func TestFormatRemediationReport_AllFormats(t *testing.T) {
	rep := &model.RemediationReport{
		Patches: []model.RemediationPatch{
			{
				FilePath:        "main.tf",
				ResourceAddress: "aws_ebs_volume.bad",
				RuleID:          "aws-ebs-encrypt",
				OriginalHCL:     "resource \"aws_ebs_volume\" \"bad\" {\n  encrypted = false\n}\n",
				PatchedHCL:      "resource \"aws_ebs_volume\" \"bad\" {\n  encrypted = true\n}\n",
				UnifiedDiff:     "--- a/main.tf\n+++ b/main.tf\n@@ -1,3 +1,3 @@\n resource \"aws_ebs_volume\" \"bad\" {\n-  encrypted = false\n+  encrypted = true\n }\n",
			},
		},
		Skipped: []model.RemediationDiagnostic{
			{
				RuleID:          "aws-s3-pab-acls",
				Severity:        "HIGH",
				ResourceAddress: "module.ext.aws_s3_bucket_public_access_block.this",
				Reason:          model.SkipReasonExternalModuleSource,
				FilePath:        `modules\wrapper\main.tf`,
				ModuleSource:    "terraform-aws-modules/s3-bucket/aws",
				Detail:          "Module source is external registry module.",
				Guidance:        "Update module inputs in main.tf manually.",
			},
		},
		Summary: model.RemediationSummary{
			TotalViolations: 2,
			PatchedCount:    1,
			SkippedCount:    1,
			ByReason: map[string]int{
				string(model.SkipReasonExternalModuleSource): 1,
			},
		},
	}

	t.Run("Table", func(t *testing.T) {
		out, err := report.FormatRemediationReport(rep, report.FormatTable)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for _, want := range []string{
			"Remediation Patches: 1",
			"aws_ebs_volume.bad",
			"Skipped / Manual-Review Violations: 1",
			"module.ext.aws_s3_bucket_public_access_block.this",
			"external_module_source",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("table output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("JSON", func(t *testing.T) {
		out, err := report.FormatRemediationReport(rep, report.FormatJSON)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var parsed model.RemediationReport
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("failed to unmarshal JSON: %v\n%s", err, out)
		}
		if len(parsed.Patches) != 1 || len(parsed.Skipped) != 1 {
			t.Fatalf("unexpected counts: patches=%d skipped=%d", len(parsed.Patches), len(parsed.Skipped))
		}
		if parsed.Summary.TotalViolations != 2 || parsed.Summary.PatchedCount != 1 || parsed.Summary.SkippedCount != 1 {
			t.Errorf("unexpected summary: %+v", parsed.Summary)
		}
	})

	t.Run("Markdown", func(t *testing.T) {
		out, err := report.FormatRemediationReport(rep, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for _, want := range []string{
			"# Remediation Patches (1)",
			"```diff",
			"## Skipped / Manual-Review Violations (1)",
			"| Resource | Rule | Severity | Reason | Detail | Guidance |",
			"module.ext.aws_s3_bucket_public_access_block.this",
			"external_module_source",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("markdown output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("SARIF", func(t *testing.T) {
		out, err := report.FormatRemediationReport(rep, report.FormatSARIF)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var sarif testSARIFLog
		if err := json.Unmarshal([]byte(out), &sarif); err != nil {
			t.Fatalf("failed to unmarshal SARIF: %v\n%s", err, out)
		}
		if len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 2 {
			t.Fatalf("expected 1 run with 2 results, got %+v", sarif.Runs)
		}
		r0, r1 := sarif.Runs[0].Results[0], sarif.Runs[0].Results[1]
		if r0.RuleID != "TFSIM-REMEDIATE" || r0.Level != "note" {
			t.Errorf("unexpected patch SARIF result: %+v", r0)
		}
		if r1.RuleID != "TFSIM-REMEDIATE-SKIPPED" || r1.Level != "warning" {
			t.Errorf("unexpected skipped SARIF result: %+v", r1)
		}
		if r1.Locations[0].PhysicalLocation.ArtifactLocation.URI != "modules/wrapper/main.tf" {
			t.Errorf("expected normalized forward-slash URI, got %q", r1.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
	})

	t.Run("NilAndSkippedOnlyAndInvalidFormat", func(t *testing.T) {
		jsonEmpty, err := report.FormatRemediationReport(nil, report.FormatJSON)
		if err != nil {
			t.Fatalf("nil JSON failed: %v", err)
		}
		if !strings.Contains(jsonEmpty, `"patches": []`) || !strings.Contains(jsonEmpty, `"skipped": []`) {
			t.Errorf("expected non-nil empty arrays in JSON for nil report, got:\n%s", jsonEmpty)
		}

		skippedOnly := &model.RemediationReport{
			Skipped: rep.Skipped,
			Summary: model.RemediationSummary{TotalViolations: 1, SkippedCount: 1},
		}
		mdSkippedOnly, err := report.FormatRemediationReport(skippedOnly, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("skipped-only markdown failed: %v", err)
		}
		if !strings.Contains(mdSkippedOnly, "# Remediation Patches (0)") || !strings.Contains(mdSkippedOnly, "## Skipped / Manual-Review Violations (1)") {
			t.Errorf("unexpected skipped-only markdown:\n%s", mdSkippedOnly)
		}

		if _, err := report.FormatRemediationReport(rep, "yaml"); err == nil {
			t.Error("expected error for unsupported format 'yaml'")
		}
	})
}

// TestFormatRemediationReport_MarkdownPipeAndBacktickInjection verifies GFM table cells escape pipes and newlines.
func TestFormatRemediationReport_MarkdownPipeAndBacktickInjection(t *testing.T) {
	rep := &model.RemediationReport{
		Skipped: []model.RemediationDiagnostic{
			{
				RuleID:          "aws-s3-sse-kms",
				Severity:        "HIGH",
				ResourceAddress: `aws_s3_bucket.bad["a|b"]`,
				Reason:          model.SkipReasonUnsupportedExpression,
				Detail:          "Value uses | pipe\nand newline `var.kms` </details><script>",
				Guidance:        "Fix `var.kms` |\r\nin variables.tf > 0",
			},
		},
		Summary: model.RemediationSummary{TotalViolations: 1, SkippedCount: 1},
	}

	out, err := report.FormatRemediationReport(rep, report.FormatMarkdown)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var dataRow string
	for line := range strings.SplitSeq(out, "\n") {
		if strings.Contains(line, "aws-s3-sse-kms") {
			dataRow = line
			break
		}
	}
	if dataRow == "" {
		t.Fatalf("could not find data row in markdown output:\n%s", out)
	}
	if !strings.Contains(dataRow, `\|`) {
		t.Errorf("expected escaped pipe '\\|' in markdown row, got: %s", dataRow)
	}
	if strings.Contains(dataRow, "</details>") || strings.Contains(dataRow, "<script>") {
		t.Errorf("expected raw HTML tags to be escaped in markdown row, got: %s", dataRow)
	}
	if !strings.Contains(dataRow, "&lt;/details&gt;") || !strings.Contains(dataRow, "&gt;") {
		t.Errorf("expected &lt; and &gt; escaping in markdown row, got: %s", dataRow)
	}
	if strings.Contains(dataRow, "\r") {
		t.Errorf("expected no CR in markdown row, got: %q", dataRow)
	}
	// Unescaped pipe count for a 6-column GFM table row must be 7 (leading + 5 separators + trailing).
	unescapedPipes := strings.Count(strings.ReplaceAll(dataRow, `\|`, ""), "|")
	if unescapedPipes != 7 {
		t.Errorf("expected 7 unescaped pipes (6 columns) in GFM row, got %d in: %s", unescapedPipes, dataRow)
	}
}

func TestFormatEvalAndBlastRadius_WaiversAndSARIFSuppressions(t *testing.T) {
	evalRes := &model.EvalResult{
		SnapshotID:     "snap-waivers-1",
		RepoName:       "payments-aws",
		TotalResources: 3,
		Passed:         false,
		FailOnSeverity: model.SeverityHigh,
		Violations: []model.PolicyViolation{
			{
				RuleID:          "AWS-S3-ENCRYPT-001",
				Severity:        model.SeverityCritical,
				Message:         "S3 bucket missing encryption",
				ResourceAddress: "aws_s3_bucket.expired",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "expired",
				Waiver: &model.WaiverInfo{
					Status:          model.WaiverStatusExpired,
					RuleID:          "AWS-S3-ENCRYPT-001",
					ResourcePattern: "aws_s3_bucket.expired",
					Reason:          "Legacy migration",
					Expires:         "2026-11-01",
					Note:            "Expired waiver (expired 2026-11-01): Legacy migration",
				},
			},
		},
		WaivedViolations: []model.PolicyViolation{
			{
				RuleID:          "AWS-S3-LOG-001",
				Severity:        model.SeverityHigh,
				Message:         "S3 bucket missing access logs",
				ResourceAddress: "aws_s3_bucket.waived",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "waived",
				Waiver: &model.WaiverInfo{
					Status:          model.WaiverStatusActive,
					RuleID:          "AWS-S3-LOG-001",
					ResourcePattern: "aws_s3_bucket.waived",
					Reason:          "Approved exception",
					Expires:         "2027-06-30",
					Note:            "Waived until 2027-06-30: Approved exception",
				},
			},
		},
	}

	t.Run("Eval_SARIF_ActiveAndExpired", func(t *testing.T) {
		out, err := report.FormatEvalResult(evalRes, report.FormatSARIF)
		if err != nil {
			t.Fatalf("FormatEvalResult(SARIF) failed: %v", err)
		}
		var sarif testSARIFLog
		if err := json.Unmarshal([]byte(out), &sarif); err != nil {
			t.Fatalf("unmarshal SARIF failed: %v", err)
		}
		run := sarif.Runs[0]
		if len(run.Results) != 2 {
			t.Fatalf("expected 2 SARIF results (1 expired unwaived + 1 active waived), got %d", len(run.Results))
		}
		if len(run.Tool.Driver.Rules) != 2 {
			t.Errorf("expected 2 rules in driver.rules, got %d", len(run.Tool.Driver.Rules))
		}
		// Result 0: expired unwaived -> NO suppressions, message includes expiry note.
		if len(run.Results[0].Suppressions) != 0 {
			t.Errorf("expected 0 suppressions on expired violation, got %+v", run.Results[0].Suppressions)
		}
		if !strings.Contains(run.Results[0].Message.Text, "Expired waiver (expired 2026-11-01)") {
			t.Errorf("expected expired waiver note in SARIF message, got %q", run.Results[0].Message.Text)
		}
		// Result 1: active waived -> external accepted suppression.
		if len(run.Results[1].Suppressions) != 1 {
			t.Fatalf("expected 1 suppression on active waived violation, got %d", len(run.Results[1].Suppressions))
		}
		sup := run.Results[1].Suppressions[0]
		if sup.Kind != "external" || sup.Status != "accepted" || sup.Justification != "Approved exception (expires 2027-06-30)" {
			t.Errorf("unexpected SARIF suppression: %+v", sup)
		}
	})

	t.Run("Eval_TableMarkdownJSON", func(t *testing.T) {
		tbl, err := report.FormatEvalResult(evalRes, report.FormatTable)
		if err != nil {
			t.Fatalf("FormatEvalResult(Table) failed: %v", err)
		}
		if !strings.Contains(tbl, "HIGH") || !strings.Contains(tbl, "Waived Violations:") || !strings.Contains(tbl, "2026-11-01") {
			t.Errorf("table output missing expected threshold/waiver/expiry info:\n%s", tbl)
		}

		md, err := report.FormatEvalResult(evalRes, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("FormatEvalResult(Markdown) failed: %v", err)
		}
		if !strings.Contains(md, "Fail-On Severity:") || !strings.Contains(md, "### Waived Violations") || !strings.Contains(md, "2026-11-01") {
			t.Errorf("markdown output missing expected threshold/waiver/expiry info:\n%s", md)
		}

		js, err := report.FormatEvalResult(evalRes, report.FormatJSON)
		if err != nil {
			t.Fatalf("FormatEvalResult(JSON) failed: %v", err)
		}
		if !strings.Contains(js, `"fail_on_severity": "HIGH"`) || !strings.Contains(js, `"waived_violations"`) || !strings.Contains(js, `"status": "expired"`) {
			t.Errorf("json output missing expected governance fields:\n%s", js)
		}
	})

	t.Run("Eval_DefaultEmptyOmittedFromJSON", func(t *testing.T) {
		plain := &model.EvalResult{
			SnapshotID:     "snap-plain",
			RepoName:       "payments-aws",
			TotalResources: 1,
			Passed:         true,
			Violations:     []model.PolicyViolation{},
		}
		js, err := report.FormatEvalResult(plain, report.FormatJSON)
		if err != nil {
			t.Fatalf("FormatEvalResult(JSON) failed: %v", err)
		}
		if strings.Contains(js, "waived_violations") || strings.Contains(js, "fail_on_severity") {
			t.Errorf("expected waived_violations and fail_on_severity to be omitted when empty, got:\n%s", js)
		}
	})

	rep := &model.BlastRadiusReport{
		PolicyPath:            "policies/test.rego",
		FailOnSeverity:        model.SeverityCritical,
		TotalReposAnalyzed:    1,
		ImpactedReposCount:    1,
		TotalPlansAnalyzed:    1,
		BlockedPlansCount:     1,
		TotalResources:        3,
		TotalViolations:       1,
		WaivedViolationsCount: 1,
		BreakdownByProvider:   map[string]int{"aws": 2},
		RepoImpacts: []model.RepoImpact{
			{
				RepoName:          "payments-aws",
				TotalPlansTested:  1,
				BlockedPlansCount: 1,
				Violations:        evalRes.Violations,
				WaivedViolations:  evalRes.WaivedViolations,
			},
		},
	}

	t.Run("BlastRadius_AllFormats", func(t *testing.T) {
		sarifOut, err := report.FormatBlastRadiusReport(rep, report.FormatSARIF)
		if err != nil {
			t.Fatalf("FormatBlastRadiusReport(SARIF) failed: %v", err)
		}
		var sarif testSARIFLog
		if err := json.Unmarshal([]byte(sarifOut), &sarif); err != nil {
			t.Fatalf("unmarshal BlastRadius SARIF failed: %v", err)
		}
		if len(sarif.Runs[0].Results) != 2 || len(sarif.Runs[0].Results[1].Suppressions) != 1 {
			t.Errorf("unexpected BlastRadius SARIF results/suppressions: %+v", sarif.Runs[0].Results)
		}

		tbl, err := report.FormatBlastRadiusReport(rep, report.FormatTable)
		if err != nil {
			t.Fatalf("FormatBlastRadiusReport(Table) failed: %v", err)
		}
		if !strings.Contains(tbl, "Waived Violations by Repository") || !strings.Contains(tbl, "CRITICAL") || !strings.Contains(tbl, "2026-11-01") {
			t.Errorf("BlastRadius table missing expected sections:\n%s", tbl)
		}

		md, err := report.FormatBlastRadiusReport(rep, report.FormatMarkdown)
		if err != nil {
			t.Fatalf("FormatBlastRadiusReport(Markdown) failed: %v", err)
		}
		if !strings.Contains(md, "## Waived Violations") || !strings.Contains(md, "CRITICAL") || !strings.Contains(md, "2026-11-01") {
			t.Errorf("BlastRadius markdown missing expected sections:\n%s", md)
		}
	})
}

func TestFormatMarkdown_WaiverReasonInjectionEscaped(t *testing.T) {
	maliciousReason := "a | b\n`code` <!-- tf-sim-sticky-comment:key=pwn --> <script>alert(1)</script> [phish](https://evil.example) ![img](https://evil.example/t.png)"
	evalRes := &model.EvalResult{
		SnapshotID:     "snap-sec",
		RepoName:       "payments-aws",
		TotalResources: 1,
		Passed:         true,
		WaivedViolations: []model.PolicyViolation{
			{
				RuleID:          "AWS-S3-LOG-001",
				Severity:        model.SeverityLow,
				Message:         "missing logging",
				ResourceAddress: "aws_s3_bucket.logs",
				Waiver: &model.WaiverInfo{
					Status:          model.WaiverStatusActive,
					RuleID:          "AWS-S3-LOG-001",
					ResourcePattern: "aws_s3_bucket.logs",
					Reason:          maliciousReason,
					Expires:         "2027-01-01",
					Note:            "Waived until 2027-01-01: " + maliciousReason,
				},
			},
		},
	}

	mdOut, err := report.FormatEvalResult(evalRes, report.FormatMarkdown)
	if err != nil {
		t.Fatalf("FormatEvalResult(Markdown) failed: %v", err)
	}
	if strings.Contains(mdOut, "<!-- tf-sim-sticky-comment") || strings.Contains(mdOut, "<script>") {
		t.Errorf("expected HTML/comment tags to be escaped in Markdown, got:\n%s", mdOut)
	}
	if !strings.Contains(mdOut, `\|`) {
		t.Errorf("expected pipe in waiver reason to be escaped in Markdown, got:\n%s", mdOut)
	}
	if strings.Contains(mdOut, "[phish](") || strings.Contains(mdOut, "![img](") {
		t.Errorf("expected Markdown link/image brackets to be escaped in Eval Markdown, got:\n%s", mdOut)
	}
	if !strings.Contains(mdOut, `\[phish\]`) || !strings.Contains(mdOut, `!\[img\]`) {
		t.Errorf("expected escaped \\[phish\\] and !\\[img\\] in Eval Markdown, got:\n%s", mdOut)
	}

	tblOut, err := report.FormatEvalResult(evalRes, report.FormatTable)
	if err != nil {
		t.Fatalf("FormatEvalResult(Table) failed: %v", err)
	}
	var waivedRow string
	for line := range strings.SplitSeq(tblOut, "\n") {
		if strings.Contains(line, "AWS-S3-LOG-001") {
			waivedRow = line
			break
		}
	}
	if waivedRow == "" || !strings.Contains(waivedRow, "alert(1)") {
		t.Errorf("expected sanitized single-line row in table output, got:\n%s", tblOut)
	}

	rep := &model.BlastRadiusReport{
		PolicyPath:            "policies/test.rego",
		TotalReposAnalyzed:    1,
		TotalPlansAnalyzed:    1,
		TotalResources:        1,
		WaivedViolationsCount: 1,
		BreakdownByProvider:   map[string]int{"aws": 1},
		RepoImpacts: []model.RepoImpact{
			{
				RepoName:         "payments-aws",
				TotalPlansTested: 1,
				WaivedViolations: evalRes.WaivedViolations,
			},
		},
	}
	repMd, err := report.FormatBlastRadiusReport(rep, report.FormatMarkdown)
	if err != nil {
		t.Fatalf("FormatBlastRadiusReport(Markdown) failed: %v", err)
	}
	if strings.Contains(repMd, "<!-- tf-sim-sticky-comment") || strings.Contains(repMd, "<script>") {
		t.Errorf("expected HTML/comment tags to be escaped in BlastRadius Markdown, got:\n%s", repMd)
	}
}

func TestFormatEvalResult_WarningsAllFormats(t *testing.T) {
	t.Parallel()

	// 1. Backward compatibility: zero warnings omits warning JSON fields completely.
	noWarnRes := &model.EvalResult{
		SnapshotID:     "snap-no-warn",
		RepoName:       "payments-aws",
		TotalResources: 1,
		Passed:         true,
		Violations:     []model.PolicyViolation{},
	}
	noWarnJSON, err := report.FormatEvalResult(noWarnRes, report.FormatJSON)
	if err != nil {
		t.Fatalf("FormatEvalResult(noWarn JSON) failed: %v", err)
	}
	for _, omitted := range []string{`"warnings"`, `"waived_warnings"`, `"fail_on_warn"`} {
		if strings.Contains(noWarnJSON, omitted) {
			t.Errorf("expected %s to be omitted when empty/false, got:\n%s", omitted, noWarnJSON)
		}
	}

	// 2. Mixed violations, warnings (including HIGH severity to prove SARIF still maps to "warning"), and waived warnings.
	mixedRes := &model.EvalResult{
		SnapshotID:     "snap-mixed",
		RepoName:       "payments-aws",
		TotalResources: 3,
		Passed:         false,
		FailOnWarn:     true,
		Violations: []model.PolicyViolation{
			{
				RuleID:          "DENY-001",
				Severity:        model.SeverityHigh,
				Message:         "Blocking encryption violation",
				ResourceAddress: "aws_s3_bucket.blocked",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "blocked",
			},
		},
		Warnings: []model.PolicyViolation{
			{
				RuleID:          "WARN-001",
				Severity:        model.SeverityHigh,
				Message:         "Advisory deprecation warning",
				ResourceAddress: "aws_s3_bucket.warned",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "warned",
			},
		},
		WaivedWarnings: []model.PolicyViolation{
			{
				RuleID:          "WARN-002",
				Severity:        model.SeverityLow,
				Message:         "Waived tagging warning",
				ResourceAddress: "aws_s3_bucket.waived_warn",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "waived_warn",
				Waiver: &model.WaiverInfo{
					Status:  model.WaiverStatusActive,
					RuleID:  "WARN-002",
					Reason:  "Legacy bucket",
					Expires: "2027-01-01",
				},
			},
		},
	}

	// Table
	tbl, err := report.FormatEvalResult(mixedRes, report.FormatTable)
	if err != nil {
		t.Fatalf("FormatEvalResult(table) failed: %v", err)
	}
	for _, want := range []string{"Fail-On-Warn:    enabled", "Warnings:        1", "Waived Warnings: 1", "Warnings:", "WARN-001", "Waived Warnings:", "WARN-002"} {
		if !strings.Contains(tbl, want) {
			t.Errorf("expected %q in Eval table output, got:\n%s", want, tbl)
		}
	}

	// Markdown
	md, err := report.FormatEvalResult(mixedRes, report.FormatMarkdown)
	if err != nil {
		t.Fatalf("FormatEvalResult(markdown) failed: %v", err)
	}
	for _, want := range []string{"- **Fail-On Warn:** `enabled`", "- **Total Warnings:** 1", "- **Waived Warnings:** 1", "### Violations", "### Warnings", "WARN-001", "### Waived Warnings", "WARN-002"} {
		if !strings.Contains(md, want) {
			t.Errorf("expected %q in Eval markdown output, got:\n%s", want, md)
		}
	}

	// JSON
	js, err := report.FormatEvalResult(mixedRes, report.FormatJSON)
	if err != nil {
		t.Fatalf("FormatEvalResult(json) failed: %v", err)
	}
	for _, want := range []string{`"fail_on_warn": true`, `"warnings"`, `"waived_warnings"`, `"WARN-001"`, `"WARN-002"`} {
		if !strings.Contains(js, want) {
			t.Errorf("expected %q in Eval JSON output, got:\n%s", want, js)
		}
	}

	// SARIF
	sarifStr, err := report.FormatEvalResult(mixedRes, report.FormatSARIF)
	if err != nil {
		t.Fatalf("FormatEvalResult(sarif) failed: %v", err)
	}
	var sarifDoc struct {
		Runs []struct {
			Results []struct {
				RuleID       string `json:"ruleId"`
				Level        string `json:"level"`
				Suppressions []any  `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarifStr), &sarifDoc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if len(sarifDoc.Runs) != 1 || len(sarifDoc.Runs[0].Results) != 3 {
		t.Fatalf("expected 3 SARIF results, got %+v", sarifDoc)
	}
	levels := map[string]string{}
	suppressed := map[string]bool{}
	for _, r := range sarifDoc.Runs[0].Results {
		levels[r.RuleID] = r.Level
		suppressed[r.RuleID] = len(r.Suppressions) > 0
	}
	if levels["DENY-001"] != "error" {
		t.Errorf("expected DENY-001 SARIF level 'error', got %q", levels["DENY-001"])
	}
	if levels["WARN-001"] != "warning" {
		t.Errorf("expected WARN-001 SARIF level 'warning', got %q", levels["WARN-001"])
	}
	if levels["WARN-002"] != "warning" || !suppressed["WARN-002"] {
		t.Errorf("expected WARN-002 SARIF level 'warning' with suppression, got level=%q suppressed=%v", levels["WARN-002"], suppressed["WARN-002"])
	}
}

func TestFormatBlastRadiusReport_WarningsAllFormats(t *testing.T) {
	t.Parallel()

	// 1. Backward compatibility: zero warnings omits warning JSON fields completely.
	noWarnRep := &model.BlastRadiusReport{
		PolicyPath:          "policies/deny.rego",
		TotalReposAnalyzed:  1,
		TotalPlansAnalyzed:  1,
		TotalResources:      1,
		BreakdownByProvider: map[string]int{},
		RepoImpacts: []model.RepoImpact{
			{RepoName: "repo-a", TotalPlansTested: 1, Violations: []model.PolicyViolation{}},
		},
	}
	noWarnJSON, err := report.FormatBlastRadiusReport(noWarnRep, report.FormatJSON)
	if err != nil {
		t.Fatalf("FormatBlastRadiusReport(noWarn JSON) failed: %v", err)
	}
	for _, omitted := range []string{`"total_warnings"`, `"warned_plans_count"`, `"waived_warnings_count"`, `"fail_on_warn"`, `"warnings"`, `"waived_warnings"`} {
		if strings.Contains(noWarnJSON, omitted) {
			t.Errorf("expected %s to be omitted when empty/false, got:\n%s", omitted, noWarnJSON)
		}
	}

	// 2. Report with warnings and waived warnings.
	rep := &model.BlastRadiusReport{
		PolicyPath:          "policies/mixed.rego",
		TotalReposAnalyzed:  1,
		ImpactedReposCount:  0,
		TotalPlansAnalyzed:  1,
		BlockedPlansCount:   0,
		WarnedPlansCount:    1,
		TotalResources:      2,
		TotalViolations:     0,
		TotalWarnings:       1,
		WaivedWarningsCount: 1,
		BreakdownByProvider: map[string]int{},
		RepoImpacts: []model.RepoImpact{
			{
				RepoName:         "repo-warn",
				TotalPlansTested: 1,
				WarnedPlansCount: 1,
				Violations:       []model.PolicyViolation{},
				Warnings: []model.PolicyViolation{
					{
						RuleID:          "BT-WARN-001",
						Severity:        model.SeverityLow,
						Message:         "Advisory warning in backtest",
						ResourceAddress: "aws_s3_bucket.w1",
						ResourceType:    "aws_s3_bucket",
						ResourceName:    "w1",
					},
				},
				WaivedWarnings: []model.PolicyViolation{
					{
						RuleID:          "BT-WARN-002",
						Severity:        model.SeverityMedium,
						Message:         "Waived warning in backtest",
						ResourceAddress: "aws_s3_bucket.w2",
						ResourceType:    "aws_s3_bucket",
						ResourceName:    "w2",
						Waiver: &model.WaiverInfo{
							Status:  model.WaiverStatusActive,
							RuleID:  "BT-WARN-002",
							Reason:  "Approved",
							Expires: "2027-01-01",
						},
					},
				},
			},
		},
	}

	tbl, err := report.FormatBlastRadiusReport(rep, report.FormatTable)
	if err != nil {
		t.Fatalf("FormatBlastRadiusReport(table) failed: %v", err)
	}
	for _, want := range []string{"Warned Plans:       1", "Total Warnings:     1", "Waived Warnings:    1", "WARNINGS", "--- Detailed Warnings by Repository ---", "BT-WARN-001", "--- Waived Warnings by Repository ---", "BT-WARN-002"} {
		if !strings.Contains(tbl, want) {
			t.Errorf("expected %q in BlastRadius table output, got:\n%s", want, tbl)
		}
	}

	md, err := report.FormatBlastRadiusReport(rep, report.FormatMarkdown)
	if err != nil {
		t.Fatalf("FormatBlastRadiusReport(markdown) failed: %v", err)
	}
	for _, want := range []string{"| Warned Plans | 1 |", "| Total Policy Warnings | 1 |", "| Waived Policy Warnings | 1 |", "| Warnings | Status |", "## Advisory Warnings", "BT-WARN-001", "## Waived Warnings", "BT-WARN-002"} {
		if !strings.Contains(md, want) {
			t.Errorf("expected %q in BlastRadius markdown output, got:\n%s", want, md)
		}
	}

	sarifStr, err := report.FormatBlastRadiusReport(rep, report.FormatSARIF)
	if err != nil {
		t.Fatalf("FormatBlastRadiusReport(sarif) failed: %v", err)
	}
	var sarifDoc struct {
		Runs []struct {
			Results []struct {
				RuleID       string `json:"ruleId"`
				Level        string `json:"level"`
				Suppressions []any  `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarifStr), &sarifDoc); err != nil {
		t.Fatalf("unmarshal BlastRadius SARIF: %v", err)
	}
	if len(sarifDoc.Runs) != 1 || len(sarifDoc.Runs[0].Results) != 2 {
		t.Fatalf("expected 2 SARIF results, got %+v", sarifDoc)
	}
	for _, r := range sarifDoc.Runs[0].Results {
		if r.Level != "warning" {
			t.Errorf("expected SARIF level 'warning' for %s, got %q", r.RuleID, r.Level)
		}
	}
}

type testJUnitTestSuites struct {
	XMLName  xml.Name             `xml:"testsuites"`
	Name     string               `xml:"name,attr"`
	Tests    int                  `xml:"tests,attr"`
	Failures int                  `xml:"failures,attr"`
	Errors   int                  `xml:"errors,attr"`
	Skipped  int                  `xml:"skipped,attr"`
	Suites   []testJUnitTestSuite `xml:"testsuite"`
}

type testJUnitTestSuite struct {
	Name      string              `xml:"name,attr"`
	Tests     int                 `xml:"tests,attr"`
	Failures  int                 `xml:"failures,attr"`
	Errors    int                 `xml:"errors,attr"`
	Skipped   int                 `xml:"skipped,attr"`
	TestCases []testJUnitTestCase `xml:"testcase"`
}

type testJUnitTestCase struct {
	Name      string `xml:"name,attr"`
	ClassName string `xml:"classname,attr"`
	Failure   *struct {
		Message string `xml:"message,attr"`
		Type    string `xml:"type,attr"`
		Body    string `xml:",chardata"`
	} `xml:"failure"`
	Skipped *struct {
		Message string `xml:"message,attr"`
		Type    string `xml:"type,attr"`
	} `xml:"skipped"`
}

func parseJUnitXML(t *testing.T, raw string) testJUnitTestSuites {
	t.Helper()
	if !strings.HasPrefix(raw, xml.Header) {
		t.Errorf("expected JUnit XML output to start with XML header, got:\n%s", raw)
	}
	var suites testJUnitTestSuites
	if err := xml.Unmarshal([]byte(raw), &suites); err != nil {
		t.Fatalf("failed to unmarshal JUnit XML: %v\nOutput:\n%s", err, raw)
	}
	return suites
}

func TestNormalizeFormat(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"table", report.FormatTable},
		{" JSON ", report.FormatJSON},
		{"Markdown", report.FormatMarkdown},
		{"SARIF", report.FormatSARIF},
		{" JUnit ", report.FormatJUnit},
	}
	for _, tc := range valid {
		got, err := report.NormalizeFormat(tc.in)
		if err != nil {
			t.Errorf("NormalizeFormat(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("NormalizeFormat(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if _, err := report.NormalizeFormat("xml"); err == nil {
		t.Errorf("expected error for unsupported format 'xml'")
	}
}

func TestFormatVerificationResult_JUnit(t *testing.T) {
	t.Run("Valid_EmitsPassingTestCase", func(t *testing.T) {
		res := &model.VerificationResult{
			PolicyPath:  "policies/storage_encryption.rego",
			PackageName: "tfsim",
			Valid:       true,
		}
		out, err := report.FormatVerificationResult(res, report.FormatJUnit)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if parsed.Tests != 1 || parsed.Failures != 0 || parsed.Skipped != 0 {
			t.Fatalf("expected 1 passing test, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
		if len(parsed.Suites) != 1 || len(parsed.Suites[0].TestCases) != 1 {
			t.Fatalf("expected 1 suite with 1 testcase, got %+v", parsed.Suites)
		}
		if parsed.Suites[0].TestCases[0].Failure != nil || parsed.Suites[0].TestCases[0].Skipped != nil {
			t.Errorf("expected passing testcase without failure/skipped, got %+v", parsed.Suites[0].TestCases[0])
		}
	})

	t.Run("Invalid_MapsDiagnosticsToFailures", func(t *testing.T) {
		res := &model.VerificationResult{
			PolicyPath:  "policies/broken.rego",
			PackageName: "tfsim",
			Valid:       false,
			Diagnostics: []model.SchemaDiagnostic{
				{
					PolicyFile:   "policies/broken.rego",
					Line:         15,
					ResourceType: "azurerm_storage_account",
					InvalidPath:  "https_only_enabled",
					Message:      "attribute https_only_enabled does not exist",
					Severity:     "ERROR",
				},
				{
					PolicyFile: "policies/broken.rego",
					Line:       22,
					Message:    "syntax error",
					Severity:   "WARNING",
				},
			},
		}
		out, err := report.FormatVerificationResult(res, " JUNIT ")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if parsed.Tests != 2 || parsed.Failures != 2 || parsed.Skipped != 0 {
			t.Fatalf("expected 2 failures, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
		tc0 := parsed.Suites[0].TestCases[0]
		if tc0.Failure == nil || tc0.Failure.Type != "ERROR" || !strings.Contains(tc0.Failure.Message, "https_only_enabled") {
			t.Errorf("unexpected failure element: %+v", tc0.Failure)
		}
		if !strings.Contains(tc0.Failure.Body, "azurerm_storage_account") {
			t.Errorf("expected failure body to include resource type, got: %s", tc0.Failure.Body)
		}
	})
}

func TestFormatEvalResult_JUnit(t *testing.T) {
	t.Run("Passed_EmitsPassingTestCase", func(t *testing.T) {
		res := &model.EvalResult{
			SnapshotID:     "snap-1",
			RepoName:       "payments-aws",
			TotalResources: 3,
			Passed:         true,
		}
		out, err := report.FormatEvalResult(res, report.FormatJUnit)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if parsed.Tests != 1 || parsed.Failures != 0 || parsed.Skipped != 0 {
			t.Fatalf("expected 1 passing test, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
	})

	t.Run("BlockedAndWaived_MapsFailuresAndSkipped", func(t *testing.T) {
		res := &model.EvalResult{
			SnapshotID:     "snap-2",
			RepoName:       "data-aws",
			TotalResources: 4,
			Passed:         false,
			Violations: []model.PolicyViolation{
				{
					RuleID:          "AWS-S3-ENCRYPT-001",
					Severity:        "HIGH",
					Message:         "S3 bucket must have server-side encryption enabled",
					ResourceAddress: "aws_s3_bucket.logs",
					Remediation: &model.RemediationSpec{
						Description: "Enable KMS encryption",
					},
				},
			},
			WaivedViolations: []model.PolicyViolation{
				{
					RuleID:          "AWS-S3-LOG-001",
					Severity:        "MEDIUM",
					Message:         "S3 bucket should enable access logging",
					ResourceAddress: "aws_s3_bucket.legacy",
					Waiver: &model.WaiverInfo{
						Status:  model.WaiverStatusActive,
						Reason:  "Legacy bucket pending migration",
						Expires: "2027-06-01",
					},
				},
			},
		}
		out, err := report.FormatEvalResult(res, report.FormatJUnit)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if parsed.Tests != 2 || parsed.Failures != 1 || parsed.Skipped != 1 {
			t.Fatalf("expected tests=2 failures=1 skipped=1, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
		tcFail := parsed.Suites[0].TestCases[0]
		if tcFail.Failure == nil || tcFail.Failure.Type != "HIGH" || !strings.Contains(tcFail.Failure.Body, "Enable KMS encryption") {
			t.Errorf("unexpected failure testcase: %+v", tcFail)
		}
		tcSkip := parsed.Suites[0].TestCases[1]
		if tcSkip.Skipped == nil || tcSkip.Skipped.Type != "waived" || !strings.Contains(tcSkip.Skipped.Message, "Legacy bucket pending migration") {
			t.Errorf("unexpected skipped testcase: %+v", tcSkip)
		}
	})

	t.Run("AllWaived_ZeroFailuresEmitsPassingAndSkipped", func(t *testing.T) {
		res := &model.EvalResult{
			SnapshotID:     "snap-3",
			RepoName:       "waived-only",
			TotalResources: 1,
			Passed:         true,
			WaivedViolations: []model.PolicyViolation{
				{
					RuleID:          "AWS-S3-ENCRYPT-001",
					Severity:        "HIGH",
					Message:         "S3 bucket must have encryption",
					ResourceAddress: "aws_s3_bucket.waived",
					Waiver: &model.WaiverInfo{
						Status: model.WaiverStatusActive,
						Reason: "Approved waiver",
					},
				},
			},
		}
		out, err := report.FormatEvalResult(res, report.FormatJUnit)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if parsed.Tests != 2 || parsed.Failures != 0 || parsed.Skipped != 1 {
			t.Fatalf("expected tests=2 failures=0 skipped=1, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
		if parsed.Suites[0].TestCases[0].Failure != nil || parsed.Suites[0].TestCases[0].Skipped != nil {
			t.Errorf("expected first testcase to be passing, got %+v", parsed.Suites[0].TestCases[0])
		}
		if parsed.Suites[0].TestCases[1].Skipped == nil {
			t.Errorf("expected second testcase to be skipped, got %+v", parsed.Suites[0].TestCases[1])
		}
	})
}

func TestFormatBlastRadiusReport_JUnit(t *testing.T) {
	t.Run("MultiRepo_WithFailuresAndWaivedAndClean", func(t *testing.T) {
		rep := &model.BlastRadiusReport{
			PolicyPath: "policies/storage.rego",
			RepoImpacts: []model.RepoImpact{
				{
					RepoName: "repo-impacted",
					Violations: []model.PolicyViolation{
						{
							RuleID:          "AWS-S3-ENCRYPT-001",
							Severity:        "HIGH",
							Message:         "Missing encryption",
							ResourceAddress: "aws_s3_bucket.raw",
						},
					},
					WaivedViolations: []model.PolicyViolation{
						{
							RuleID:          "AWS-S3-LOG-001",
							Severity:        "LOW",
							Message:         "Missing logging",
							ResourceAddress: "aws_s3_bucket.raw",
							Waiver:          &model.WaiverInfo{Status: model.WaiverStatusActive, Reason: "Temp waiver"},
						},
					},
				},
				{
					RepoName: "repo-clean",
				},
			},
		}
		out, err := report.FormatBlastRadiusReport(rep, report.FormatJUnit)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if len(parsed.Suites) != 2 {
			t.Fatalf("expected 2 suites, got %d", len(parsed.Suites))
		}
		if parsed.Tests != 3 || parsed.Failures != 1 || parsed.Skipped != 1 {
			t.Fatalf("expected tests=3 failures=1 skipped=1, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
		if parsed.Suites[1].Tests != 1 || parsed.Suites[1].Failures != 0 {
			t.Errorf("expected clean repo suite to have 1 passing test, got %+v", parsed.Suites[1])
		}
	})

	t.Run("EmptyRepoImpacts_EmitsPassingTestCase", func(t *testing.T) {
		rep := &model.BlastRadiusReport{PolicyPath: "policies/clean.rego"}
		out, err := report.FormatBlastRadiusReport(rep, report.FormatJUnit)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if parsed.Tests != 1 || parsed.Failures != 0 || parsed.Skipped != 0 {
			t.Fatalf("expected 1 passing test, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
	})
}

func TestFormatRemediation_JUnit(t *testing.T) {
	t.Run("Patches_Empty_EmitsPassingTestCase", func(t *testing.T) {
		out, err := report.FormatRemediationPatches(nil, report.FormatJUnit)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if parsed.Tests != 1 || parsed.Failures != 0 || parsed.Skipped != 0 {
			t.Fatalf("expected 1 passing test, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
	})

	t.Run("Patches_NonEmpty_EmitsPassingCases", func(t *testing.T) {
		patches := []model.RemediationPatch{
			{
				FilePath:        "main.tf",
				ResourceAddress: "aws_s3_bucket.logs",
				RuleID:          "AWS-S3-ENCRYPT-001",
				UnifiedDiff:     "+ sse_algorithm = \"aws:kms\"",
			},
		}
		out, err := report.FormatRemediationPatches(patches, report.FormatJUnit)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if parsed.Tests != 1 || parsed.Failures != 0 || parsed.Skipped != 0 {
			t.Fatalf("expected 1 passing test, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
		if !strings.Contains(parsed.Suites[0].TestCases[0].Name, "AWS-S3-ENCRYPT-001") {
			t.Errorf("expected testcase name to include rule ID, got %q", parsed.Suites[0].TestCases[0].Name)
		}
	})

	t.Run("Report_PatchesAndSkipped", func(t *testing.T) {
		rep := &model.RemediationReport{
			Patches: []model.RemediationPatch{
				{
					FilePath:        "main.tf",
					ResourceAddress: "aws_s3_bucket.logs",
					RuleID:          "AWS-S3-ENCRYPT-001",
				},
			},
			Skipped: []model.RemediationDiagnostic{
				{
					RuleID:          "GCP-STORAGE-001",
					Severity:        "HIGH",
					ResourceAddress: "module.ext.google_storage_bucket.data",
					Reason:          model.SkipReasonExternalModuleSource,
					FilePath:        "main.tf",
					Detail:          "External registry module cannot be patched locally",
					Guidance:        "Update module inputs",
				},
			},
		}
		out, err := report.FormatRemediationReport(rep, report.FormatJUnit)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if parsed.Tests != 2 || parsed.Failures != 0 || parsed.Skipped != 1 {
			t.Fatalf("expected tests=2 failures=0 skipped=1, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
		tcSkip := parsed.Suites[0].TestCases[1]
		if tcSkip.Skipped == nil || tcSkip.Skipped.Type != string(model.SkipReasonExternalModuleSource) {
			t.Errorf("unexpected skipped remediation testcase: %+v", tcSkip)
		}
		if !strings.Contains(tcSkip.Skipped.Message, "Update module inputs") {
			t.Errorf("expected guidance in skipped message, got: %q", tcSkip.Skipped.Message)
		}
	})

	t.Run("Report_Nil_EmitsPassingTestCase", func(t *testing.T) {
		out, err := report.FormatRemediationReport(nil, report.FormatJUnit)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		parsed := parseJUnitXML(t, out)
		if parsed.Tests != 1 || parsed.Failures != 0 || parsed.Skipped != 0 {
			t.Fatalf("expected 1 passing test, got tests=%d failures=%d skipped=%d", parsed.Tests, parsed.Failures, parsed.Skipped)
		}
	})
}
