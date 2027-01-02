package backtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/justr00t/tf-sim/internal/engine"
	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/parser"
	"github.com/justr00t/tf-sim/internal/policy"
)

// TestNewRunner_Defaults verifies that NewRunner initializes with production defaults.
func TestNewRunner_Defaults(t *testing.T) {
	r := NewRunner()
	if r == nil {
		t.Fatal("expected non-nil Runner")
	}
	if r.evaluator == nil {
		t.Error("expected default evaluator to be non-nil")
	}
	if r.parser == nil {
		t.Error("expected default parser to be non-nil")
	}
	if r.concurrency < 1 {
		t.Errorf("expected concurrency >= 1, got %d", r.concurrency)
	}
}

// TestNewRunner_WithOptions verifies functional option injection and concurrency clamping.
func TestNewRunner_WithOptions(t *testing.T) {
	customEval := engine.NewEvaluator()
	customParser := parser.NewParser()

	r := NewRunner(
		WithEvaluator(customEval),
		WithParser(customParser),
		WithConcurrency(4),
	)
	if r.evaluator != customEval {
		t.Error("expected custom evaluator to be configured")
	}
	if r.parser != customParser {
		t.Error("expected custom parser to be configured")
	}
	if r.concurrency != 4 {
		t.Errorf("expected concurrency 4, got %d", r.concurrency)
	}

	// Concurrency clamping
	rClamped := NewRunner(WithConcurrency(-5))
	if rClamped.concurrency != 1 {
		t.Errorf("expected clamped concurrency 1 for negative input, got %d", rClamped.concurrency)
	}

	rZero := NewRunner(WithConcurrency(0))
	if rZero.concurrency != 1 {
		t.Errorf("expected clamped concurrency 1 for zero input, got %d", rZero.concurrency)
	}
}

// TestRunBacktest_MultiCloudCorpus executes an integration backtest across AWS, Azure, and GCP snapshots.
func TestRunBacktest_MultiCloudCorpus(t *testing.T) {
	ctx := context.Background()
	p := parser.NewParser()

	awsPlan := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	azurePlan := filepath.Join("..", "..", "testdata", "plans", "repo_data_azure.json")
	gcpPlan := filepath.Join("..", "..", "testdata", "plans", "repo_ml_gcp.json")
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	snapAWS, err := p.ParsePlanFile(ctx, awsPlan, "repo-payments-aws")
	if err != nil {
		t.Fatalf("failed to parse AWS plan: %v", err)
	}
	snapAzure, err := p.ParsePlanFile(ctx, azurePlan, "repo-data-azure")
	if err != nil {
		t.Fatalf("failed to parse Azure plan: %v", err)
	}
	snapGCP, err := p.ParsePlanFile(ctx, gcpPlan, "repo-ml-gcp")
	if err != nil {
		t.Fatalf("failed to parse GCP plan: %v", err)
	}

	runner := NewRunner()
	report, err := runner.RunBacktest(ctx, []string{policyPath}, []*model.PlanSnapshot{snapAWS, snapAzure, snapGCP})
	if err != nil {
		t.Fatalf("RunBacktest failed: %v", err)
	}

	if report.TotalReposAnalyzed != 3 {
		t.Errorf("expected TotalReposAnalyzed=3, got %d", report.TotalReposAnalyzed)
	}
	if report.ImpactedReposCount != 3 {
		t.Errorf("expected ImpactedReposCount=3, got %d", report.ImpactedReposCount)
	}
	if report.TotalPlansAnalyzed != 3 {
		t.Errorf("expected TotalPlansAnalyzed=3, got %d", report.TotalPlansAnalyzed)
	}
	if report.BlockedPlansCount != 3 {
		t.Errorf("expected BlockedPlansCount=3, got %d", report.BlockedPlansCount)
	}
	if report.TotalResources != 6 {
		t.Errorf("expected TotalResources=6, got %d", report.TotalResources)
	}
	if report.TotalViolations != 3 {
		t.Errorf("expected TotalViolations=3, got %d", report.TotalViolations)
	}

	expectedBreakdown := map[string]int{
		"aws":     1,
		"azurerm": 1,
		"google":  1,
	}
	for prov, count := range expectedBreakdown {
		if report.BreakdownByProvider[prov] != count {
			t.Errorf("expected BreakdownByProvider[%q]=%d, got %d", prov, count, report.BreakdownByProvider[prov])
		}
	}

	if len(report.RepoImpacts) != 3 {
		t.Fatalf("expected 3 RepoImpacts, got %d", len(report.RepoImpacts))
	}

	expectedRepos := []string{"repo-data-azure", "repo-ml-gcp", "repo-payments-aws"}
	for i, expected := range expectedRepos {
		if report.RepoImpacts[i].RepoName != expected {
			t.Errorf("expected RepoImpacts[%d].RepoName=%q, got %q", i, expected, report.RepoImpacts[i].RepoName)
		}
	}

	// Azure verification: 1 violation AZURE-STORAGE-HTTPS-001 on azurerm_storage_account.insecure_transfer
	azureImpact := report.RepoImpacts[0]
	if len(azureImpact.Violations) != 1 {
		t.Fatalf("expected 1 violation in repo-data-azure, got %d", len(azureImpact.Violations))
	}
	if azureImpact.Violations[0].RuleID != "AZURE-STORAGE-HTTPS-001" {
		t.Errorf("expected AZURE-STORAGE-HTTPS-001, got %s", azureImpact.Violations[0].RuleID)
	}
	if azureImpact.Violations[0].ResourceAddress != "azurerm_storage_account.insecure_transfer" {
		t.Errorf("expected azurerm_storage_account.insecure_transfer, got %s", azureImpact.Violations[0].ResourceAddress)
	}

	// GCP verification: 1 violation GCP-STORAGE-UBLA-001 on google_storage_bucket.open_training_data
	gcpImpact := report.RepoImpacts[1]
	if len(gcpImpact.Violations) != 1 {
		t.Fatalf("expected 1 violation in repo-ml-gcp, got %d", len(gcpImpact.Violations))
	}
	if gcpImpact.Violations[0].RuleID != "GCP-STORAGE-UBLA-001" {
		t.Errorf("expected GCP-STORAGE-UBLA-001, got %s", gcpImpact.Violations[0].RuleID)
	}
	if gcpImpact.Violations[0].ResourceAddress != "google_storage_bucket.open_training_data" {
		t.Errorf("expected google_storage_bucket.open_training_data, got %s", gcpImpact.Violations[0].ResourceAddress)
	}

	// AWS verification: 1 violation AWS-S3-ENCRYPT-001 on aws_s3_bucket.unencrypted_reports
	awsImpact := report.RepoImpacts[2]
	if len(awsImpact.Violations) != 1 {
		t.Fatalf("expected 1 violation in repo-payments-aws, got %d", len(awsImpact.Violations))
	}
	if awsImpact.Violations[0].RuleID != "AWS-S3-ENCRYPT-001" {
		t.Errorf("expected AWS-S3-ENCRYPT-001, got %s", awsImpact.Violations[0].RuleID)
	}
	if awsImpact.Violations[0].ResourceAddress != "aws_s3_bucket.unencrypted_reports" {
		t.Errorf("expected aws_s3_bucket.unencrypted_reports, got %s", awsImpact.Violations[0].ResourceAddress)
	}
}

// TestRunBacktest_MultiSnapshotsPerRepo verifies aggregation of multiple historical snapshots for a single repo.
func TestRunBacktest_MultiSnapshotsPerRepo(t *testing.T) {
	ctx := context.Background()
	p := parser.NewParser()
	awsPlan := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	snapAWS, err := p.ParsePlanFile(ctx, awsPlan, "repo-payments-aws")
	if err != nil {
		t.Fatalf("failed to parse AWS plan: %v", err)
	}
	if len(snapAWS.ResourceChanges) < 2 {
		t.Fatalf("expected at least 2 resource changes in AWS plan, got %d", len(snapAWS.ResourceChanges))
	}

	snapCompliant := &model.PlanSnapshot{
		SnapshotID:      "snap-compliant",
		RepoName:        "repo-payments-aws",
		ResourceChanges: []model.ResourceChange{snapAWS.ResourceChanges[0]},
	}
	snapViolating := &model.PlanSnapshot{
		SnapshotID:      "snap-violating",
		RepoName:        "repo-payments-aws",
		ResourceChanges: []model.ResourceChange{snapAWS.ResourceChanges[1]},
	}

	runner := NewRunner()
	report, err := runner.RunBacktest(ctx, []string{policyPath}, []*model.PlanSnapshot{snapCompliant, snapViolating})
	if err != nil {
		t.Fatalf("RunBacktest failed: %v", err)
	}

	if report.TotalReposAnalyzed != 1 {
		t.Errorf("expected TotalReposAnalyzed=1, got %d", report.TotalReposAnalyzed)
	}
	if report.ImpactedReposCount != 1 {
		t.Errorf("expected ImpactedReposCount=1, got %d", report.ImpactedReposCount)
	}
	if report.TotalPlansAnalyzed != 2 {
		t.Errorf("expected TotalPlansAnalyzed=2, got %d", report.TotalPlansAnalyzed)
	}
	if report.BlockedPlansCount != 1 {
		t.Errorf("expected BlockedPlansCount=1, got %d", report.BlockedPlansCount)
	}
	if len(report.RepoImpacts) != 1 {
		t.Fatalf("expected 1 RepoImpact, got %d", len(report.RepoImpacts))
	}
	impact := report.RepoImpacts[0]
	if impact.TotalPlansTested != 2 {
		t.Errorf("expected TotalPlansTested=2, got %d", impact.TotalPlansTested)
	}
	if impact.BlockedPlansCount != 1 {
		t.Errorf("expected BlockedPlansCount=1, got %d", impact.BlockedPlansCount)
	}
	if len(impact.Violations) != 1 {
		t.Errorf("expected 1 violation, got %d", len(impact.Violations))
	}
}

// TestRunBacktest_CleanPassingBacktest verifies zero false positives for fully compliant snapshots.
func TestRunBacktest_CleanPassingBacktest(t *testing.T) {
	ctx := context.Background()
	p := parser.NewParser()
	awsPlan := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	snapAWS, err := p.ParsePlanFile(ctx, awsPlan, "repo-clean-aws")
	if err != nil {
		t.Fatalf("failed to parse AWS plan: %v", err)
	}

	snapClean := &model.PlanSnapshot{
		SnapshotID:      "snap-clean",
		RepoName:        "repo-clean-aws",
		ResourceChanges: []model.ResourceChange{snapAWS.ResourceChanges[0]}, // compliant bucket
	}

	runner := NewRunner()
	report, err := runner.RunBacktest(ctx, []string{policyPath}, []*model.PlanSnapshot{snapClean})
	if err != nil {
		t.Fatalf("RunBacktest failed: %v", err)
	}

	if report.ImpactedReposCount != 0 {
		t.Errorf("expected ImpactedReposCount=0, got %d", report.ImpactedReposCount)
	}
	if report.BlockedPlansCount != 0 {
		t.Errorf("expected BlockedPlansCount=0, got %d", report.BlockedPlansCount)
	}
	if report.TotalViolations != 0 {
		t.Errorf("expected TotalViolations=0, got %d", report.TotalViolations)
	}
	if len(report.BreakdownByProvider) != 0 {
		t.Errorf("expected empty BreakdownByProvider, got %v", report.BreakdownByProvider)
	}
	if len(report.RepoImpacts) != 1 {
		t.Fatalf("expected 1 RepoImpact, got %d", len(report.RepoImpacts))
	}
	if report.RepoImpacts[0].BlockedPlansCount != 0 {
		t.Errorf("expected BlockedPlansCount=0, got %d", report.RepoImpacts[0].BlockedPlansCount)
	}
	if len(report.RepoImpacts[0].Violations) != 0 {
		t.Errorf("expected 0 violations, got %d", len(report.RepoImpacts[0].Violations))
	}
}

// TestExtractProviderName validates cloud-agnostic provider identification across various inputs.
func TestExtractProviderName(t *testing.T) {
	tests := []struct {
		rcProviderName string
		resourceType   string
		expected       string
	}{
		{"registry.terraform.io/hashicorp/aws", "aws_s3_bucket", "aws"},
		{"hashicorp/azurerm", "azurerm_storage_account", "azurerm"},
		{"google", "google_storage_bucket", "google"},
		{"", "google_storage_bucket", "google"},
		{"", "kubernetes_pod", "kubernetes"},
		{"", "random_string", "random"},
		{"", "simple", "unknown"},
		{"", "", "unknown"},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s_%s", tt.rcProviderName, tt.resourceType), func(t *testing.T) {
			got := ExtractProviderName(tt.rcProviderName, tt.resourceType)
			if got != tt.expected {
				t.Errorf("ExtractProviderName(%q, %q) = %q, expected %q", tt.rcProviderName, tt.resourceType, got, tt.expected)
			}
		})
	}
}

// TestRunBacktest_EmptySnapshots validates graceful zeroed report generation when snapshot list is empty.
func TestRunBacktest_EmptySnapshots(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	runner := NewRunner()
	report, err := runner.RunBacktest(ctx, []string{policyPath}, []*model.PlanSnapshot{})
	if err != nil {
		t.Fatalf("expected nil error for empty snapshots, got: %v", err)
	}
	if report == nil {
		t.Fatal("expected non-nil report for empty snapshots")
	}
	if report.TotalReposAnalyzed != 0 {
		t.Errorf("expected TotalReposAnalyzed=0, got %d", report.TotalReposAnalyzed)
	}
	if report.ImpactedReposCount != 0 {
		t.Errorf("expected ImpactedReposCount=0, got %d", report.ImpactedReposCount)
	}
	if report.TotalPlansAnalyzed != 0 {
		t.Errorf("expected TotalPlansAnalyzed=0, got %d", report.TotalPlansAnalyzed)
	}
	if report.BlockedPlansCount != 0 {
		t.Errorf("expected BlockedPlansCount=0, got %d", report.BlockedPlansCount)
	}
	if report.TotalResources != 0 {
		t.Errorf("expected TotalResources=0, got %d", report.TotalResources)
	}
	if report.TotalViolations != 0 {
		t.Errorf("expected TotalViolations=0, got %d", report.TotalViolations)
	}
	if report.BreakdownByProvider == nil {
		t.Error("expected non-nil BreakdownByProvider map")
	}
	if report.RepoImpacts == nil {
		t.Error("expected non-nil RepoImpacts slice")
	}
}

// TestRunBacktest_ValidationErrors verifies descriptive input validation error handling.
func TestRunBacktest_ValidationErrors(t *testing.T) {
	ctx := context.Background()
	runner := NewRunner()

	// Empty policy paths
	_, err := runner.RunBacktest(ctx, []string{}, []*model.PlanSnapshot{})
	if err == nil {
		t.Error("expected error for empty policyPaths, got nil")
	} else if !strings.Contains(err.Error(), "policy path") {
		t.Errorf("expected error mentioning 'policy path', got: %v", err)
	}

	// Slice with nil snapshot element
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	_, err = runner.RunBacktest(ctx, []string{policyPath}, []*model.PlanSnapshot{nil})
	if err == nil {
		t.Error("expected error for nil snapshot element, got nil")
	} else if !strings.Contains(err.Error(), "nil") {
		t.Errorf("expected error mentioning 'nil', got: %v", err)
	}
}

// TestRunBacktest_ContextCancellation verifies that cancellation halts processing and returns context errors.
func TestRunBacktest_ContextCancellation(t *testing.T) {
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	runner := NewRunner()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	snap := &model.PlanSnapshot{
		SnapshotID: "snap-1",
		RepoName:   "repo-test",
	}
	_, err := runner.RunBacktest(canceledCtx, []string{policyPath}, []*model.PlanSnapshot{snap})
	if err == nil {
		t.Fatal("expected error with pre-canceled context, got nil")
	}
	if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "context canceled") {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

// TestRunBacktest_ConcurrencyStress validates thread safety and deterministic byte-for-byte output under concurrent load.
func TestRunBacktest_ConcurrencyStress(t *testing.T) {
	ctx := context.Background()
	p := parser.NewParser()
	awsPlan := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	baseSnap, err := p.ParsePlanFile(ctx, awsPlan, "repo-payments-aws")
	if err != nil {
		t.Fatalf("failed to parse AWS plan: %v", err)
	}

	var snapshots []*model.PlanSnapshot
	repoNames := []string{"repo-1", "repo-2", "repo-3", "repo-4", "repo-5", "repo-6"}
	for i := range 30 {
		repo := repoNames[i%len(repoNames)]
		var rcs []model.ResourceChange
		if i%2 == 0 {
			rcs = []model.ResourceChange{baseSnap.ResourceChanges[0]} // compliant
		} else {
			rcs = []model.ResourceChange{baseSnap.ResourceChanges[1]} // violating
		}
		snapshots = append(snapshots, &model.PlanSnapshot{
			SnapshotID:      fmt.Sprintf("snap-%d", i),
			RepoName:        repo,
			ResourceChanges: rcs,
		})
	}

	runner := NewRunner(WithConcurrency(4))

	var firstJSON []byte
	for run := range 5 {
		report, err := runner.RunBacktest(ctx, []string{policyPath}, snapshots)
		if err != nil {
			t.Fatalf("run %d failed: %v", run, err)
		}
		data, err := json.Marshal(report)
		if err != nil {
			t.Fatalf("failed to marshal report in run %d: %v", run, err)
		}
		if run == 0 {
			firstJSON = data
		} else {
			if string(data) != string(firstJSON) {
				t.Fatalf("run %d produced non-deterministic output compared to run 0", run)
			}
		}
	}
}

// TestLoadSnapshotsFromDir_HappyPath tests recursive directory loading and flat filename repo inference.
func TestLoadSnapshotsFromDir_HappyPath(t *testing.T) {
	ctx := context.Background()
	runner := NewRunner()

	plansDir := filepath.Join("..", "..", "testdata", "plans")
	snapshots, err := runner.LoadSnapshotsFromDir(ctx, plansDir)
	if err != nil {
		t.Fatalf("LoadSnapshotsFromDir failed: %v", err)
	}

	if len(snapshots) != 3 {
		t.Fatalf("expected 3 snapshots loaded, got %d", len(snapshots))
	}

	expectedRepos := []string{"repo_data_azure", "repo_ml_gcp", "repo_payments_aws"}
	for i, expected := range expectedRepos {
		if snapshots[i].RepoName != expected {
			t.Errorf("snapshots[%d].RepoName = %q, expected %q", i, snapshots[i].RepoName, expected)
		}
	}
}

// TestLoadSnapshotsFromDir_NestedSubdirectories tests repo name inference from nested subdirectory names.
func TestLoadSnapshotsFromDir_NestedSubdirectories(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	origPlanPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	planData, err := os.ReadFile(origPlanPath)
	if err != nil {
		t.Fatalf("failed to read test plan: %v", err)
	}

	repoADir := filepath.Join(tempDir, "repo-a")
	repoBDir := filepath.Join(tempDir, "repo-b")
	if err := os.MkdirAll(repoADir, 0755); err != nil {
		t.Fatalf("failed to create repo-a dir: %v", err)
	}
	if err := os.MkdirAll(repoBDir, 0755); err != nil {
		t.Fatalf("failed to create repo-b dir: %v", err)
	}

	if err := os.WriteFile(filepath.Join(repoADir, "plan1.json"), planData, 0644); err != nil {
		t.Fatalf("failed to write plan1.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoBDir, "plan2.json"), planData, 0644); err != nil {
		t.Fatalf("failed to write plan2.json: %v", err)
	}

	runner := NewRunner()
	snapshots, err := runner.LoadSnapshotsFromDir(ctx, tempDir)
	if err != nil {
		t.Fatalf("LoadSnapshotsFromDir failed: %v", err)
	}

	if len(snapshots) != 2 {
		t.Fatalf("expected 2 snapshots, got %d", len(snapshots))
	}

	if snapshots[0].RepoName != "repo-a" {
		t.Errorf("snapshots[0].RepoName = %q, expected repo-a", snapshots[0].RepoName)
	}
	if snapshots[1].RepoName != "repo-b" {
		t.Errorf("snapshots[1].RepoName = %q, expected repo-b", snapshots[1].RepoName)
	}
}

// TestLoadSnapshotsFromDir_Errors tests error cases for non-existent paths, files, and canceled contexts.
func TestLoadSnapshotsFromDir_Errors(t *testing.T) {
	ctx := context.Background()
	runner := NewRunner()

	// Non-existent directory
	_, err := runner.LoadSnapshotsFromDir(ctx, filepath.Join("non", "existent", "dir"))
	if err == nil {
		t.Error("expected error for non-existent directory, got nil")
	}

	// Path is a regular file
	filePlan := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	_, err = runner.LoadSnapshotsFromDir(ctx, filePlan)
	if err == nil {
		t.Error("expected error for file path, got nil")
	} else if !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("expected error mentioning 'not a directory', got: %v", err)
	}

	// Canceled context
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	plansDir := filepath.Join("..", "..", "testdata", "plans")
	_, err = runner.LoadSnapshotsFromDir(canceledCtx, plansDir)
	if err == nil {
		t.Error("expected error for canceled context, got nil")
	}
}

// TestLoadSnapshotsFromDir_SymlinkContainment verifies that LoadSnapshotsFromDir rejects symlinked
// root directories and skips symlinked files, symlinked subdirectories, and dangling symlinks.
func TestLoadSnapshotsFromDir_SymlinkContainment(t *testing.T) {
	ctx := context.Background()
	runner := NewRunner()

	origPlanPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	planData, err := os.ReadFile(origPlanPath)
	if err != nil {
		t.Fatalf("failed to read test plan: %v", err)
	}

	t.Run("SkipsSymlinkedPlanFilesSubdirsAndDanglingLinks", func(t *testing.T) {
		baseDir := t.TempDir()
		corpusDir := filepath.Join(baseDir, "corpus")
		outsideDir := filepath.Join(baseDir, "outside")
		if err := os.MkdirAll(corpusDir, 0o755); err != nil {
			t.Fatalf("mkdir corpus: %v", err)
		}
		if err := os.MkdirAll(outsideDir, 0o755); err != nil {
			t.Fatalf("mkdir outside: %v", err)
		}

		// Regular in-corpus plan file.
		inCorpusPlan := filepath.Join(corpusDir, "inside_plan.json")
		if err := os.WriteFile(inCorpusPlan, planData, 0o600); err != nil {
			t.Fatalf("write inside_plan.json: %v", err)
		}

		// Outside plan file referenced via file symlink and dir symlink.
		outsidePlan := filepath.Join(outsideDir, "outside_plan.json")
		if err := os.WriteFile(outsidePlan, planData, 0o600); err != nil {
			t.Fatalf("write outside_plan.json: %v", err)
		}

		linkedFile := filepath.Join(corpusDir, "linked_outside.json")
		if err := os.Symlink(outsidePlan, linkedFile); err != nil {
			t.Skipf("os.Symlink not permitted in this environment: %v", err)
		}

		linkedDir := filepath.Join(corpusDir, "linked_dir")
		if err := os.Symlink(outsideDir, linkedDir); err != nil {
			t.Skipf("os.Symlink not permitted in this environment: %v", err)
		}

		danglingLink := filepath.Join(corpusDir, "dangling.json")
		if err := os.Symlink(filepath.Join(outsideDir, "does_not_exist.json"), danglingLink); err != nil {
			t.Skipf("os.Symlink not permitted in this environment: %v", err)
		}

		snapshots, err := runner.LoadSnapshotsFromDir(ctx, corpusDir)
		if err != nil {
			t.Fatalf("LoadSnapshotsFromDir failed: %v", err)
		}
		if len(snapshots) != 1 {
			t.Fatalf("expected 1 regular snapshot loaded, got %d", len(snapshots))
		}
		if snapshots[0].RepoName != "inside_plan" {
			t.Errorf("expected RepoName %q, got %q", "inside_plan", snapshots[0].RepoName)
		}
	})

	t.Run("OnlySymlinkedPlansReturnsEmptySliceWithoutError", func(t *testing.T) {
		baseDir := t.TempDir()
		corpusDir := filepath.Join(baseDir, "corpus")
		outsideDir := filepath.Join(baseDir, "outside")
		if err := os.MkdirAll(corpusDir, 0o755); err != nil {
			t.Fatalf("mkdir corpus: %v", err)
		}
		if err := os.MkdirAll(outsideDir, 0o755); err != nil {
			t.Fatalf("mkdir outside: %v", err)
		}

		outsidePlan := filepath.Join(outsideDir, "outside_plan.json")
		if err := os.WriteFile(outsidePlan, planData, 0o600); err != nil {
			t.Fatalf("write outside_plan.json: %v", err)
		}

		linkedFile := filepath.Join(corpusDir, "linked_outside.json")
		if err := os.Symlink(outsidePlan, linkedFile); err != nil {
			t.Skipf("os.Symlink not permitted in this environment: %v", err)
		}

		snapshots, err := runner.LoadSnapshotsFromDir(ctx, corpusDir)
		if err != nil {
			t.Fatalf("expected nil error for symlink-only corpus, got: %v", err)
		}
		if snapshots == nil {
			t.Fatal("expected non-nil empty snapshot slice")
		}
		if len(snapshots) != 0 {
			t.Fatalf("expected 0 snapshots, got %d", len(snapshots))
		}
	})

	t.Run("SymlinkedRootDirectoryReturnsError", func(t *testing.T) {
		baseDir := t.TempDir()
		realDir := filepath.Join(baseDir, "real_corpus")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatalf("mkdir real_corpus: %v", err)
		}
		if err := os.WriteFile(filepath.Join(realDir, "inside.json"), planData, 0o600); err != nil {
			t.Fatalf("write inside.json: %v", err)
		}

		symRoot := filepath.Join(baseDir, "sym_corpus")
		if err := os.Symlink(realDir, symRoot); err != nil {
			t.Skipf("os.Symlink not permitted in this environment: %v", err)
		}

		for _, target := range []string{symRoot, symRoot + string(filepath.Separator)} {
			_, err := runner.LoadSnapshotsFromDir(ctx, target)
			if err == nil {
				t.Errorf("expected error for symlinked root directory %q, got nil", target)
			} else if !strings.Contains(strings.ToLower(err.Error()), "symlink") {
				t.Errorf("expected error mentioning 'symlink' for %q, got: %v", target, err)
			}
		}
	})
}

// TestRunner_WithParser_IncludeNoOp verifies that WithParser(parser.NewParser(parser.WithIncludeNoOp(true)))
// retains no-op resources during LoadSnapshotsFromDir and evaluates them in RunBacktest.
func TestRunner_WithParser_IncludeNoOp(t *testing.T) {
	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")

	noopPlan := `{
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

	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "noop.json"), []byte(noopPlan), 0o600); err != nil {
		t.Fatalf("failed to write noop plan: %v", err)
	}

	defaultRunner := NewRunner()
	defaultSnaps, err := defaultRunner.LoadSnapshotsFromDir(ctx, tmpDir)
	if err != nil {
		t.Fatalf("default LoadSnapshotsFromDir failed: %v", err)
	}
	defaultReport, err := defaultRunner.RunBacktest(ctx, []string{policyPath}, defaultSnaps)
	if err != nil {
		t.Fatalf("default RunBacktest failed: %v", err)
	}
	if defaultReport.TotalResources != 0 || defaultReport.TotalViolations != 0 || defaultReport.BlockedPlansCount != 0 {
		t.Errorf("default runner expected 0 resources/violations/blocked plans, got resources=%d violations=%d blocked=%d",
			defaultReport.TotalResources, defaultReport.TotalViolations, defaultReport.BlockedPlansCount)
	}

	includeNoOpRunner := NewRunner(WithParser(parser.NewParser(parser.WithIncludeNoOp(true))))
	includeSnaps, err := includeNoOpRunner.LoadSnapshotsFromDir(ctx, tmpDir)
	if err != nil {
		t.Fatalf("include-no-op LoadSnapshotsFromDir failed: %v", err)
	}
	includeReport, err := includeNoOpRunner.RunBacktest(ctx, []string{policyPath}, includeSnaps)
	if err != nil {
		t.Fatalf("include-no-op RunBacktest failed: %v", err)
	}
	if includeReport.TotalResources != 1 || includeReport.TotalViolations != 1 || includeReport.BlockedPlansCount != 1 {
		t.Errorf("include-no-op runner expected 1 resource/violation/blocked plan, got resources=%d violations=%d blocked=%d",
			includeReport.TotalResources, includeReport.TotalViolations, includeReport.BlockedPlansCount)
	}
}

func TestRunner_FailOnSeverityAndExceptions(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	regoPolicy := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	violation := {
		"rule_id": "BT-HIGH-001",
		"severity": "HIGH",
		"message": "high severity advisory finding",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	violation := {
		"rule_id": "BT-CRIT-001",
		"severity": "CRITICAL",
		"message": "critical severity finding",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	policyPath := filepath.Join(tmpDir, "bt_gov.rego")
	if err := os.WriteFile(policyPath, []byte(regoPolicy), 0o600); err != nil {
		t.Fatalf("write bt_gov.rego: %v", err)
	}

	exceptionsYAML := `exceptions:
  - rule_id: BT-CRIT-001
    resource_address: azurerm_storage_account.waived
    repo: repo-azure
    reason: Approved migration waiver
    expires: "2027-06-30"
`
	excSet, err := policy.ParseExceptionsBytes([]byte(exceptionsYAML), "exceptions.yaml")
	if err != nil {
		t.Fatalf("ParseExceptionsBytes failed: %v", err)
	}

	snapAWS := &model.PlanSnapshot{
		SnapshotID:   "snap-aws",
		RepoName:     "repo-aws",
		TerraformVer: "1.9.0",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_s3_bucket.advisory",
				Type:         "aws_s3_bucket",
				Name:         "advisory",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
			},
		},
	}
	snapAzure := &model.PlanSnapshot{
		SnapshotID:   "snap-azure",
		RepoName:     "repo-azure",
		TerraformVer: "1.9.0",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "azurerm_storage_account.waived",
				Type:         "azurerm_storage_account",
				Name:         "waived",
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create"},
			},
		},
	}

	fixedNow := func() time.Time {
		return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	}

	runner := NewRunner(
		WithFailOnSeverity("CRITICAL"),
		WithExceptions(excSet),
		WithNowFunc(fixedNow),
	)

	rep, err := runner.RunBacktest(ctx, []string{policyPath}, []*model.PlanSnapshot{snapAWS, snapAzure})
	if err != nil {
		t.Fatalf("RunBacktest failed: %v", err)
	}

	if rep.FailOnSeverity != "CRITICAL" {
		t.Errorf("expected FailOnSeverity='CRITICAL', got %q", rep.FailOnSeverity)
	}
	if rep.BlockedPlansCount != 0 {
		t.Errorf("expected BlockedPlansCount=0 (below-threshold + active-waived), got %d", rep.BlockedPlansCount)
	}
	if rep.ImpactedReposCount != 0 {
		t.Errorf("expected ImpactedReposCount=0, got %d", rep.ImpactedReposCount)
	}
	if rep.TotalViolations != 1 {
		t.Errorf("expected TotalViolations=1 (unwaived HIGH advisory), got %d", rep.TotalViolations)
	}
	if rep.WaivedViolationsCount != 1 {
		t.Errorf("expected WaivedViolationsCount=1, got %d", rep.WaivedViolationsCount)
	}
	if len(rep.RepoImpacts) != 2 {
		t.Fatalf("expected 2 RepoImpacts, got %d", len(rep.RepoImpacts))
	}
	// Sorted alphabetically: repo-aws, repo-azure.
	if rep.RepoImpacts[0].RepoName != "repo-aws" || len(rep.RepoImpacts[0].Violations) != 1 || len(rep.RepoImpacts[0].WaivedViolations) != 0 {
		t.Errorf("unexpected repo-aws impact: %+v", rep.RepoImpacts[0])
	}
	if rep.RepoImpacts[1].RepoName != "repo-azure" || len(rep.RepoImpacts[1].Violations) != 0 || len(rep.RepoImpacts[1].WaivedViolations) != 1 {
		t.Errorf("unexpected repo-azure impact: %+v", rep.RepoImpacts[1])
	}

	// Invalid WithFailOnSeverity must fail fast even with empty snapshots.
	badRunner := NewRunner(WithFailOnSeverity("INVALID"))
	if _, err := badRunner.RunBacktest(ctx, []string{policyPath}, nil); err == nil {
		t.Error("expected error for invalid WithFailOnSeverity even on empty snapshots, got nil")
	}

	// Default LOW threshold must omit FailOnSeverity on report.
	defaultRunner := NewRunner(WithFailOnSeverity("low"))
	defaultRep, err := defaultRunner.RunBacktest(ctx, []string{policyPath}, []*model.PlanSnapshot{snapAWS})
	if err != nil {
		t.Fatalf("RunBacktest(default LOW) failed: %v", err)
	}
	if defaultRep.FailOnSeverity != "" {
		t.Errorf("expected empty FailOnSeverity for LOW threshold, got %q", defaultRep.FailOnSeverity)
	}
}

type rawUngovernedEvaluator struct{}

func (e *rawUngovernedEvaluator) EvaluatePlan(_ context.Context, _ []string, snapshot *model.PlanSnapshot) (*model.EvalResult, error) {
	return &model.EvalResult{
		SnapshotID:     snapshot.SnapshotID,
		RepoName:       snapshot.RepoName,
		TotalResources: len(snapshot.ResourceChanges),
		Passed:         false,
		Violations: []model.PolicyViolation{
			{
				RuleID:          "CUSTOM-WAIVED-001",
				Severity:        model.SeverityCritical,
				Message:         "critical finding",
				ResourceAddress: "aws_s3_bucket.waived",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "waived",
			},
			{
				RuleID:          "CUSTOM-LOW-001",
				Severity:        model.SeverityLow,
				Message:         "low advisory finding",
				ResourceAddress: "aws_s3_bucket.advisory",
				ResourceType:    "aws_s3_bucket",
				ResourceName:    "advisory",
			},
		},
	}, nil
}

func (e *rawUngovernedEvaluator) EvaluatePlanContents(ctx context.Context, _ []model.PolicyContent, snapshot *model.PlanSnapshot) (*model.EvalResult, error) {
	return e.EvaluatePlan(ctx, nil, snapshot)
}

func TestRunner_CustomEvaluatorReceivesGovernance(t *testing.T) {
	ctx := context.Background()

	excSet, err := policy.ParseExceptionsBytes([]byte(`exceptions:
  - rule_id: CUSTOM-WAIVED-001
    resource_address: aws_s3_bucket.waived
    repo: repo-custom
    reason: Approved custom evaluator waiver
    expires: "2027-06-30"
`), "exceptions.yaml")
	if err != nil {
		t.Fatalf("ParseExceptionsBytes failed: %v", err)
	}

	var nowCalls atomic.Int64
	fixedNow := func() time.Time {
		nowCalls.Add(1)
		return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	}

	runner := NewRunner(
		WithEvaluator(&rawUngovernedEvaluator{}),
		WithFailOnSeverity("HIGH"),
		WithExceptions(excSet),
		WithNowFunc(fixedNow),
	)
	if runner.defaultEvaluator {
		t.Fatal("expected defaultEvaluator=false when WithEvaluator is provided")
	}

	snaps := []*model.PlanSnapshot{
		{SnapshotID: "snap-1", RepoName: "repo-custom", ResourceChanges: []model.ResourceChange{{Address: "aws_s3_bucket.waived", Type: "aws_s3_bucket"}}},
		{SnapshotID: "snap-2", RepoName: "repo-custom", ResourceChanges: []model.ResourceChange{{Address: "aws_s3_bucket.waived", Type: "aws_s3_bucket"}}},
	}

	rep, err := runner.RunBacktestContents(ctx, []model.PolicyContent{{Path: "dummy.rego", Content: []byte("package tfsim")}}, snaps)
	if err != nil {
		t.Fatalf("RunBacktestContents failed: %v", err)
	}
	if rep.BlockedPlansCount != 0 {
		t.Errorf("expected BlockedPlansCount=0 (waived CRITICAL + below-threshold LOW), got %d", rep.BlockedPlansCount)
	}
	if rep.WaivedViolationsCount != 2 {
		t.Errorf("expected WaivedViolationsCount=2, got %d", rep.WaivedViolationsCount)
	}
	if rep.TotalViolations != 2 {
		t.Errorf("expected TotalViolations=2 (unwaived LOW advisories), got %d", rep.TotalViolations)
	}
	if rep.FailOnSeverity != "HIGH" {
		t.Errorf("expected FailOnSeverity=HIGH, got %q", rep.FailOnSeverity)
	}
	if nowCalls.Load() != 1 {
		t.Errorf("expected nowFn called once in runBacktestWithEvalFn for custom evaluator, got %d", nowCalls.Load())
	}
}

func TestRunner_DefaultBacktestRunsGovernanceOncePerSnapshot(t *testing.T) {
	ctx := context.Background()

	regoPolicy := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	violation := {
		"rule_id": "SINGLE-GOV-001",
		"severity": "HIGH",
		"message": "unencrypted bucket",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	excSet, err := policy.ParseExceptionsBytes([]byte(`exceptions:
  - rule_id: SINGLE-GOV-001
    resource_address: aws_s3_bucket.waived
    reason: Approved waiver
    expires: "2027-06-30"
`), "exceptions.yaml")
	if err != nil {
		t.Fatalf("ParseExceptionsBytes failed: %v", err)
	}

	var nowCalls atomic.Int64
	fixedNow := func() time.Time {
		nowCalls.Add(1)
		return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	}

	runner := NewRunner(
		WithFailOnSeverity("HIGH"),
		WithExceptions(excSet),
		WithNowFunc(fixedNow),
		WithConcurrency(2),
	)
	if !runner.defaultEvaluator {
		t.Fatal("expected defaultEvaluator=true when WithEvaluator is not provided")
	}

	const numSnapshots = 5
	snaps := make([]*model.PlanSnapshot, numSnapshots)
	for i := range numSnapshots {
		snaps[i] = &model.PlanSnapshot{
			SnapshotID: fmt.Sprintf("snap-%d", i),
			RepoName:   "repo-default",
			ResourceChanges: []model.ResourceChange{
				{
					Address:      "aws_s3_bucket.waived",
					Type:         "aws_s3_bucket",
					Name:         "waived",
					ProviderName: "registry.terraform.io/hashicorp/aws",
					Actions:      []string{"create"},
				},
			},
		}
	}

	rep, err := runner.RunBacktestContents(ctx, []model.PolicyContent{{Path: "single.rego", Content: []byte(regoPolicy)}}, snaps)
	if err != nil {
		t.Fatalf("RunBacktestContents failed: %v", err)
	}
	if rep.BlockedPlansCount != 0 {
		t.Errorf("expected BlockedPlansCount=0 (all waived), got %d", rep.BlockedPlansCount)
	}
	if rep.WaivedViolationsCount != numSnapshots {
		t.Errorf("expected WaivedViolationsCount=%d, got %d", numSnapshots, rep.WaivedViolationsCount)
	}
	// With defaultEvaluator=true, runBacktestWithEvalFn skips its own nowFn/ApplyEvalGovernance pass,
	// so nowFn is invoked exactly once per snapshot inside engine.Evaluator.EvaluatePlanContents.
	if got := nowCalls.Load(); got != numSnapshots {
		t.Errorf("expected nowFn called %d times (once per snapshot), got %d", numSnapshots, got)
	}
}

func BenchmarkRunBacktestContents_50Plans(b *testing.B) {
	ctx := context.Background()

	regoPolicy := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	violation := {
		"rule_id": "AWS-S3-ENCRYPT-001",
		"severity": "HIGH",
		"message": "unencrypted bucket",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	policies := []model.PolicyContent{
		{Path: "bench_policy.rego", Content: []byte(regoPolicy)},
	}

	// Build 5,000 exception rules across 500 rule IDs (10 rules per rule ID).
	var buf strings.Builder
	buf.WriteString(`{"exceptions":[`)
	const numRules = 5000
	for i := range numRules {
		if i > 0 {
			buf.WriteByte(',')
		}
		ruleID := fmt.Sprintf("RULE-%04d", i%500)
		if i%500 == 0 {
			ruleID = "AWS-S3-ENCRYPT-001"
		}
		fmt.Fprintf(&buf, `{"rule_id":%q,"resource_address":%q,"expires":"2027-06-30"}`,
			ruleID, fmt.Sprintf("aws_s3_bucket.waived_%d", i/500))
	}
	buf.WriteString(`]}`)

	excSet, err := policy.ParseExceptionsBytes([]byte(buf.String()), "bench.json")
	if err != nil {
		b.Fatalf("ParseExceptionsBytes failed: %v", err)
	}

	// Build 50 plan snapshots with 35 resources each (1,750 violations total).
	snapshots := make([]*model.PlanSnapshot, 50)
	for p := range 50 {
		rcs := make([]model.ResourceChange, 35)
		for r := range 35 {
			name := fmt.Sprintf("bucket_%d", r)
			if r < 5 {
				name = fmt.Sprintf("waived_%d", r)
			}
			rcs[r] = model.ResourceChange{
				Address:      "aws_s3_bucket." + name,
				Type:         "aws_s3_bucket",
				Name:         name,
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
			}
		}
		snapshots[p] = &model.PlanSnapshot{
			SnapshotID:      fmt.Sprintf("snap-%02d", p),
			RepoName:        fmt.Sprintf("repo-%02d", p%10),
			TerraformVer:    "1.9.0",
			ResourceChanges: rcs,
		}
	}

	fixedNow := func() time.Time {
		return time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	}
	runner := NewRunner(
		WithFailOnSeverity("HIGH"),
		WithExceptions(excSet),
		WithNowFunc(fixedNow),
	)

	// Warm up OPA prepared query cache.
	if _, err := runner.RunBacktestContents(ctx, policies, snapshots[:1]); err != nil {
		b.Fatalf("warmup RunBacktestContents failed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := runner.RunBacktestContents(ctx, policies, snapshots)
		if err != nil {
			b.Fatalf("RunBacktestContents failed: %v", err)
		}
		if rep.TotalPlansAnalyzed != 50 {
			b.Fatalf("expected 50 plans analyzed, got %d", rep.TotalPlansAnalyzed)
		}
	}
}

type mockPlanParser struct {
	parseFn func(ctx context.Context, path string, repoName string) (*model.PlanSnapshot, error)
}

func (m *mockPlanParser) ParsePlanFile(ctx context.Context, path string, repoName string) (*model.PlanSnapshot, error) {
	return m.parseFn(ctx, path, repoName)
}

func (m *mockPlanParser) LoadProviderSchemas(ctx context.Context, schemaPath string) (model.ProviderSchemaMap, error) {
	return nil, nil
}

// TestLoadSnapshotsFromDir_ConcurrentDeterministicOrdering verifies that concurrent loading
// preserves deterministic alphabetical ordering and repo name inference even when files finish out of order.
func TestLoadSnapshotsFromDir_ConcurrentDeterministicOrdering(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	origPlanPath := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	planData, err := os.ReadFile(origPlanPath)
	if err != nil {
		t.Fatalf("failed to read test plan: %v", err)
	}

	// Create a mix of flat files and nested subdirectory files.
	relPaths := make([]string, 0, 20)
	for i := range 10 {
		rel := fmt.Sprintf("flat_%02d.json", i)
		relPaths = append(relPaths, rel)
		if err := os.WriteFile(filepath.Join(tempDir, rel), planData, 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	for i := range 10 {
		subDir := filepath.Join(tempDir, fmt.Sprintf("nested_%02d", i), "env")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", subDir, err)
		}
		rel := filepath.Join(fmt.Sprintf("nested_%02d", i), "env", "plan.json")
		relPaths = append(relPaths, rel)
		if err := os.WriteFile(filepath.Join(tempDir, rel), planData, 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	realParser := parser.NewParser()
	var counter atomic.Int32
	delayedParser := &mockPlanParser{
		parseFn: func(ctx context.Context, path string, repoName string) (*model.PlanSnapshot, error) {
			// Introduce varying delays so earlier files tend to finish after later ones.
			n := counter.Add(1)
			delay := time.Duration((21-n)%5) * 2 * time.Millisecond
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return realParser.ParsePlanFile(ctx, path, repoName)
		},
	}

	runner := NewRunner(WithParser(delayedParser), WithConcurrency(4))
	snapshots, err := runner.LoadSnapshotsFromDir(ctx, tempDir)
	if err != nil {
		t.Fatalf("LoadSnapshotsFromDir failed: %v", err)
	}

	if len(snapshots) != len(relPaths) {
		t.Fatalf("expected %d snapshots, got %d", len(relPaths), len(snapshots))
	}

	for i, snap := range snapshots {
		expectedPath := filepath.Join(tempDir, relPaths[i])
		if snap.SourcePath != expectedPath {
			t.Errorf("snapshots[%d].SourcePath = %q, expected %q", i, snap.SourcePath, expectedPath)
		}
		var expectedRepo string
		if i < 10 {
			expectedRepo = fmt.Sprintf("flat_%02d", i)
		} else {
			expectedRepo = fmt.Sprintf("nested_%02d", i-10)
		}
		if snap.RepoName != expectedRepo {
			t.Errorf("snapshots[%d].RepoName = %q, expected %q", i, snap.RepoName, expectedRepo)
		}
	}
}

// TestLoadSnapshotsFromDir_ConcurrencyLimitEnforced verifies that LoadSnapshotsFromDir respects r.concurrency.
func TestLoadSnapshotsFromDir_ConcurrencyLimitEnforced(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	for i := range 12 {
		p := filepath.Join(tempDir, fmt.Sprintf("plan_%02d.json", i))
		if err := os.WriteFile(p, []byte(`{"resource_changes":[]}`), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	for _, limit := range []int{1, 3} {
		t.Run(fmt.Sprintf("limit_%d", limit), func(t *testing.T) {
			var inFlight atomic.Int32
			var maxInFlight atomic.Int32

			mp := &mockPlanParser{
				parseFn: func(ctx context.Context, path string, repoName string) (*model.PlanSnapshot, error) {
					cur := inFlight.Add(1)
					for {
						prev := maxInFlight.Load()
						if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
							break
						}
					}
					defer inFlight.Add(-1)

					select {
					case <-time.After(15 * time.Millisecond):
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					return &model.PlanSnapshot{
						SnapshotID: repoName,
						RepoName:   repoName,
						SourcePath: path,
					}, nil
				},
			}

			runner := NewRunner(WithParser(mp), WithConcurrency(limit))
			snapshots, err := runner.LoadSnapshotsFromDir(ctx, tempDir)
			if err != nil {
				t.Fatalf("LoadSnapshotsFromDir failed: %v", err)
			}
			if len(snapshots) != 12 {
				t.Fatalf("expected 12 snapshots, got %d", len(snapshots))
			}

			peak := maxInFlight.Load()
			if peak > int32(limit) {
				t.Errorf("peak in-flight parses = %d, exceeded concurrency limit %d", peak, limit)
			}
			if limit > 1 && peak < 2 {
				t.Errorf("expected parallel execution (peak >= 2) for limit=%d, got peak=%d", limit, peak)
			}
			if limit == 1 && peak != 1 {
				t.Errorf("expected peak == 1 for limit=1, got %d", peak)
			}
		})
	}
}

// TestLoadSnapshotsFromDir_MidLoadParseErrorCancelsSiblings verifies that a parse error
// returns a wrapped error and cancels sibling worker contexts.
func TestLoadSnapshotsFromDir_MidLoadParseErrorCancelsSiblings(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	for i := range 10 {
		p := filepath.Join(tempDir, fmt.Sprintf("plan_%02d.json", i))
		if err := os.WriteFile(p, []byte(`{"resource_changes":[]}`), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	sentinelErr := errors.New("synthetic parse failure")
	siblingStarted := make(chan struct{}, 10)
	var siblingCanceled atomic.Bool

	mp := &mockPlanParser{
		parseFn: func(ctx context.Context, path string, repoName string) (*model.PlanSnapshot, error) {
			if filepath.Base(path) == "plan_01.json" {
				// Wait briefly for at least one sibling to start so cancellation propagation is exercised.
				select {
				case <-siblingStarted:
				case <-time.After(500 * time.Millisecond):
				}
				return nil, sentinelErr
			}

			select {
			case siblingStarted <- struct{}{}:
			default:
			}

			select {
			case <-ctx.Done():
				siblingCanceled.Store(true)
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
				return &model.PlanSnapshot{SnapshotID: repoName, RepoName: repoName, SourcePath: path}, nil
			}
		},
	}

	runner := NewRunner(WithParser(mp), WithConcurrency(4))
	_, err := runner.LoadSnapshotsFromDir(ctx, tempDir)
	if err == nil {
		t.Fatal("expected parse error, got nil")
	}
	if !errors.Is(err, sentinelErr) {
		t.Errorf("expected error wrapping sentinelErr, got: %v", err)
	}
	if !strings.Contains(err.Error(), "plan_01.json") {
		t.Errorf("expected error mentioning failing file plan_01.json, got: %v", err)
	}
	if !siblingCanceled.Load() {
		t.Error("expected at least one sibling worker to observe context cancellation")
	}
}

// TestLoadSnapshotsFromDir_MidLoadContextCancellation verifies that canceling ctx mid-load
// aborts in-flight workers and returns context.Canceled.
func TestLoadSnapshotsFromDir_MidLoadContextCancellation(t *testing.T) {
	tempDir := t.TempDir()

	for i := range 10 {
		p := filepath.Join(tempDir, fmt.Sprintf("plan_%02d.json", i))
		if err := os.WriteFile(p, []byte(`{"resource_changes":[]}`), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := make(chan struct{}, 10)
	mp := &mockPlanParser{
		parseFn: func(ctx context.Context, path string, repoName string) (*model.PlanSnapshot, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}

	go func() {
		<-started
		cancel()
	}()

	runner := NewRunner(WithParser(mp), WithConcurrency(4))
	_, err := runner.LoadSnapshotsFromDir(ctx, tempDir)
	if err == nil {
		t.Fatal("expected context cancellation error, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got: %v", err)
	}
}

// BenchmarkLoadSnapshotsFromDir compares sequential (concurrency=1) vs parallel (default NumCPU)
// plan loading across a multi-plan corpus.
func BenchmarkLoadSnapshotsFromDir(b *testing.B) {
	tempDir := b.TempDir()

	// Build a realistic ~300 KB plan JSON with 250 resource changes and write 50 plan files (~15 MB total).
	var sb strings.Builder
	sb.WriteString(`{"format_version":"1.2","terraform_version":"1.8.0","resource_changes":[`)
	for i := range 250 {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"address":"aws_s3_bucket.bucket_%03d","mode":"managed","type":"aws_s3_bucket","name":"bucket_%03d","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"before":null,"after":{"bucket":"corp-data-bucket-%03d","acl":"private","force_destroy":false,"tags":{"env":"prod","team":"platform","cost_center":"cc-100","service":"analytics-%03d"},"versioning":[{"enabled":true}],"server_side_encryption_configuration":[{"rule":[{"apply_server_side_encryption_by_default":[{"sse_algorithm":"aws:kms"}]}]}]},"after_unknown":{"arn":true,"id":true}}}`, i, i, i, i)
	}
	sb.WriteString(`]}`)
	planBytes := []byte(sb.String())

	const numPlans = 50
	for i := range numPlans {
		repoDir := filepath.Join(tempDir, fmt.Sprintf("repo_%02d", i))
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			b.Fatalf("mkdir %s: %v", repoDir, err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "plan.json"), planBytes, 0o600); err != nil {
			b.Fatalf("write plan %d: %v", i, err)
		}
	}

	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		concurrency int
	}{
		{name: "Concurrency1", concurrency: 1},
		{name: fmt.Sprintf("Concurrency%d", runtime.NumCPU()), concurrency: runtime.NumCPU()},
	} {
		b.Run(tc.name, func(b *testing.B) {
			runner := NewRunner(WithConcurrency(tc.concurrency))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				snaps, err := runner.LoadSnapshotsFromDir(ctx, tempDir)
				if err != nil {
					b.Fatalf("LoadSnapshotsFromDir failed: %v", err)
				}
				if len(snaps) != numPlans {
					b.Fatalf("expected %d snapshots, got %d", numPlans, len(snaps))
				}
			}
		})
	}
}

func TestRunner_WarnEntrypointAndFailOnWarn(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policies := []model.PolicyContent{{
		Path: "mixed_warn.rego",
		Content: []byte(`package tfsim

import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.name == "blocked"
	v := {
		"rule_id": "BT-DENY-001",
		"severity": "HIGH",
		"message": "Blocking rule",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

warn contains w if {
	some rc in input.resource_changes
	rc.name == "advisory"
	w := {
		"rule_id": "BT-WARN-001",
		"severity": "LOW",
		"message": "Advisory warning",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}}

	makeSnap := func(id, repo, resName string) *model.PlanSnapshot {
		return &model.PlanSnapshot{
			SnapshotID:   id,
			RepoName:     repo,
			TerraformVer: "1.9.0",
			ResourceChanges: []model.ResourceChange{{
				Address:      "aws_s3_bucket." + resName,
				Type:         "aws_s3_bucket",
				Name:         resName,
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After:        map[string]any{"bucket": resName},
			}},
		}
	}

	snapshots := []*model.PlanSnapshot{
		makeSnap("s1", "repo-blocked", "blocked"),
		makeSnap("s2", "repo-warned", "advisory"),
		makeSnap("s3", "repo-clean", "clean"),
	}

	// 1. Default backtest: only repo-blocked is blocked; repo-warned has warnings without inflating BlockedPlansCount.
	rDefault := NewRunner()
	repDefault, err := rDefault.RunBacktestContents(ctx, policies, snapshots)
	if err != nil {
		t.Fatalf("RunBacktestContents(default) failed: %v", err)
	}
	if repDefault.BlockedPlansCount != 1 || repDefault.ImpactedReposCount != 1 {
		t.Errorf("expected BlockedPlansCount=1, ImpactedReposCount=1, got %d, %d", repDefault.BlockedPlansCount, repDefault.ImpactedReposCount)
	}
	if repDefault.TotalWarnings != 1 || repDefault.WarnedPlansCount != 1 {
		t.Errorf("expected TotalWarnings=1, WarnedPlansCount=1, got %d, %d", repDefault.TotalWarnings, repDefault.WarnedPlansCount)
	}
	if repDefault.FailOnWarn {
		t.Errorf("expected FailOnWarn=false by default")
	}

	// 2. WithFailOnWarn(true): repo-warned is also counted as blocked.
	rFailWarn := NewRunner(WithFailOnWarn(true))
	repFailWarn, err := rFailWarn.RunBacktestContents(ctx, policies, snapshots)
	if err != nil {
		t.Fatalf("RunBacktestContents(failOnWarn) failed: %v", err)
	}
	if repFailWarn.BlockedPlansCount != 2 || repFailWarn.ImpactedReposCount != 2 {
		t.Errorf("expected BlockedPlansCount=2, ImpactedReposCount=2 with FailOnWarn, got %d, %d", repFailWarn.BlockedPlansCount, repFailWarn.ImpactedReposCount)
	}
	if !repFailWarn.FailOnWarn {
		t.Errorf("expected FailOnWarn=true")
	}

	// 3. Active waiver suppresses warning and prevents blocking under WithFailOnWarn(true).
	excSet, err := policy.ParseExceptionsBytes([]byte(`
exceptions:
  - rule_id: "BT-WARN-001"
    resource_address: "aws_s3_bucket.advisory"
    repo: "repo-warned"
    reason: "Waived advisory"
    expires: "2027-01-01"
`), "waivers.yaml")
	if err != nil {
		t.Fatalf("ParseExceptions failed: %v", err)
	}
	rWaived := NewRunner(
		WithFailOnWarn(true),
		WithExceptions(excSet),
		WithNowFunc(func() time.Time { return time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC) }),
	)
	repWaived, err := rWaived.RunBacktestContents(ctx, policies, snapshots)
	if err != nil {
		t.Fatalf("RunBacktestContents(waived) failed: %v", err)
	}
	if repWaived.BlockedPlansCount != 1 || repWaived.TotalWarnings != 0 || repWaived.WaivedWarningsCount != 1 {
		t.Errorf("expected BlockedPlansCount=1, TotalWarnings=0, WaivedWarningsCount=1, got %d, %d, %d",
			repWaived.BlockedPlansCount, repWaived.TotalWarnings, repWaived.WaivedWarningsCount)
	}
}

func TestRunBacktestContents_WithRuleFilter(t *testing.T) {
	ctx := context.Background()
	failDir := filepath.Join("..", "..", "testdata", "starter_pack_fixtures", "fail")

	allPolicies, err := policy.LoadPolicies(nil, []string{"all"})
	if err != nil {
		t.Fatalf("LoadPolicies(all) failed: %v", err)
	}
	filter, err := policy.NewRuleFilter([]string{"aws-s3-*"}, []string{"aws-s3-versioning"})
	if err != nil {
		t.Fatalf("NewRuleFilter failed: %v", err)
	}

	runner := NewRunner(WithRuleFilter(filter), WithConcurrency(2))
	snapshots, err := runner.LoadSnapshotsFromDir(ctx, failDir)
	if err != nil {
		t.Fatalf("LoadSnapshotsFromDir failed: %v", err)
	}

	rep, err := runner.RunBacktestContents(ctx, allPolicies, snapshots)
	if err != nil {
		t.Fatalf("RunBacktestContents failed: %v", err)
	}

	// Only the AWS plan should be blocked (5 S3 rules x 2 resources = 10 violations); Azure and GCP plans pass.
	if rep.TotalPlansAnalyzed != 3 {
		t.Errorf("TotalPlansAnalyzed = %d, want 3", rep.TotalPlansAnalyzed)
	}
	if rep.BlockedPlansCount != 1 {
		t.Errorf("BlockedPlansCount = %d, want 1", rep.BlockedPlansCount)
	}
	if rep.TotalViolations != 10 {
		t.Errorf("TotalViolations = %d, want 10", rep.TotalViolations)
	}
	for _, impact := range rep.RepoImpacts {
		for _, v := range impact.Violations {
			if !strings.HasPrefix(v.RuleID, "aws-s3-") || v.RuleID == "aws-s3-versioning" {
				t.Errorf("unexpected violation %q in repo %q", v.RuleID, impact.RepoName)
			}
		}
	}
}
