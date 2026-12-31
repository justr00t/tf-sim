package engine_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/justr00t/tf-sim/internal/backtest"
	"github.com/justr00t/tf-sim/internal/engine"
	"github.com/justr00t/tf-sim/internal/model"
)

const regionAllowlistPolicy = `package terraform.regions

import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type == "aws_s3_bucket"
	region := rc.change.after.region
	not region in data.approved_regions
	msg := {
		"rule_id": "ORG-REGION-001",
		"severity": "HIGH",
		"resource_address": rc.address,
		"message": sprintf("Region %s is not in approved_regions", [region]),
	}
}
`

func makeRegionSnapshot(snapshotID, repoName, region string) *model.PlanSnapshot {
	return &model.PlanSnapshot{
		SnapshotID:   snapshotID,
		RepoName:     repoName,
		TerraformVer: "1.9.0",
		ResourceChanges: []model.ResourceChange{
			{
				Address:      "aws_s3_bucket.logs",
				Type:         "aws_s3_bucket",
				Name:         "logs",
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After: map[string]any{
					"bucket": "my-logs",
					"region": region,
				},
			},
		},
	}
}

func TestEvaluator_WithData_ResolvesExternalDataStore(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policies := []model.PolicyContent{
		{Path: "regions.rego", Content: []byte(regionAllowlistPolicy)},
	}
	extData := map[string]any{
		"approved_regions": []any{"us-east-1", "us-west-2"},
	}

	ev := engine.NewEvaluator(engine.WithData(extData))

	// Mutate caller's map after NewEvaluator to verify defensive cloning.
	extData["approved_regions"] = []any{"eu-central-1"}

	// Compliant region -> Passed
	passRes, err := ev.EvaluatePlanContents(ctx, policies, makeRegionSnapshot("snap-pass", "repo-a", "us-east-1"))
	if err != nil {
		t.Fatalf("EvaluatePlanContents(pass) failed: %v", err)
	}
	if !passRes.Passed || len(passRes.Violations) != 0 {
		t.Errorf("expected pass for us-east-1, got Passed=%v Violations=%+v", passRes.Passed, passRes.Violations)
	}

	// Non-compliant region -> Violation
	failRes, err := ev.EvaluatePlanContents(ctx, policies, makeRegionSnapshot("snap-fail", "repo-b", "ap-southeast-1"))
	if err != nil {
		t.Fatalf("EvaluatePlanContents(fail) failed: %v", err)
	}
	if failRes.Passed || len(failRes.Violations) != 1 {
		t.Fatalf("expected 1 violation for ap-southeast-1, got Passed=%v Violations=%+v", failRes.Passed, failRes.Violations)
	}
	if failRes.Violations[0].RuleID != "ORG-REGION-001" {
		t.Errorf("RuleID = %q, want ORG-REGION-001", failRes.Violations[0].RuleID)
	}
}

func TestEvaluator_WithData_CacheHitAndIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policies := []model.PolicyContent{
		{Path: "regions.rego", Content: []byte(regionAllowlistPolicy)},
	}
	snapEU := makeRegionSnapshot("snap-eu", "repo-eu", "eu-west-1")

	var compiles atomic.Int32
	ev := engine.NewEvaluator(engine.WithData(map[string]any{
		"approved_regions": []any{"us-east-1"},
	}))
	ev.SetCompileHookForTest(func() {
		compiles.Add(1)
	})

	// 1st evaluation: cold compile -> eu-west-1 fails
	res1, err := ev.EvaluatePlanContents(ctx, policies, snapEU)
	if err != nil {
		t.Fatalf("eval 1 failed: %v", err)
	}
	if res1.Passed {
		t.Fatal("expected eu-west-1 to fail with approved_regions=[us-east-1]")
	}
	if compiles.Load() != 1 {
		t.Fatalf("compile count = %d, want 1", compiles.Load())
	}

	// 2nd evaluation with same data: cache hit -> compile count stays 1
	res2, err := ev.EvaluatePlanContents(ctx, policies, makeRegionSnapshot("snap-us", "repo-us", "us-east-1"))
	if err != nil {
		t.Fatalf("eval 2 failed: %v", err)
	}
	if !res2.Passed {
		t.Fatal("expected us-east-1 to pass")
	}
	if compiles.Load() != 1 {
		t.Fatalf("compile count after cache hit = %d, want 1", compiles.Load())
	}

	// Update data on the SAME Evaluator instance -> cache key must change!
	ev.SetData(map[string]any{
		"approved_regions": []any{"eu-west-1"},
	})
	res3, err := ev.EvaluatePlanContents(ctx, policies, snapEU)
	if err != nil {
		t.Fatalf("eval 3 failed: %v", err)
	}
	if !res3.Passed {
		t.Fatal("expected eu-west-1 to pass after SetData updated approved_regions")
	}
	if compiles.Load() != 2 {
		t.Fatalf("compile count after data change = %d, want 2", compiles.Load())
	}
	if ev.CacheLen() != 2 {
		t.Fatalf("CacheLen = %d, want 2", ev.CacheLen())
	}

	// Switch back to the original data payload -> should hit the first cached query (no 3rd compile!)
	ev.SetData(map[string]any{
		"approved_regions": []any{"us-east-1"},
	})
	res4, err := ev.EvaluatePlanContents(ctx, policies, snapEU)
	if err != nil {
		t.Fatalf("eval 4 failed: %v", err)
	}
	if res4.Passed {
		t.Fatal("expected eu-west-1 to fail again when original data is restored")
	}
	if compiles.Load() != 2 {
		t.Fatalf("compile count after restoring cached data = %d, want 2", compiles.Load())
	}
}

func TestEvaluator_WithData_KeepsSafeCapabilitiesEnabled(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	unsafePolicy := `package terraform.unsafe
import rego.v1

deny contains msg if {
	resp := http.send({"method": "GET", "url": "https://example.com"})
	resp.status_code == 200
	count(data.approved_regions) > 0
	msg := {"rule_id": "UNSAFE-001", "resource_address": "aws_s3_bucket.logs", "message": "unsafe"}
}
`
	ev := engine.NewEvaluator(engine.WithData(map[string]any{
		"approved_regions": []any{"us-east-1"},
	}))
	_, err := ev.EvaluatePlanContents(ctx, []model.PolicyContent{{Path: "unsafe.rego", Content: []byte(unsafePolicy)}}, makeRegionSnapshot("snap-1", "repo-1", "us-east-1"))
	if err == nil {
		t.Fatal("expected SafeCapabilities to block http.send when external data is attached")
	}
	if !strings.Contains(err.Error(), "http.send") {
		t.Errorf("expected error mentioning http.send, got: %v", err)
	}
}

func TestBacktestRunner_WithData_ReusesCompiledQueryAcrossSnapshots(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policies := []model.PolicyContent{
		{Path: "regions.rego", Content: []byte(regionAllowlistPolicy)},
	}
	snapshots := []*model.PlanSnapshot{
		makeRegionSnapshot("s1", "repo-1", "us-east-1"),
		makeRegionSnapshot("s2", "repo-2", "us-west-2"),
		makeRegionSnapshot("s3", "repo-3", "eu-west-1"),
		makeRegionSnapshot("s4", "repo-4", "ap-south-1"),
	}

	var compiles atomic.Int32
	ev := engine.NewEvaluator(engine.WithData(map[string]any{
		"approved_regions": []any{"us-east-1", "us-west-2"},
	}))
	ev.SetCompileHookForTest(func() {
		compiles.Add(1)
	})

	// Test both default runner via backtest.WithData and cache reuse via shared Evaluator.
	runnerWithData := backtest.NewRunner(
		backtest.WithData(map[string]any{
			"approved_regions": []any{"us-east-1", "us-west-2"},
		}),
		backtest.WithConcurrency(2),
	)
	rep1, err := runnerWithData.RunBacktestContents(ctx, policies, snapshots)
	if err != nil {
		t.Fatalf("RunBacktestContents(WithData) failed: %v", err)
	}
	if rep1.BlockedPlansCount != 2 || rep1.TotalViolations != 2 {
		t.Errorf("rep1 BlockedPlansCount=%d TotalViolations=%d, want 2 and 2", rep1.BlockedPlansCount, rep1.TotalViolations)
	}

	runnerWithHook := backtest.NewRunner(
		backtest.WithEvaluator(ev),
		backtest.WithConcurrency(4),
	)
	rep2, err := runnerWithHook.RunBacktestContents(ctx, policies, snapshots)
	if err != nil {
		t.Fatalf("RunBacktestContents(WithEvaluator) failed: %v", err)
	}
	if rep2.BlockedPlansCount != 2 {
		t.Errorf("rep2 BlockedPlansCount=%d, want 2", rep2.BlockedPlansCount)
	}
	if compiles.Load() != 1 {
		t.Errorf("expected single query compilation across 4 concurrent snapshots, got %d", compiles.Load())
	}
}
