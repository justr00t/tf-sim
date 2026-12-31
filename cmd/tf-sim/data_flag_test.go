package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/justr00t/tf-sim/internal/model"
)

const testDataPolicyRego = `package terraform.org_allowlist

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
		"message": sprintf("Region %s is not in approved_regions (org=%s)", [region, data.org.name]),
		"remediation": {
			"attribute_path": ["region"],
			"suggested_value": data.org.default_region,
		},
	}
}
`

func writeTestPlan(t *testing.T, path, address, region string) {
	t.Helper()
	planJSON := `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"resource_changes": [{
			"address": "` + address + `",
			"type": "aws_s3_bucket",
			"name": "logs",
			"provider_name": "registry.terraform.io/hashicorp/aws",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {"bucket": "logs-bucket", "region": "` + region + `"},
				"after_unknown": {}
			}
		}]
	}`
	if err := os.WriteFile(path, []byte(planJSON), 0o600); err != nil {
		t.Fatalf("write plan %s: %v", path, err)
	}
}

func TestCLI_DataFlag_EvalBacktestVerifyRemediate(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "regions.rego")
	if err := os.WriteFile(policyPath, []byte(testDataPolicyRego), 0o600); err != nil {
		t.Fatal(err)
	}

	dataDir := filepath.Join(tmp, "data")
	nestedDir := filepath.Join(dataDir, "org")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	regionsYAML := filepath.Join(dataDir, "regions.yaml")
	orgJSON := filepath.Join(nestedDir, "meta.json")
	if err := os.WriteFile(regionsYAML, []byte("approved_regions:\n  - us-east-1\n  - us-west-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orgJSON, []byte(`{"org": {"name": "acme", "default_region": "us-east-1"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	plansDir := filepath.Join(tmp, "plans")
	if err := os.MkdirAll(plansDir, 0o755); err != nil {
		t.Fatal(err)
	}
	passPlan := filepath.Join(plansDir, "compliant.json")
	failPlan := filepath.Join(plansDir, "violation.json")
	writeTestPlan(t, passPlan, "aws_s3_bucket.logs", "us-east-1")
	writeTestPlan(t, failPlan, "aws_s3_bucket.logs", "eu-north-1")

	t.Run("eval compliant plan with repeatable -d returns exit 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"eval",
			"--policy", policyPath,
			"-d", regionsYAML,
			"-d", orgJSON,
			"--plan", passPlan,
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected exit 0, got %d; stderr=%s stdout=%s", code, stderr.String(), stdout.String())
		}
		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal eval JSON: %v", err)
		}
		if !res.Passed || len(res.Violations) != 0 {
			t.Errorf("expected Passed=true and 0 violations, got %+v", res)
		}
	})

	t.Run("eval violating plan with --data dir returns exit 1", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"eval",
			"--policy", policyPath,
			"--data", dataDir,
			"--plan", failPlan,
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected exit 1, got %d; stderr=%s stdout=%s", code, stderr.String(), stdout.String())
		}
		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal eval JSON: %v", err)
		}
		if res.Passed || len(res.Violations) != 1 {
			t.Fatalf("expected 1 violation, got %+v", res)
		}
		if !strings.Contains(res.Violations[0].Message, "org=acme") {
			t.Errorf("expected violation message to resolve data.org.name, got %q", res.Violations[0].Message)
		}
	})

	t.Run("backtest with --data dir across multiple plans", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"backtest",
			"--policy", policyPath,
			"--data", dataDir,
			"--plans-dir", plansDir,
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected exit 1 (1 blocked plan), got %d; stderr=%s", code, stderr.String())
		}
		var rep model.BlastRadiusReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal backtest JSON: %v", err)
		}
		if rep.TotalPlansAnalyzed != 2 || rep.BlockedPlansCount != 1 || rep.TotalViolations != 1 {
			t.Errorf("unexpected backtest counts: total=%d blocked=%d violations=%d",
				rep.TotalPlansAnalyzed, rep.BlockedPlansCount, rep.TotalViolations)
		}
	})

	t.Run("verify with --data dir and pass/fail fixtures", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"verify",
			"--policy", policyPath,
			"--data", dataDir,
			"--pass-fixtures", passPlan,
			"--fail-fixtures", failPlan,
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected exit 0, got %d; stderr=%s stdout=%s", code, stderr.String(), stdout.String())
		}
	})

	t.Run("remediate with --data dir generates surgical HCL patch", func(t *testing.T) {
		tfDir := filepath.Join(tmp, "tf")
		if err := os.MkdirAll(tfDir, 0o755); err != nil {
			t.Fatal(err)
		}
		tfContent := `resource "aws_s3_bucket" "logs" {
  bucket = "logs-bucket"
  region = "eu-north-1"
}
`
		if err := os.WriteFile(filepath.Join(tfDir, "main.tf"), []byte(tfContent), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"remediate",
			"--policy", policyPath,
			"--data", dataDir,
			"--plan", failPlan,
			"--tf-dir", tfDir,
			"--format", "json",
		}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected exit 0, got %d; stderr=%s stdout=%s", code, stderr.String(), stdout.String())
		}
		if !strings.Contains(stdout.String(), "us-east-1") {
			t.Errorf("expected remediation diff to suggest us-east-1 from data.org.default_region, got: %s", stdout.String())
		}
	})
}

func TestCLI_DataFlag_ErrorCasesExitCode2(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "regions.rego")
	if err := os.WriteFile(policyPath, []byte(testDataPolicyRego), 0o600); err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(tmp, "plan.json")
	writeTestPlan(t, planPath, "aws_s3_bucket.logs", "us-east-1")

	t.Run("malformed YAML exits 2 and names file", func(t *testing.T) {
		badYAML := filepath.Join(tmp, "malformed.yaml")
		if err := os.WriteFile(badYAML, []byte("approved_regions: [unclosed\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"eval", "--policy", policyPath, "--data", badYAML, "--plan", planPath,
		}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected exit 2, got %d", code)
		}
		if !strings.Contains(stderr.String(), "malformed.yaml") {
			t.Errorf("stderr %q does not name malformed.yaml", stderr.String())
		}
	})

	t.Run("colliding keys exits 2 and names files and key", func(t *testing.T) {
		f1 := filepath.Join(tmp, "dup1.yaml")
		f2 := filepath.Join(tmp, "dup2.yaml")
		if err := os.WriteFile(f1, []byte("approved_regions: [us-east-1]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f2, []byte("approved_regions: [eu-west-1]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"eval", "--policy", policyPath, "--data", f1, "--data", f2, "--plan", planPath,
		}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected exit 2, got %d", code)
		}
		errMsg := stderr.String()
		for _, want := range []string{"approved_regions", "dup1.yaml", "dup2.yaml"} {
			if !strings.Contains(errMsg, want) {
				t.Errorf("stderr %q missing %q", errMsg, want)
			}
		}
	})

	t.Run("symlink exits 2 and names file", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privileges on Windows")
		}
		realFile := filepath.Join(tmp, "target.yaml")
		linkFile := filepath.Join(tmp, "symlink.yaml")
		if err := os.WriteFile(realFile, []byte("approved_regions: [us-east-1]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, linkFile); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"eval", "--policy", policyPath, "--data", linkFile, "--plan", planPath,
		}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected exit 2, got %d", code)
		}
		if !strings.Contains(stderr.String(), "symlink") || !strings.Contains(stderr.String(), "symlink.yaml") {
			t.Errorf("stderr %q does not mention symlink and symlink.yaml", stderr.String())
		}
	})

	t.Run("empty --data flag exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"eval", "--policy", policyPath, "--data", "   ", "--plan", planPath,
		}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected exit 2, got %d", code)
		}
		if !strings.Contains(stderr.String(), "--data path cannot be empty") {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})
}
