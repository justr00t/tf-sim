package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/justr00t/tf-sim/internal/model"
)

func absTestdataPath(t *testing.T, parts ...string) string {
	t.Helper()
	abs, err := filepath.Abs(resolveTestdataPath(t, parts...))
	if err != nil {
		t.Fatalf("filepath.Abs(%v): %v", parts, err)
	}
	return abs
}

func yamlQuotePath(p string) string {
	return "'" + filepath.ToSlash(p) + "'"
}

func TestCLI_Config_AutoDiscoveryAndCommands(t *testing.T) {
	ctx := context.Background()
	policyPath := absTestdataPath(t, "policies", "storage_encryption.rego")
	schemaPath := absTestdataPath(t, "schemas", "multicloud_schema.json")
	planPath := absTestdataPath(t, "plans", "repo_payments_aws.json")
	plansDir := absTestdataPath(t, "plans")
	tfDir := absTestdataPath(t, "repos", "payments-aws")

	t.Run("SharedDefaultsApplyToVerifyEvalBacktestRemediate", func(t *testing.T) {
		workDir := t.TempDir()
		cfgYAML := "policy: " + yamlQuotePath(policyPath) + "\n" +
			"schema: " + yamlQuotePath(schemaPath) + "\n" +
			"format: json\n" +
			"eval:\n" +
			"  plan: " + yamlQuotePath(planPath) + "\n" +
			"backtest:\n" +
			"  plans-dir: " + yamlQuotePath(plansDir) + "\n" +
			"remediate:\n" +
			"  plan: " + yamlQuotePath(planPath) + "\n" +
			"  tf-dir: " + yamlQuotePath(tfDir) + "\n" +
			"  format: markdown\n"

		if err := os.WriteFile(filepath.Join(workDir, ".tf-sim.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(workDir)

		// verify: no flags needed
		{
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, []string{"verify"}, &stdout, &stderr)
			if code != ExitOK {
				t.Fatalf("verify: expected ExitOK, got %d; stderr: %s", code, stderr.String())
			}
			var res model.VerificationResult
			if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
				t.Fatalf("verify: expected JSON output from config format, got error %v\nout: %s", err, stdout.String())
			}
			if !res.Valid {
				t.Errorf("verify: expected Valid=true, got false")
			}
		}

		// eval: no flags needed (plan satisfied from eval.plan before Cobra required-flag validation)
		{
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, []string{"eval"}, &stdout, &stderr)
			if code != ExitViolation {
				t.Fatalf("eval: expected ExitViolation, got %d; stderr: %s", code, stderr.String())
			}
			var res model.EvalResult
			if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
				t.Fatalf("eval: expected JSON output from config format, got error %v\nout: %s", err, stdout.String())
			}
			if res.Passed || len(res.Violations) == 0 {
				t.Errorf("eval: expected violations, got %+v", res)
			}
		}

		// backtest: no flags needed (plans-dir satisfied from backtest.plans-dir)
		{
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, []string{"backtest"}, &stdout, &stderr)
			if code != ExitViolation {
				t.Fatalf("backtest: expected ExitViolation, got %d; stderr: %s", code, stderr.String())
			}
			var rep model.BlastRadiusReport
			if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
				t.Fatalf("backtest: expected JSON output from config format, got error %v\nout: %s", err, stdout.String())
			}
			if rep.BlockedPlansCount != 3 {
				t.Errorf("backtest: expected BlockedPlansCount=3, got %d", rep.BlockedPlansCount)
			}
		}

		// remediate: no flags needed (plan & tf-dir satisfied from remediate block, format overridden to markdown)
		{
			var stdout, stderr bytes.Buffer
			code := Execute(ctx, []string{"remediate"}, &stdout, &stderr)
			if code != ExitOK {
				t.Fatalf("remediate: expected ExitOK, got %d; stderr: %s", code, stderr.String())
			}
			if !strings.Contains(stdout.String(), "```diff") {
				t.Errorf("remediate: expected markdown diff output, got:\n%s", stdout.String())
			}
		}
	})

	t.Run("AutoDiscoversYMLVariant", func(t *testing.T) {
		workDir := t.TempDir()
		cfgYAML := "policy: " + yamlQuotePath(policyPath) + "\nformat: json\n"
		if err := os.WriteFile(filepath.Join(workDir, ".tf-sim.yml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(workDir)

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"verify"}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("verify with .tf-sim.yml: expected ExitOK, got %d; stderr: %s", code, stderr.String())
		}
		var res model.VerificationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("expected JSON output, got error %v\nout: %s", err, stdout.String())
		}
	})

	t.Run("ScrubSatisfiedFromYAML", func(t *testing.T) {
		workDir := t.TempDir()
		cfgYAML := "scrub:\n  plan: " + yamlQuotePath(planPath) + "\n  pretty: true\n"
		if err := os.WriteFile(filepath.Join(workDir, ".tf-sim.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(workDir)

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"scrub"}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("scrub: expected ExitOK, got %d; stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "\n  \"resource_changes\"") {
			t.Errorf("expected pretty-printed scrubbed JSON, got:\n%s", stdout.String())
		}
	})

	t.Run("BothYAMLAndYMLExistReturnsExitError", func(t *testing.T) {
		workDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(workDir, ".tf-sim.yaml"), []byte("pack: aws\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(workDir, ".tf-sim.yml"), []byte("pack: gcp\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(workDir)

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"verify"}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected ExitError (%d), got %d; stdout: %s; stderr: %s", ExitError, code, stdout.String(), stderr.String())
		}
		errOut := stderr.String()
		if !strings.Contains(errOut, ".tf-sim.yaml") || !strings.Contains(errOut, ".tf-sim.yml") || !strings.Contains(errOut, "--config") {
			t.Errorf("expected actionable error mentioning both filenames and --config, got: %s", errOut)
		}
	})
}

func TestCLI_Config_Precedence_CLI_Env_CmdYAML_TopYAML(t *testing.T) {
	ctx := context.Background()
	policyPath := absTestdataPath(t, "policies", "storage_encryption.rego")
	planPath := absTestdataPath(t, "plans", "repo_payments_aws.json")

	workDir := t.TempDir()
	// Top-level sets format=table, fail-on-severity=LOW; eval block overrides format=markdown, fail-on-severity=MEDIUM.
	cfgYAML := "policy: " + yamlQuotePath(policyPath) + "\n" +
		"format: table\n" +
		"fail-on-severity: LOW\n" +
		"eval:\n" +
		"  plan: " + yamlQuotePath(planPath) + "\n" +
		"  format: markdown\n" +
		"  fail-on-severity: MEDIUM\n"
	if err := os.WriteFile(filepath.Join(workDir, ".tf-sim.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(workDir)

	t.Run("CommandYAMLOverridesTopLevelYAML", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"eval"}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected ExitViolation, got %d; stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "##") {
			t.Errorf("expected markdown output (eval.format overriding top-level format), got:\n%s", stdout.String())
		}
	})

	t.Run("EnvOverridesCommandYAML", func(t *testing.T) {
		t.Setenv("TFSIM_FORMAT", "json")
		// repo_payments_aws.json has a HIGH violation; CRITICAL threshold should make it pass.
		t.Setenv("TFSIM_FAIL_ON_SEVERITY", "CRITICAL")

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"eval"}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK when TFSIM_FAIL_ON_SEVERITY=CRITICAL overrides YAML, got %d; stderr: %s", code, stderr.String())
		}
		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("expected JSON output from TFSIM_FORMAT=json, got %v\nout: %s", err, stdout.String())
		}
		if !res.Passed || res.FailOnSeverity != "CRITICAL" {
			t.Errorf("expected Passed=true and FailOnSeverity=CRITICAL, got %+v", res)
		}
	})

	t.Run("CLIOverridesEnvAndYAML", func(t *testing.T) {
		t.Setenv("TFSIM_FORMAT", "markdown")
		t.Setenv("TFSIM_FAIL_ON_SEVERITY", "CRITICAL")

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"eval", "--format", "json", "--fail-on-severity", "HIGH"}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected ExitViolation when CLI --fail-on-severity=HIGH overrides env CRITICAL, got %d; stderr: %s", code, stderr.String())
		}
		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("expected JSON output from CLI --format json, got %v\nout: %s", err, stdout.String())
		}
		if res.Passed || res.FailOnSeverity != "HIGH" {
			t.Errorf("expected Passed=false and FailOnSeverity=HIGH, got %+v", res)
		}
	})

	t.Run("RequiredPlanSatisfiedByEnvVar", func(t *testing.T) {
		emptyDir := t.TempDir()
		t.Chdir(emptyDir)
		t.Setenv("TFSIM_POLICY", policyPath)
		t.Setenv("TFSIM_PLAN", planPath)
		t.Setenv("TFSIM_FORMAT", "json")

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"eval"}, &stdout, &stderr)
		if code != ExitViolation {
			t.Fatalf("expected ExitViolation using TFSIM_PLAN + TFSIM_POLICY, got %d; stderr: %s", code, stderr.String())
		}
		var res model.EvalResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("expected JSON output, got %v", err)
		}
	})
}

func TestCLI_Config_Flags_ConfigPath_NoConfig_UnrelatedEnv(t *testing.T) {
	ctx := context.Background()
	policyPath := absTestdataPath(t, "policies", "storage_encryption.rego")

	t.Run("ExplicitConfigFlagLoadsCustomFile", func(t *testing.T) {
		dir := t.TempDir()
		customCfg := filepath.Join(dir, "custom.yaml")
		if err := os.WriteFile(customCfg, []byte("policy: "+yamlQuotePath(policyPath)+"\nformat: json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"verify", "--config", customCfg}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK, got %d; stderr: %s", code, stderr.String())
		}
		var res model.VerificationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("expected JSON output from custom config, got %v", err)
		}
	})

	t.Run("NoConfigIgnoresLocalYAMLAndEnvConfig", func(t *testing.T) {
		dir := t.TempDir()
		// Write intentionally broken YAML in cwd to prove --no-config skips it completely.
		if err := os.WriteFile(filepath.Join(dir, ".tf-sim.yaml"), []byte("unknown-key: broken\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)
		t.Setenv("TFSIM_CONFIG", filepath.Join(dir, "nonexistent.yaml"))

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"verify", "--no-config", "--policy", policyPath, "--format", "json"}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK with --no-config, got %d; stderr: %s", code, stderr.String())
		}
	})

	t.Run("ConfigAndNoConfigTogetherReturnsExitError", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"verify", "--config", "a.yaml", "--no-config"}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected ExitError, got %d", code)
		}
		if !strings.Contains(stderr.String(), "--config") || !strings.Contains(stderr.String(), "--no-config") {
			t.Errorf("expected error mentioning --config and --no-config, got: %s", stderr.String())
		}
	})

	t.Run("UnrelatedTFSIMEnvVarsIgnored", func(t *testing.T) {
		t.Setenv("TFSIM_VERSION", "0.2.0")
		t.Setenv("TFSIM_MODE", "enforce")
		t.Setenv("TFSIM_CUSTOM_CI_VAR", "whatever")

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"verify", "--policy", policyPath, "--format", "json"}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK with unrelated TFSIM_* env vars, got %d; stderr: %s", code, stderr.String())
		}
	})
}

func TestCLI_Config_PreservesChangedSemantics_ExceptionsAndServe(t *testing.T) {
	ctx := context.Background()
	policyPath := absTestdataPath(t, "policies", "storage_encryption.rego")
	planPath := absTestdataPath(t, "plans", "repo_payments_aws.json")
	wsRoot := filepath.Dir(filepath.Dir(filepath.Dir(policyPath)))

	t.Run("ExceptionsFromYAMLAndExplicitCLIEmptyFlag", func(t *testing.T) {
		dir := t.TempDir()
		excPath := filepath.Join(dir, "waivers.yaml")
		excContent := "exceptions:\n" +
			"  - rule_id: AWS-S3-ENCRYPT-001\n" +
			"    resource_address: '*'\n" +
			"    reason: test waiver\n"
		if err := os.WriteFile(excPath, []byte(excContent), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgYAML := "policy: " + yamlQuotePath(policyPath) + "\n" +
			"exceptions: " + yamlQuotePath(excPath) + "\n" +
			"eval:\n" +
			"  plan: " + yamlQuotePath(planPath) + "\n"
		if err := os.WriteFile(filepath.Join(dir, ".tf-sim.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)

		// Waiver from .tf-sim.yaml should waive the violation and pass.
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"eval", "--format", "json"}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK when waiver loaded from .tf-sim.yaml, got %d; stderr: %s", code, stderr.String())
		}

		// Explicit CLI --exceptions "" must still fail with "--exceptions path cannot be empty".
		stdout.Reset()
		stderr.Reset()
		code = Execute(ctx, []string{"eval", "--exceptions", ""}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected ExitError for explicit --exceptions '', got %d", code)
		}
		if !strings.Contains(stderr.String(), "--exceptions path cannot be empty") {
			t.Errorf("expected empty exceptions path error, got: %s", stderr.String())
		}
	})

	t.Run("ServeExplicitPlansDirOverridesConfigCorpus", func(t *testing.T) {
		dir := t.TempDir()
		// Configure serve.corpus to a non-existent directory; pass valid --plans-dir on CLI.
		// Because config must not mark --corpus as Changed, CLI --plans-dir must win.
		cfgYAML := "serve:\n" +
			"  addr: 127.0.0.1:0\n" +
			"  workspace: " + yamlQuotePath(wsRoot) + "\n" +
			"  corpus: does_not_exist_corpus\n"
		if err := os.WriteFile(filepath.Join(dir, ".tf-sim.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)

		srvCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
		defer cancel()

		var stdout, stderr bytes.Buffer
		code := Execute(srvCtx, []string{"serve", "--plans-dir", filepath.FromSlash("testdata/plans")}, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected ExitOK when CLI --plans-dir overrides YAML serve.corpus, got %d; stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "listening on http://") {
			t.Errorf("expected server listening banner, got: %q", stdout.String())
		}
	})
}

func TestCLI_Config_ErrorCasesReturnExitError(t *testing.T) {
	ctx := context.Background()

	t.Run("MissingExplicitConfigPath", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		missing := filepath.Join(t.TempDir(), "missing.yaml")
		code := Execute(ctx, []string{"verify", "--config", missing}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected ExitError (%d), got %d", ExitError, code)
		}
		if !strings.Contains(stderr.String(), "missing.yaml") {
			t.Errorf("expected error to name missing file, got: %s", stderr.String())
		}
	})

	t.Run("UnknownYAMLKey", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".tf-sim.yaml"), []byte("bogus-option: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"verify"}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected ExitError (%d), got %d", ExitError, code)
		}
		if !strings.Contains(stderr.String(), "bogus-option") {
			t.Errorf("expected error to name unknown field, got: %s", stderr.String())
		}
	})

	t.Run("MalformedYAML", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".tf-sim.yaml"), []byte("pack: [unterminated\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"verify"}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected ExitError (%d), got %d", ExitError, code)
		}
		if !strings.Contains(stderr.String(), "parsing config YAML") {
			t.Errorf("expected YAML parse error, got: %s", stderr.String())
		}
	})

	t.Run("SymlinkConfigRejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.yaml")
		if err := os.WriteFile(target, []byte("pack: aws\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, ".tf-sim.yaml")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("os.Symlink not permitted in environment: %v", err)
		}
		t.Chdir(dir)

		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"verify"}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected ExitError (%d), got %d", ExitError, code)
		}
		if !strings.Contains(strings.ToLower(stderr.String()), "symlink") {
			t.Errorf("expected symlink error, got: %s", stderr.String())
		}
	})

	t.Run("InvalidBoolEnvVar", func(t *testing.T) {
		t.Setenv("TFSIM_INCLUDE_NO_OP", "notabool")
		var stdout, stderr bytes.Buffer
		code := Execute(ctx, []string{"eval"}, &stdout, &stderr)
		if code != ExitError {
			t.Fatalf("expected ExitError (%d), got %d", ExitError, code)
		}
		if !strings.Contains(stderr.String(), "TFSIM_INCLUDE_NO_OP") {
			t.Errorf("expected error naming TFSIM_INCLUDE_NO_OP, got: %s", stderr.String())
		}
	})
}
