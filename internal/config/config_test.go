package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/justr00t/tf-sim/internal/config"
)

func TestParseBytes_ValidFullConfig(t *testing.T) {
	raw := `
policy:
  - ./policies
  - ./extra.rego
pack: all
format: markdown
fail-on-severity: HIGH
include-no-op: true
exceptions: ./waivers.yaml
schema: ./schema.json

verify:
  policy: ./verify-only.rego
  pack: [aws, gcp]
  schema: ./verify-schema.json
  pass-fixtures: ./pass
  fail-fixtures:
    - ./fail1.json
    - ./fail2.json
  format: json

eval:
  plan: ./plan.json
  repo: payments
  format: sarif
  include-no-op: false
  fail-on-severity: CRITICAL
  exceptions: ./eval-waivers.yaml

backtest:
  plans-dir: ./plans
  concurrency: 4
  format: json

remediate:
  plan: ./plan.json
  tf-dir: ./infra
  repo-root: .
  repo: payments
  write: true
  include-skipped: true
  include-no-op: false
  exceptions: ./rem-waivers.yaml
  format: json

scrub:
  plan: ./raw.json
  out: ./scrubbed.json
  redact-key:
    - api_secret
    - custom_token
  pretty: true

serve:
  addr: 127.0.0.1:9090
  workspace: ./ws
  policy: ./ws/policy.rego
  schema: ./ws/schema.json
  corpus: ./ws/plans
  plans-dir: ./ws/plans-alt
  repos: ./ws/repos
  repos-dir: ./ws/repos-alt
  workers: 2
  allow-write: true
  allowed-hosts:
    - localhost:9090
    - tfsim.internal
`
	cfg, err := config.ParseBytes([]byte(raw))
	if err != nil {
		t.Fatalf("ParseBytes returned unexpected error: %v", err)
	}

	if cfg.Policy == nil || !reflect.DeepEqual([]string(*cfg.Policy), []string{"./policies", "./extra.rego"}) {
		t.Errorf("unexpected top-level policy: %#v", cfg.Policy)
	}
	if cfg.Pack == nil || !reflect.DeepEqual([]string(*cfg.Pack), []string{"all"}) {
		t.Errorf("unexpected top-level pack: %#v", cfg.Pack)
	}
	if cfg.Format == nil || *cfg.Format != "markdown" {
		t.Errorf("unexpected top-level format: %#v", cfg.Format)
	}
	if cfg.FailOnSeverity == nil || *cfg.FailOnSeverity != "HIGH" {
		t.Errorf("unexpected top-level fail-on-severity: %#v", cfg.FailOnSeverity)
	}
	if cfg.IncludeNoOp == nil || !*cfg.IncludeNoOp {
		t.Errorf("unexpected top-level include-no-op: %#v", cfg.IncludeNoOp)
	}
	if cfg.Eval == nil || cfg.Eval.IncludeNoOp == nil || *cfg.Eval.IncludeNoOp != false {
		t.Errorf("expected eval.include-no-op to be explicitly false, got %#v", cfg.Eval)
	}
	if cfg.Backtest == nil || cfg.Backtest.Concurrency == nil || *cfg.Backtest.Concurrency != 4 {
		t.Errorf("unexpected backtest config: %#v", cfg.Backtest)
	}
	if cfg.Remediate == nil || cfg.Remediate.Write == nil || !*cfg.Remediate.Write {
		t.Errorf("unexpected remediate config: %#v", cfg.Remediate)
	}
	if cfg.Scrub == nil || cfg.Scrub.RedactKey == nil || !reflect.DeepEqual([]string(*cfg.Scrub.RedactKey), []string{"api_secret", "custom_token"}) {
		t.Errorf("unexpected scrub config: %#v", cfg.Scrub)
	}
	if cfg.Serve == nil || cfg.Serve.AllowedHosts == nil || !reflect.DeepEqual([]string(*cfg.Serve.AllowedHosts), []string{"localhost:9090", "tfsim.internal"}) {
		t.Errorf("unexpected serve config: %#v", cfg.Serve)
	}
}

func TestParseBytes_EmptyAndComments(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"Empty", ""},
		{"Whitespace", "   \n\t\n"},
		{"CommentsOnly", "# tf-sim config\n# policy: ./policies\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.ParseBytes([]byte(tc.raw))
			if err != nil {
				t.Fatalf("expected nil error for %s, got: %v", tc.name, err)
			}
			if cfg == nil {
				t.Fatalf("expected non-nil empty Config")
			}
		})
	}
}

func TestParseBytes_InvalidCases(t *testing.T) {
	cases := []struct {
		name        string
		raw         string
		errContains string
	}{
		{
			name:        "UnknownTopLevelKey",
			raw:         "pack: aws\nunknown-flag: true\n",
			errContains: "unknown-flag",
		},
		{
			name:        "UnknownSubcommandKey",
			raw:         "eval:\n  plan: ./p.json\n  bogus: 123\n",
			errContains: "bogus",
		},
		{
			name:        "MalformedYAML",
			raw:         "policy: [unclosed\n",
			errContains: "parsing config YAML",
		},
		{
			name:        "MultiDocumentYAML",
			raw:         "pack: aws\n---\npack: gcp\n",
			errContains: "multiple YAML documents",
		},
		{
			name:        "InvalidStringListMapping",
			raw:         "policy:\n  key: val\n",
			errContains: "expected string or list of strings",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.ParseBytes([]byte(tc.raw))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.errContains) {
				t.Errorf("expected error containing %q, got: %v", tc.errContains, err)
			}
		})
	}
}

func TestDiscoverPath(t *testing.T) {
	t.Run("NeitherExists", func(t *testing.T) {
		dir := t.TempDir()
		p, err := config.DiscoverPath(dir)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if p != "" {
			t.Errorf("expected empty path, got %q", p)
		}
	})

	t.Run("YAMLOnly", func(t *testing.T) {
		dir := t.TempDir()
		want := filepath.Join(dir, config.DefaultConfigYAML)
		if err := os.WriteFile(want, []byte("pack: aws\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := config.DiscoverPath(dir)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != want {
			t.Errorf("expected %q, got %q", want, got)
		}
	})

	t.Run("YMLOnly", func(t *testing.T) {
		dir := t.TempDir()
		want := filepath.Join(dir, config.DefaultConfigYML)
		if err := os.WriteFile(want, []byte("pack: gcp\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := config.DiscoverPath(dir)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != want {
			t.Errorf("expected %q, got %q", want, got)
		}
	})

	t.Run("BothExistReturnsError", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, config.DefaultConfigYAML), []byte("pack: aws\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, config.DefaultConfigYML), []byte("pack: gcp\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := config.DiscoverPath(dir)
		if err == nil {
			t.Fatal("expected error when both .tf-sim.yaml and .tf-sim.yml exist")
		}
		if !strings.Contains(err.Error(), ".tf-sim.yaml") || !strings.Contains(err.Error(), ".tf-sim.yml") || !strings.Contains(err.Error(), "--config") {
			t.Errorf("expected actionable error mentioning both files and --config, got: %v", err)
		}
	})
}

func TestLoadFile_SecurityChecks(t *testing.T) {
	tmpDir := t.TempDir()

	t.Run("EmptyPath", func(t *testing.T) {
		if _, err := config.LoadFile("   "); err == nil {
			t.Error("expected error for empty path")
		}
	})

	t.Run("MissingFile", func(t *testing.T) {
		if _, err := config.LoadFile(filepath.Join(tmpDir, "missing.yaml")); err == nil {
			t.Error("expected error for missing file")
		}
	})

	t.Run("DirectoryRejected", func(t *testing.T) {
		if _, err := config.LoadFile(tmpDir); err == nil {
			t.Error("expected error for directory path")
		} else if !strings.Contains(err.Error(), "directory") {
			t.Errorf("expected directory error, got: %v", err)
		}
	})

	t.Run("OversizedFileRejected", func(t *testing.T) {
		big := make([]byte, config.MaxConfigFileBytes+1024)
		copy(big, "format: ")
		for i := len("format: "); i < len(big); i++ {
			big[i] = 'a'
		}
		p := filepath.Join(tmpDir, "oversized.yaml")
		if err := os.WriteFile(p, big, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.LoadFile(p); err == nil {
			t.Error("expected error for >2 MiB config file")
		} else if !strings.Contains(err.Error(), "exceeds maximum allowed size") {
			t.Errorf("expected size limit error, got: %v", err)
		}
	})

	t.Run("SymlinkRejected", func(t *testing.T) {
		target := filepath.Join(tmpDir, "target.yaml")
		if err := os.WriteFile(target, []byte("pack: aws\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(tmpDir, "link.yaml")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("os.Symlink not permitted in environment: %v", err)
		}
		if _, err := config.LoadFile(link); err == nil {
			t.Error("expected error for symlinked config file")
		} else if !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("expected symlink error, got: %v", err)
		}
	})
}
