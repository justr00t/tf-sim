package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestLoadData_SingleFilesAndRecursiveDirectory(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	subDir := filepath.Join(dataDir, "nested")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	regionsYAML := "approved_regions:\n  - us-east-1\n  - us-west-2\n"
	orgYML := "org:\n  name: acme\n  created_at: 2026-01-15T10:00:00Z\n"
	limitsJSON := `{"org": {"max_buckets": 42}, "strict_mode": true}`
	readmeMD := "# Not a data file\n"

	if err := os.WriteFile(filepath.Join(dataDir, "regions.yaml"), []byte(regionsYAML), 0o600); err != nil {
		t.Fatalf("write regions.yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "org.yml"), []byte(orgYML), 0o600); err != nil {
		t.Fatalf("write org.yml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "limits.json"), []byte(limitsJSON), 0o600); err != nil {
		t.Fatalf("write limits.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "README.md"), []byte(readmeMD), 0o600); err != nil {
		t.Fatalf("write README.md: %v", err)
	}

	// Pass directory AND a duplicate explicit file inside it; canonical dedup should avoid self-collision.
	loaded, err := LoadData([]string{dataDir, filepath.Join(dataDir, "regions.yaml")})
	if err != nil {
		t.Fatalf("LoadData failed: %v", err)
	}

	wantRegions := []any{"us-east-1", "us-west-2"}
	if !reflect.DeepEqual(loaded["approved_regions"], wantRegions) {
		t.Errorf("approved_regions = %#v, want %#v", loaded["approved_regions"], wantRegions)
	}
	if loaded["strict_mode"] != true {
		t.Errorf("strict_mode = %#v, want true", loaded["strict_mode"])
	}

	orgMap, ok := loaded["org"].(map[string]any)
	if !ok {
		t.Fatalf("org is %T, want map[string]any", loaded["org"])
	}
	if orgMap["name"] != "acme" {
		t.Errorf("org.name = %#v, want acme", orgMap["name"])
	}
	if orgMap["created_at"] != "2026-01-15T10:00:00Z" {
		t.Errorf("org.created_at = %#v, want 2026-01-15T10:00:00Z", orgMap["created_at"])
	}
	if num, ok := orgMap["max_buckets"].(json.Number); !ok || num.String() != "42" {
		t.Errorf("org.max_buckets = %#v (%T), want json.Number(42)", orgMap["max_buckets"], orgMap["max_buckets"])
	}
}

func TestLoadData_KeyConflictsFailClosed(t *testing.T) {
	t.Parallel()

	t.Run("top-level key conflict", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		f1 := filepath.Join(tmp, "a.yaml")
		f2 := filepath.Join(tmp, "b.yaml")
		if err := os.WriteFile(f1, []byte("approved_regions:\n  - us-east-1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f2, []byte("approved_regions:\n  - eu-west-1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := LoadData([]string{f1, f2})
		if err == nil {
			t.Fatal("expected key conflict error, got nil")
		}
		msg := err.Error()
		for _, want := range []string{"approved_regions", "a.yaml", "b.yaml"} {
			if !strings.Contains(msg, want) {
				t.Errorf("error %q missing %q", msg, want)
			}
		}
	})

	t.Run("nested key conflict", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		f1 := filepath.Join(tmp, "first.json")
		f2 := filepath.Join(tmp, "second.yaml")
		if err := os.WriteFile(f1, []byte(`{"env": {"tier": "prod"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f2, []byte("env:\n  tier: staging\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := LoadData([]string{f1, f2})
		if err == nil {
			t.Fatal("expected nested key conflict error, got nil")
		}
		msg := err.Error()
		for _, want := range []string{"env.tier", "first.json", "second.yaml"} {
			if !strings.Contains(msg, want) {
				t.Errorf("error %q missing %q", msg, want)
			}
		}
	})

	t.Run("map vs scalar conflict", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		f1 := filepath.Join(tmp, "map.yaml")
		f2 := filepath.Join(tmp, "scalar.yaml")
		if err := os.WriteFile(f1, []byte("org:\n  name: acme\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f2, []byte("org: acme\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := LoadData([]string{f1, f2})
		if err == nil {
			t.Fatal("expected map vs scalar conflict error, got nil")
		}
		if !strings.Contains(err.Error(), "org") || !strings.Contains(err.Error(), "scalar.yaml") {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

func TestLoadData_ValidationErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		filename  string
		content   string
		wantInErr string
	}{
		{
			name:      "malformed yaml",
			filename:  "broken.yaml",
			content:   "approved_regions:\n  - [unterminated\n",
			wantInErr: "broken.yaml",
		},
		{
			name:      "malformed json",
			filename:  "broken.json",
			content:   `{"approved_regions": [}`,
			wantInErr: "broken.json",
		},
		{
			name:      "empty file",
			filename:  "empty.yaml",
			content:   "   \n",
			wantInErr: "empty.yaml",
		},
		{
			name:      "top-level array",
			filename:  "list.json",
			content:   `["us-east-1", "us-west-2"]`,
			wantInErr: "list.json",
		},
		{
			name:      "multi-document yaml",
			filename:  "multi.yaml",
			content:   "a: 1\n---\nb: 2\n",
			wantInErr: "multi.yaml",
		},
		{
			name:      "non-finite float",
			filename:  "nan.yaml",
			content:   "score: .nan\n",
			wantInErr: "nan.yaml",
		},
		{
			name:      "unsupported extension",
			filename:  "notes.txt",
			content:   "a: 1\n",
			wantInErr: "notes.txt",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmp := t.TempDir()
			p := filepath.Join(tmp, tc.filename)
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadData([]string{p})
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantInErr) {
				t.Errorf("error %q does not mention %q", err.Error(), tc.wantInErr)
			}
		})
	}
}

func TestLoadData_EmptyDirectoryRejected(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "README.md"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadData([]string{tmp})
	if err == nil {
		t.Fatal("expected error for directory with no JSON/YAML files")
	}
	if !strings.Contains(err.Error(), "contains no .json, .yaml, or .yml files") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoadData_RejectsSymlinks(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}

	tmp := t.TempDir()
	target := filepath.Join(tmp, "real.yaml")
	if err := os.WriteFile(target, []byte("approved_regions: [us-east-1]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("top-level symlink file", func(t *testing.T) {
		link := filepath.Join(tmp, "link.yaml")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := LoadData([]string{link})
		if err == nil {
			t.Fatal("expected symlink rejection error, got nil")
		}
		if !strings.Contains(err.Error(), "symlink") || !strings.Contains(err.Error(), "link.yaml") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("symlink inside walked directory", func(t *testing.T) {
		dir := filepath.Join(tmp, "walkdir")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "valid.yaml"), []byte("ok: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "nested_link.yaml")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := LoadData([]string{dir})
		if err == nil {
			t.Fatal("expected symlink rejection error when walking directory, got nil")
		}
		if !strings.Contains(err.Error(), "symlink") || !strings.Contains(err.Error(), "nested_link.yaml") {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

func TestLoadData_SizeCaps(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	f1 := filepath.Join(tmp, "one.json")
	f2 := filepath.Join(tmp, "two.json")

	// 120-byte valid JSON files
	payload1 := `{"k1": "` + strings.Repeat("a", 100) + `"}`
	payload2 := `{"k2": "` + strings.Repeat("b", 100) + `"}`
	if err := os.WriteFile(f1, []byte(payload1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte(payload2), 0o600); err != nil {
		t.Fatal(err)
	}

	// Exceeds per-file cap (64 bytes)
	_, err := loadDataWithLimits([]string{f1}, 64, 1024)
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") || !strings.Contains(err.Error(), "one.json") {
		t.Fatalf("expected per-file size cap error mentioning one.json, got: %v", err)
	}

	// Within per-file cap (200 bytes) but exceeds total cap (180 bytes)
	_, err = loadDataWithLimits([]string{f1, f2}, 200, 180)
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum total size") || !strings.Contains(err.Error(), "two.json") {
		t.Fatalf("expected total size cap error mentioning two.json, got: %v", err)
	}

	// Within both caps succeeds
	got, err := loadDataWithLimits([]string{f1, f2}, 200, 400)
	if err != nil {
		t.Fatalf("expected loadDataWithLimits to succeed, got: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("expected 2 keys, got %d", len(got))
	}
}
