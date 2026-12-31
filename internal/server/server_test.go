package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/justr00t/tf-sim/internal/model"
)

// resolveTestWorkspaceRoot locates the repository root directory containing testdata/.
func resolveTestWorkspaceRoot(t *testing.T) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", ".."),
		".",
	}
	for _, cand := range candidates {
		abs, err := filepath.Abs(cand)
		if err != nil {
			continue
		}
		if info, statErr := os.Stat(filepath.Join(abs, "testdata", "policies", "storage_encryption.rego")); statErr == nil && !info.IsDir() {
			return abs
		}
	}
	t.Fatal("unable to locate repository workspace root containing testdata/")
	return ""
}

func newJSONRequest(method, target string, body io.Reader) *http.Request {
	if strings.HasPrefix(target, "/") {
		target = "http://127.0.0.1" + target
	}
	req := httptest.NewRequest(method, target, body)
	req.Header.Set("Content-Type", "application/json")
	return req
}

// newTestServer creates a Server pointed at the repository root workspace with AllowWrite disabled.
func newTestServer(t *testing.T) *Server {
	t.Helper()
	wsRoot := resolveTestWorkspaceRoot(t)
	srv, err := NewServer(Config{
		Addr:         "127.0.0.1:0",
		WorkspaceDir: wsRoot,
		PolicyPath:   "testdata/policies/storage_encryption.rego",
		SchemaPath:   "testdata/schemas/multicloud_schema.json",
		CorpusDir:    "testdata/plans",
		ReposDir:     "testdata/repos",
		Workers:      2,
		AllowWrite:   false,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	return srv
}

// copyWorkspaceToTemp copies testdata/{policies,schemas,plans,repos} into an isolated t.TempDir()
// so disk-mutating tests never touch git-tracked files.
func copyWorkspaceToTemp(t *testing.T) string {
	t.Helper()
	srcRoot := resolveTestWorkspaceRoot(t)
	dstRoot := t.TempDir()

	err := filepath.Walk(filepath.Join(srcRoot, "testdata"), func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dstRoot, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatalf("copying testdata to temp dir failed: %v", err)
	}
	return dstRoot
}

// snapshotTestdataRepos reads the byte contents of all testdata/repos/*/main.tf files to verify immutability.
func snapshotTestdataRepos(t *testing.T, wsRoot string) map[string][]byte {
	t.Helper()
	files := []string{
		filepath.Join(wsRoot, "testdata", "repos", "payments-aws", "main.tf"),
		filepath.Join(wsRoot, "testdata", "repos", "data-azure", "main.tf"),
		filepath.Join(wsRoot, "testdata", "repos", "ml-gcp", "main.tf"),
	}
	out := make(map[string][]byte, len(files))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		out[f] = raw
	}
	return out
}

// TestServer_StaticAssetsAndBaselBrassDNA verifies embedded static assets and Basel Brass design tokens.
func TestServer_StaticAssetsAndBaselBrassDNA(t *testing.T) {
	srv := newTestServer(t)

	t.Run("GET_IndexHTML", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for GET /, got %d", rec.Code)
		}
		ct := rec.Header().Get("Content-Type")
		if !strings.Contains(ct, "text/html") {
			t.Errorf("expected Content-Type text/html, got %q", ct)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("expected X-Content-Type-Options: nosniff, got %q", rec.Header().Get("X-Content-Type-Options"))
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("expected X-Frame-Options: DENY, got %q", rec.Header().Get("X-Frame-Options"))
		}

		body := rec.Body.String()
		for _, want := range []string{
			"tf-sim",
			"styles.css",
			"app.js",
			"STAGE A",
			"STAGE B",
			"STAGE C",
			`role="tablist" aria-label="Policy Lifecycle Stages"`,
			`id="tab-backtest" data-set-view="backtest" aria-controls="panel-backtest" aria-selected="true" tabindex="0"`,
			`id="tab-verify" data-set-view="verify" aria-controls="panel-verify" aria-selected="false" tabindex="-1"`,
			`id="tab-remediate" data-set-view="remediate" aria-controls="panel-remediate" aria-selected="false" tabindex="-1"`,
			`id="panel-backtest" class="stage-panel" role="tabpanel" aria-labelledby="tab-backtest"`,
			`id="panel-verify" class="stage-panel" role="tabpanel" aria-labelledby="tab-verify" hidden`,
			`id="panel-remediate" class="stage-panel" role="tabpanel" aria-labelledby="tab-remediate" hidden`,
			`id="heading-backtest" tabindex="-1"`,
			`id="heading-verify" tabindex="-1"`,
			`id="heading-remediate" tabindex="-1"`,
			`class="tactile-btn" id="btn-close-loader"`,
			`id="btn-toggle-editor" aria-expanded="false" aria-controls="rego-editor-wrap"`,
			`--plans-dir`,
			`id="btn-copy-cli"`,
			`aria-label="Copy CLI command"`,
			`<span class="brand-rev" id="brand-rev">OPA v1</span>`,
			`<code>format_version: 1.2</code>`,
			`<code>rc.change.after.&lt;attr&gt;</code>`,
			`<code id="verify-subtitle-schema">provider schema</code>`,
			`<code>hclwrite</code>`,
			`<div class="kv-item" role="group" aria-label="Select Repository Patch">`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("expected index.html to contain %q", want)
			}
		}
		for _, forbidden := range []string{"--corpus", "-&#45;corpus", "--hcl-dir"} {
			if strings.Contains(body, forbidden) {
				t.Errorf("expected index.html NOT to contain invalid CLI flag %q", forbidden)
			}
		}

		for _, forbidden := range []string{
			"`",
			"Basel Brass",
			"Seed 92.01",
			"v0.4.2",
			"POST /api/workspace/upload",
		} {
			if strings.Contains(body, forbidden) {
				t.Errorf("expected index.html NOT to contain %q", forbidden)
			}
		}
		for _, forbiddenClass := range []string{
			"filter-btn",
			"filter-label",
			"sticky-repo-col",
			"repo-name",
			"repo-path",
			"provider-sub",
			"violation-addr",
			"row-actions",
		} {
			if strings.Contains(body, forbiddenClass) {
				t.Errorf("expected index.html not to reference undefined CSS class %q", forbiddenClass)
			}
		}
	})

	t.Run("GET_StylesCSS_BaselBrassTokensAndZeroRawHexOutsideRoot", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/styles.css", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for GET /styles.css, got %d", rec.Code)
		}
		ct := rec.Header().Get("Content-Type")
		if !strings.Contains(ct, "text/css") {
			t.Errorf("expected Content-Type text/css, got %q", ct)
		}

		css := rec.Body.String()
		for _, want := range []string{
			"--neutral-1: #fdfdfc",
			"--accent-9: #d4b550",
			"--border-control: #727068",
			"--error-gutter-bg: var(--error-11)",
			"--error-gutter-fg: var(--background)",
			"--placeholder-text: var(--text-secondary)",
			"background-color: var(--error-gutter-bg);",
			"color: var(--error-gutter-fg);",
			"border: 1px solid var(--border-control);",
			".text-input::placeholder",
			"textarea.rego-live-textarea::placeholder",
			"color: var(--placeholder-text);",
			"opacity: 1;",
			"Newsreader",
			"Archivo",
			"IBM Plex Mono",
			"3px 3px 0 var(--text)",
			"tabular-nums",
			"min-height: 24px",
			"min-width: 24px",
			`button.state-pill[aria-expanded="true"]`,
			`button.deep-link-btn[aria-expanded="true"]`,
		} {
			if !strings.Contains(css, want) {
				t.Errorf("expected styles.css to contain %q", want)
			}
		}

		// Verify zero raw #hex color literals appear outside the :root { ... } block.
		rootEnd := strings.Index(css, "}")
		if rootEnd == -1 {
			t.Fatal("could not find closing brace of :root block in styles.css")
		}
		afterRoot := css[rootEnd+1:]
		hexRe := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`)
		if matches := hexRe.FindAllString(afterRoot, -1); len(matches) > 0 {
			t.Errorf("found raw #hex color literals outside :root in styles.css: %v", matches)
		}
	})

	t.Run("GET_AppJS", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/app.js", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for GET /app.js, got %d", rec.Code)
		}
		js := rec.Body.String()
		for _, endpoint := range []string{"/api/workspace", "/api/backtest", "/api/apply", "brand-rev", "formatBrandRev"} {
			if !strings.Contains(js, endpoint) {
				t.Errorf("expected app.js to reference %q", endpoint)
			}
		}
		for _, want := range []string{
			"--plans-dir",
			"--tf-dir",
			"btn-copy-cli",
			`[aria-label="Select Repository Patch"]`,
			`class="kv-label"`,
			`class="deep-link-btn"`,
			`class="cell-stack"`,
			`class="provider-meta"`,
			`class="verdict-cell"`,
			`class="mono-val"`,
			`class="cell-actions"`,
		} {
			if !strings.Contains(js, want) {
				t.Errorf("expected app.js to contain %q", want)
			}
		}
		for _, forbidden := range []string{"--corpus", "--hcl-dir"} {
			if strings.Contains(js, forbidden) {
				t.Errorf("expected app.js NOT to contain invalid CLI flag %q", forbidden)
			}
		}
		for _, forbiddenClass := range []string{
			"filter-btn",
			"filter-label",
			"sticky-repo-col",
			"repo-name",
			"repo-path",
			"provider-sub",
			"violation-addr",
			"row-actions",
		} {
			if strings.Contains(js, forbiddenClass) {
				t.Errorf("expected app.js not to reference undefined CSS class %q", forbiddenClass)
			}
		}
	})

	t.Run("GET_Workspace_VersionOmittedWhenEmpty", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for GET /api/workspace, got %d", rec.Code)
		}
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decoding workspace JSON: %v", err)
		}
		if _, exists := raw["version"]; exists {
			t.Errorf("expected version field to be omitted when Config.Version is empty, got %v", raw["version"])
		}
	})

	t.Run("GET_Workspace_VersionPresentWhenConfigured", func(t *testing.T) {
		wsRoot := resolveTestWorkspaceRoot(t)
		verSrv, err := NewServer(Config{
			Addr:         "127.0.0.1:0",
			WorkspaceDir: wsRoot,
			PolicyPath:   "testdata/policies/storage_encryption.rego",
			SchemaPath:   "testdata/schemas/multicloud_schema.json",
			CorpusDir:    "testdata/plans",
			ReposDir:     "testdata/repos",
			Workers:      2,
			Version:      "0.2.1",
		})
		if err != nil {
			t.Fatalf("NewServer with Version failed: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
		rec := httptest.NewRecorder()
		verSrv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for GET /api/workspace, got %d", rec.Code)
		}
		var ws WorkspaceResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &ws); err != nil {
			t.Fatalf("decoding workspace JSON: %v", err)
		}
		if ws.Version != "0.2.1" {
			t.Errorf("expected workspace version %q, got %q", "0.2.1", ws.Version)
		}

		// Also verify empty workspace state retains configured version.
		cfgReq := newJSONRequest(http.MethodPost, "/api/workspace/configure", strings.NewReader(`{"mode":"empty"}`))
		cfgRec := httptest.NewRecorder()
		verSrv.ServeHTTP(cfgRec, cfgReq)
		if cfgRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for POST /api/workspace/configure mode=empty, got %d: %s", cfgRec.Code, cfgRec.Body.String())
		}
		var emptyWS WorkspaceResponse
		if err := json.Unmarshal(cfgRec.Body.Bytes(), &emptyWS); err != nil {
			t.Fatalf("decoding empty workspace JSON: %v", err)
		}
		if emptyWS.Version != "0.2.1" {
			t.Errorf("expected empty workspace version %q, got %q", "0.2.1", emptyWS.Version)
		}
	})
}

// TestServer_CLIPreviewFlagsMatchCobraDefinitions verifies that Stage A, Stage B, and Stage C
// CLI preview flags emitted by the embedded frontend match the Cobra flag definitions in cmd/tf-sim/main.go.
func TestServer_CLIPreviewFlagsMatchCobraDefinitions(t *testing.T) {
	srv := newTestServer(t)
	wsRoot := resolveTestWorkspaceRoot(t)

	mainGoBytes, err := os.ReadFile(filepath.Join(wsRoot, "cmd", "tf-sim", "main.go"))
	if err != nil {
		t.Fatalf("reading cmd/tf-sim/main.go: %v", err)
	}
	mainGo := string(mainGoBytes)

	// Verify Cobra flag definitions exist in cmd/tf-sim/main.go for all three stages.
	for _, flagDef := range []string{
		`StringVar(&plansDir, "plans-dir"`,
		`StringSliceVar(&policyPaths, "policy"`,
		`StringVar(&schemaPath, "schema"`,
		`StringVar(&planPath, "plan"`,
		`StringVar(&tfDir, "tf-dir"`,
	} {
		if !strings.Contains(mainGo, flagDef) {
			t.Errorf("expected cmd/tf-sim/main.go to define Cobra flag %q", flagDef)
		}
	}

	// Verify GET / and GET /app.js emit only valid Cobra flags and include the copy button.
	htmlRec := httptest.NewRecorder()
	srv.ServeHTTP(htmlRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil))
	if htmlRec.Code != http.StatusOK {
		t.Fatalf("GET / returned %d", htmlRec.Code)
	}
	htmlBody := htmlRec.Body.String()
	for _, want := range []string{
		"tf-sim backtest --policy",
		"--plans-dir",
		`id="btn-copy-cli"`,
		`class="tactile-btn cli-copy-btn"`,
		`aria-label="Copy CLI command"`,
	} {
		if !strings.Contains(htmlBody, want) {
			t.Errorf("GET / missing expected CLI preview markup %q", want)
		}
	}
	for _, forbidden := range []string{"--corpus", "-&#45;corpus", "--hcl-dir"} {
		if strings.Contains(htmlBody, forbidden) {
			t.Errorf("GET / unexpectedly contains invalid CLI flag %q", forbidden)
		}
	}

	jsRec := httptest.NewRecorder()
	srv.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/app.js", nil))
	if jsRec.Code != http.StatusOK {
		t.Fatalf("GET /app.js returned %d", jsRec.Code)
	}
	jsBody := jsRec.Body.String()
	for _, want := range []string{
		"tf-sim backtest --policy ",
		" --plans-dir ",
		"tf-sim verify --policy ",
		" --schema ",
		"tf-sim remediate --policy ",
		" --plan ",
		" --tf-dir ",
		"btn-copy-cli",
		"navigator.clipboard",
	} {
		if !strings.Contains(jsBody, want) {
			t.Errorf("GET /app.js missing expected CLI preview logic %q", want)
		}
	}
	for _, forbidden := range []string{"--corpus", "--hcl-dir"} {
		if strings.Contains(jsBody, forbidden) {
			t.Errorf("GET /app.js unexpectedly contains invalid CLI flag %q", forbidden)
		}
	}
}

// TestServer_AccessibilityLiveAnnouncersAndFieldErrors verifies persistent ARIA live regions,
// field error status containers, visually-hidden styles, and shared JS announcement/error helpers.
func TestServer_AccessibilityLiveAnnouncersAndFieldErrors(t *testing.T) {
	srv := newTestServer(t)

	t.Run("IndexHTML_LiveRegionsAndStatusContainers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			`id="a11y-status-announcer"`,
			`role="status"`,
			`aria-live="polite"`,
			`id="a11y-alert-announcer"`,
			`role="alert"`,
			`aria-live="assertive"`,
			`aria-atomic="true"`,
			`id="cfg-paths-status-msg"`,
			`id="verify-diag-banner" class="diagnostic-banner" role="alert" aria-live="off"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("expected index.html to contain %q", want)
			}
		}
	})

	t.Run("StylesCSS_SrOnlyAndErrorTokens", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/styles.css", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		css := rec.Body.String()
		for _, want := range []string{
			".sr-only",
			`[aria-invalid="true"]`,
			"#cfg-paths-status-msg.status-msg-error",
			"var(--error-3)",
			"var(--error-9)",
			"var(--error-11)",
			`button[aria-busy="true"]`,
		} {
			if !strings.Contains(css, want) {
				t.Errorf("expected styles.css to contain %q", want)
			}
		}
	})

	t.Run("AppJS_SharedAnnouncerAndFieldErrorHelpers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/app.js", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		js := rec.Body.String()
		for _, want := range []string{
			"function announceStatus(",
			"function setFieldError(",
			"function clearFieldError(",
			"aria-invalid",
			"aria-describedby",
			"aria-busy",
			"cfg-paths-status-msg",
		} {
			if !strings.Contains(js, want) {
				t.Errorf("expected app.js to contain %q", want)
			}
		}
	})
}

// TestServer_GetWorkspace_DefaultViolationsDetected tests GET /api/workspace default state and payload.
func TestServer_GetWorkspace_DefaultViolationsDetected(t *testing.T) {
	srv := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp WorkspaceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshaling WorkspaceResponse: %v", err)
	}

	if resp.State != StateViolationsDetected {
		t.Errorf("expected state %q, got %q", StateViolationsDetected, resp.State)
	}
	if resp.Verification == nil || !resp.Verification.Valid {
		t.Errorf("expected verification.valid == true, got %+v", resp.Verification)
	}
	if resp.Backtest == nil {
		t.Fatal("expected non-nil backtest report")
	}
	if resp.Backtest.TotalReposAnalyzed != 3 {
		t.Errorf("expected TotalReposAnalyzed == 3, got %d", resp.Backtest.TotalReposAnalyzed)
	}
	if resp.Backtest.BlockedPlansCount != 3 {
		t.Errorf("expected BlockedPlansCount == 3, got %d", resp.Backtest.BlockedPlansCount)
	}
	if resp.Backtest.TotalResources != 6 {
		t.Errorf("expected TotalResources == 6, got %d", resp.Backtest.TotalResources)
	}
	if resp.Backtest.TotalViolations != 3 {
		t.Errorf("expected TotalViolations == 3, got %d", resp.Backtest.TotalViolations)
	}
	if len(resp.Patches) != 3 {
		t.Errorf("expected 3 remediation patches, got %d", len(resp.Patches))
	}
	if len(resp.SnapshotRows) != 3 {
		t.Errorf("expected 3 snapshot rows, got %d", len(resp.SnapshotRows))
	}

	// Verify discovered policies, plans, and schema resource types.
	wantPolicies := map[string]bool{
		"storage_encryption.rego": false,
		"broken_fail_open.rego":   false,
	}
	for _, pol := range resp.AvailablePolicies {
		if _, ok := wantPolicies[pol]; ok {
			wantPolicies[pol] = true
		}
	}
	for pol, found := range wantPolicies {
		if !found {
			t.Errorf("expected available_policies to contain %q, got %v", pol, resp.AvailablePolicies)
		}
	}

	wantPlans := map[string]bool{
		"testdata/plans/repo_payments_aws.json": false,
		"testdata/plans/repo_data_azure.json":   false,
		"testdata/plans/repo_ml_gcp.json":       false,
	}
	for _, row := range resp.SnapshotRows {
		if _, ok := wantPlans[row.SourcePath]; ok {
			wantPlans[row.SourcePath] = true
		}
	}
	for plan, found := range wantPlans {
		if !found {
			t.Errorf("expected snapshot_rows to include %q, got %+v", plan, resp.SnapshotRows)
		}
	}

	// Default GET /api/workspace omits heavy/duplicate fields from serialized JSON.
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
		t.Fatalf("unmarshaling raw workspace JSON map: %v", err)
	}
	for _, omittedKey := range []string{"schemas", "policy_lines", "policy_source"} {
		if _, exists := rawMap[omittedKey]; exists {
			t.Errorf("expected default GET /api/workspace JSON to omit %q", omittedKey)
		}
	}
	if _, exists := rawMap["raw_policy_source"]; !exists {
		t.Errorf("expected default GET /api/workspace JSON to preserve raw_policy_source")
	}
	if resp.RawPolicySource == "" {
		t.Errorf("expected non-empty raw_policy_source in default workspace response")
	}
	if len(resp.Schemas) != 0 {
		t.Errorf("expected empty schemas in default workspace response, got %d", len(resp.Schemas))
	}
	if len(resp.PolicyLines) != 0 {
		t.Errorf("expected empty policy_lines in default workspace response, got %d", len(resp.PolicyLines))
	}
	var rawPatches []map[string]json.RawMessage
	if err := json.Unmarshal(rawMap["patches"], &rawPatches); err != nil {
		t.Fatalf("unmarshaling raw patches array: %v", err)
	}
	for i, p := range rawPatches {
		if _, exists := p["original_hcl"]; exists {
			t.Errorf("expected patches[%d] to omit original_hcl by default", i)
		}
		if _, exists := p["patched_hcl"]; !exists {
			t.Errorf("expected patches[%d] to preserve patched_hcl", i)
		}
		if _, exists := p["unified_diff"]; !exists {
			t.Errorf("expected patches[%d] to preserve unified_diff", i)
		}
	}

	// Opt-in GET /api/workspace?include_schemas=true returns loaded provider schemas.
	schemaReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace?include_schemas=true", nil)
	schemaRec := httptest.NewRecorder()
	srv.ServeHTTP(schemaRec, schemaReq)
	if schemaRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for include_schemas=true, got %d: %s", schemaRec.Code, schemaRec.Body.String())
	}
	var schemaResp WorkspaceResponse
	if err := json.Unmarshal(schemaRec.Body.Bytes(), &schemaResp); err != nil {
		t.Fatalf("unmarshaling opt-in WorkspaceResponse: %v", err)
	}
	for _, resType := range []string{"aws_s3_bucket", "azurerm_storage_account", "google_storage_bucket"} {
		if _, ok := schemaResp.Schemas[resType]; !ok {
			t.Errorf("expected opt-in schemas map to contain resource type %q", resType)
		}
	}
}

// TestServer_PostVerify_ValidAndBrokenFailOpen tests POST /api/verify across valid, broken fail-open, and live in-memory Rego.
func TestServer_PostVerify_ValidAndBrokenFailOpen(t *testing.T) {
	wsRoot := resolveTestWorkspaceRoot(t)
	srv := newTestServer(t)

	t.Run("ValidPolicy_StorageEncryption", func(t *testing.T) {
		body, _ := json.Marshal(VerifyRequest{
			PolicyPath: "testdata/policies/storage_encryption.rego",
		})
		req := newJSONRequest(http.MethodPost, "/api/verify", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp VerifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshaling VerifyResponse: %v", err)
		}
		if !resp.Valid {
			t.Errorf("expected Valid == true, got false (diagnostics: %+v)", resp.Diagnostics)
		}
		if len(resp.Diagnostics) != 0 {
			t.Errorf("expected 0 diagnostics, got %d: %+v", len(resp.Diagnostics), resp.Diagnostics)
		}
	})

	t.Run("BrokenFailOpenPolicy_DetectsLine14AndLine30Typos", func(t *testing.T) {
		body, _ := json.Marshal(VerifyRequest{
			PolicyPath: "testdata/policies/broken_fail_open.rego",
		})
		req := newJSONRequest(http.MethodPost, "/api/verify", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp VerifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshaling VerifyResponse: %v", err)
		}
		if resp.Valid {
			t.Fatal("expected Valid == false for broken_fail_open.rego")
		}
		if resp.State != StateFailOpenCaught {
			t.Errorf("expected State == %q, got %q", StateFailOpenCaught, resp.State)
		}
		if len(resp.Diagnostics) != 2 {
			t.Fatalf("expected 2 SchemaDiagnostics, got %d: %+v", len(resp.Diagnostics), resp.Diagnostics)
		}

		foundLine14 := false
		foundLine30 := false
		for _, d := range resp.Diagnostics {
			if d.ResourceType == "azurerm_storage_account" && d.InvalidPath == "https_only_enabled" && d.Line == 14 {
				foundLine14 = true
			}
			if d.ResourceType == "aws_s3_bucket" && d.InvalidPath == "invalid_encrypt" && d.Line == 30 {
				foundLine30 = true
			}
		}
		if !foundLine14 {
			t.Errorf("expected diagnostic for https_only_enabled on line 14, got %+v", resp.Diagnostics)
		}
		if !foundLine30 {
			t.Errorf("expected diagnostic for invalid_encrypt on line 30, got %+v", resp.Diagnostics)
		}
	})

	t.Run("InMemoryPolicyContent_LiveEditDoesNotModifyDisk", func(t *testing.T) {
		diskPolicyPath := filepath.Join(wsRoot, "testdata", "policies", "storage_encryption.rego")
		beforeBytes, err := os.ReadFile(diskPolicyPath)
		if err != nil {
			t.Fatalf("reading storage_encryption.rego: %v", err)
		}

		liveContent := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "google_storage_bucket"
	rc.change.after.non_existent_gcp_attribute == false
	violation := {
		"rule_id": "GCP-LIVE-TYPO-001",
		"severity": "HIGH",
		"message": "live typo check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
		body, _ := json.Marshal(VerifyRequest{
			PolicyPath:    "testdata/policies/storage_encryption.rego",
			PolicyContent: liveContent,
		})
		req := newJSONRequest(http.MethodPost, "/api/verify", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp VerifyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshaling VerifyResponse: %v", err)
		}
		if resp.Valid {
			t.Fatal("expected Valid == false for live policy with attribute typo")
		}
		if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].InvalidPath != "non_existent_gcp_attribute" || resp.Diagnostics[0].Line != 8 {
			t.Errorf("expected 1 diagnostic for non_existent_gcp_attribute on line 8, got %+v", resp.Diagnostics)
		}

		afterBytes, err := os.ReadFile(diskPolicyPath)
		if err != nil {
			t.Fatalf("reading storage_encryption.rego after live verify: %v", err)
		}
		if !bytes.Equal(beforeBytes, afterBytes) {
			t.Error("live in-memory verification unexpectedly modified storage_encryption.rego on disk")
		}
	})
}

// TestServer_PostBacktest_MultiCloudCorpus tests POST /api/backtest against the multi-cloud corpus.
func TestServer_PostBacktest_MultiCloudCorpus(t *testing.T) {
	srv := newTestServer(t)

	body, _ := json.Marshal(BacktestRequest{
		PolicyPath: "testdata/policies/storage_encryption.rego",
	})
	req := newJSONRequest(http.MethodPost, "/api/backtest", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp BacktestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshaling BacktestResponse: %v", err)
	}

	if resp.TotalReposAnalyzed != 3 {
		t.Errorf("expected TotalReposAnalyzed == 3, got %d", resp.TotalReposAnalyzed)
	}
	if resp.ImpactedReposCount != 3 {
		t.Errorf("expected ImpactedReposCount == 3, got %d", resp.ImpactedReposCount)
	}
	if resp.BlockedPlansCount != 3 {
		t.Errorf("expected BlockedPlansCount == 3, got %d", resp.BlockedPlansCount)
	}
	if resp.TotalResources != 6 {
		t.Errorf("expected TotalResources == 6, got %d", resp.TotalResources)
	}
	if resp.TotalViolations != 3 {
		t.Errorf("expected TotalViolations == 3, got %d", resp.TotalViolations)
	}

	for _, prov := range []string{"aws", "azurerm", "google"} {
		if resp.BreakdownByProvider[prov] != 1 {
			t.Errorf("expected BreakdownByProvider[%q] == 1, got %d", prov, resp.BreakdownByProvider[prov])
		}
	}
}

// TestServer_PostRemediateAndApply_SandboxVsDisk tests surgical HCL diff generation, sandbox in-memory apply,
// state reset, and isolated temporary workspace disk writes.
func TestServer_PostRemediateAndApply_SandboxVsDisk(t *testing.T) {
	wsRoot := resolveTestWorkspaceRoot(t)
	srv := newTestServer(t)
	beforeRepoSnapshots := snapshotTestdataRepos(t, wsRoot)

	t.Run("PostRemediate_GeneratesThreeCommentPreservingDiffs", func(t *testing.T) {
		body, _ := json.Marshal(RemediateRequest{
			PolicyPath: "testdata/policies/storage_encryption.rego",
		})
		req := newJSONRequest(http.MethodPost, "/api/remediate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp RemediateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshaling RemediateResponse: %v", err)
		}
		if len(resp.Patches) != 3 {
			t.Fatalf("expected 3 patches, got %d", len(resp.Patches))
		}

		wantKeys := map[string]string{
			"payments-aws": "# Monthly financial reports bucket",
			"data-azure":   "# Legacy toggle - must be remediated to true",
			"ml-gcp":       "# Must enforce uniform bucket-level IAM access",
		}
		for _, p := range resp.Patches {
			expectedComment, ok := wantKeys[p.Key]
			if !ok {
				t.Errorf("unexpected patch key %q", p.Key)
				continue
			}
			if !strings.Contains(p.PatchedHCL, expectedComment) {
				t.Errorf("expected PatchedHCL for %s to preserve comment %q, got:\n%s", p.Key, expectedComment, p.PatchedHCL)
			}
			if !strings.Contains(p.UnifiedDiff, "@@ ") {
				t.Errorf("expected UnifiedDiff for %s to contain hunk header, got:\n%s", p.Key, p.UnifiedDiff)
			}
			delete(wantKeys, p.Key)
		}
		if len(wantKeys) != 0 {
			t.Errorf("missing expected patch keys: %v", wantKeys)
		}
	})

	t.Run("PostApply_SandboxMode_TransitionsToEnforceReadyAndResetRestoresWithoutDiskMutation", func(t *testing.T) {
		applyBody, _ := json.Marshal(ApplyRequest{
			Write: false,
		})
		req := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader(applyBody))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for sandbox apply, got %d: %s", rec.Code, rec.Body.String())
		}

		var applyResp ApplyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &applyResp); err != nil {
			t.Fatalf("unmarshaling ApplyResponse: %v", err)
		}
		if applyResp.State != StateEnforceReady {
			t.Errorf("expected state %q after sandbox apply, got %q", StateEnforceReady, applyResp.State)
		}
		if !applyResp.Applied {
			t.Error("expected Applied == true")
		}
		if applyResp.WrittenToDisk {
			t.Error("expected WrittenToDisk == false in sandbox mode")
		}
		if applyResp.BlockedPlansCount != 0 || applyResp.TotalViolations != 0 {
			t.Errorf("expected 0 blocked plans and 0 violations after apply, got blocked=%d violations=%d",
				applyResp.BlockedPlansCount, applyResp.TotalViolations)
		}
		if applyResp.EmptyWorkspace {
			t.Error("expected EmptyWorkspace == false after apply")
		}
		if applyResp.CustomUploaded {
			t.Error("expected CustomUploaded == false for default workspace")
		}
		if applyResp.ActivePolicy != "testdata/policies/storage_encryption.rego" {
			t.Errorf("expected ActivePolicy %q, got %q", "testdata/policies/storage_encryption.rego", applyResp.ActivePolicy)
		}
		if applyResp.ActivePolicyName != "storage_encryption.rego" {
			t.Errorf("expected ActivePolicyName %q, got %q", "storage_encryption.rego", applyResp.ActivePolicyName)
		}
		if applyResp.CorpusDir != "testdata/plans" {
			t.Errorf("expected CorpusDir %q, got %q", "testdata/plans", applyResp.CorpusDir)
		}
		if applyResp.SchemaPath != "testdata/schemas/multicloud_schema.json" {
			t.Errorf("expected SchemaPath %q, got %q", "testdata/schemas/multicloud_schema.json", applyResp.SchemaPath)
		}
		if applyResp.ReposDir != "testdata/repos" {
			t.Errorf("expected ReposDir %q, got %q", "testdata/repos", applyResp.ReposDir)
		}
		if applyResp.EvalDurationMs < 0 {
			t.Errorf("expected EvalDurationMs >= 0, got %v", applyResp.EvalDurationMs)
		}
		if applyResp.EvalDurationMs != applyResp.EvalMs {
			t.Errorf("expected EvalDurationMs (%v) == EvalMs (%v)", applyResp.EvalDurationMs, applyResp.EvalMs)
		}
		if applyResp.Workers <= 0 {
			t.Errorf("expected Workers > 0, got %d", applyResp.Workers)
		}
		if !strings.Contains(applyResp.RawPolicySource, "package tfsim") || !strings.Contains(applyResp.RawPolicySource, "https_traffic_only_enabled") {
			t.Errorf("expected RawPolicySource to contain default policy source, got %q", applyResp.RawPolicySource)
		}

		// Subsequent POST /api/backtest must report 0 impacted repos (Enforce-Ready).
		btReq := newJSONRequest(http.MethodPost, "/api/backtest", bytes.NewReader([]byte(`{}`)))
		btRec := httptest.NewRecorder()
		srv.ServeHTTP(btRec, btReq)
		if btRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK on post-apply backtest, got %d", btRec.Code)
		}
		var btResp BacktestResponse
		if err := json.Unmarshal(btRec.Body.Bytes(), &btResp); err != nil {
			t.Fatalf("unmarshaling BacktestResponse: %v", err)
		}
		if btResp.State != StateEnforceReady || btResp.ImpactedReposCount != 0 || btResp.TotalViolations != 0 {
			t.Errorf("expected post-apply backtest to report enforce-ready with 0 impacted repos, got state=%q impacted=%d violations=%d",
				btResp.State, btResp.ImpactedReposCount, btResp.TotalViolations)
		}

		// Reset restores initial violations-detected state (3/3 impacted repos).
		resetBody, _ := json.Marshal(ApplyRequest{Reset: true})
		resetReq := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader(resetBody))
		resetRec := httptest.NewRecorder()
		srv.ServeHTTP(resetRec, resetReq)
		if resetRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK on reset, got %d", resetRec.Code)
		}
		var resetResp ApplyResponse
		if err := json.Unmarshal(resetRec.Body.Bytes(), &resetResp); err != nil {
			t.Fatalf("unmarshaling reset ApplyResponse: %v", err)
		}
		if resetResp.State != StateViolationsDetected || resetResp.BlockedPlansCount != 3 || resetResp.TotalViolations != 3 {
			t.Errorf("expected reset state %q with 3 blocked plans, got state=%q blocked=%d violations=%d",
				StateViolationsDetected, resetResp.State, resetResp.BlockedPlansCount, resetResp.TotalViolations)
		}
		if resetResp.EmptyWorkspace {
			t.Error("expected EmptyWorkspace == false after reset")
		}
		if resetResp.CustomUploaded {
			t.Error("expected CustomUploaded == false after reset")
		}
		if resetResp.ActivePolicy != "testdata/policies/storage_encryption.rego" {
			t.Errorf("expected reset ActivePolicy %q, got %q", "testdata/policies/storage_encryption.rego", resetResp.ActivePolicy)
		}
		if resetResp.ActivePolicyName != "storage_encryption.rego" {
			t.Errorf("expected reset ActivePolicyName %q, got %q", "storage_encryption.rego", resetResp.ActivePolicyName)
		}
		if resetResp.CorpusDir != "testdata/plans" {
			t.Errorf("expected reset CorpusDir %q, got %q", "testdata/plans", resetResp.CorpusDir)
		}
		if resetResp.SchemaPath != "testdata/schemas/multicloud_schema.json" {
			t.Errorf("expected reset SchemaPath %q, got %q", "testdata/schemas/multicloud_schema.json", resetResp.SchemaPath)
		}
		if resetResp.ReposDir != "testdata/repos" {
			t.Errorf("expected reset ReposDir %q, got %q", "testdata/repos", resetResp.ReposDir)
		}
		if resetResp.EvalDurationMs < 0 {
			t.Errorf("expected reset EvalDurationMs >= 0, got %v", resetResp.EvalDurationMs)
		}
		if resetResp.Workers <= 0 {
			t.Errorf("expected reset Workers > 0, got %d", resetResp.Workers)
		}
		if !strings.Contains(resetResp.RawPolicySource, "package tfsim") || !strings.Contains(resetResp.RawPolicySource, "https_traffic_only_enabled") {
			t.Errorf("expected reset RawPolicySource to contain default policy source, got %q", resetResp.RawPolicySource)
		}

		// Switching from broken_fail_open.rego via POST /api/apply should return the default policy metadata.
		srv.mu.Lock()
		srv.activePolicyRel = "testdata/policies/broken_fail_open.rego"
		srv.mu.Unlock()
		failOpenApplyReq := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader([]byte(`{"write":false}`)))
		failOpenApplyRec := httptest.NewRecorder()
		srv.ServeHTTP(failOpenApplyRec, failOpenApplyReq)
		if failOpenApplyRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK when applying from broken_fail_open.rego, got %d: %s", failOpenApplyRec.Code, failOpenApplyRec.Body.String())
		}
		var switchedResp ApplyResponse
		if err := json.Unmarshal(failOpenApplyRec.Body.Bytes(), &switchedResp); err != nil {
			t.Fatalf("unmarshaling switched ApplyResponse: %v", err)
		}
		if switchedResp.ActivePolicy != "testdata/policies/storage_encryption.rego" || switchedResp.ActivePolicyName != "storage_encryption.rego" {
			t.Errorf("expected apply from broken_fail_open.rego to switch to default policy, got active_policy=%q active_policy_name=%q",
				switchedResp.ActivePolicy, switchedResp.ActivePolicyName)
		}
		if !strings.Contains(switchedResp.RawPolicySource, "package tfsim") || !strings.Contains(switchedResp.RawPolicySource, "https_traffic_only_enabled") {
			t.Errorf("expected switched RawPolicySource to contain default policy source, got %q", switchedResp.RawPolicySource)
		}
		// Reset again so subsequent assertions see clean state.
		cleanResetReq := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader(resetBody))
		cleanResetRec := httptest.NewRecorder()
		srv.ServeHTTP(cleanResetRec, cleanResetReq)
		if cleanResetRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK on cleanup reset, got %d", cleanResetRec.Code)
		}

		// Verify git-tracked testdata/repos/*.tf files on disk are 100% unmodified.
		afterRepoSnapshots := snapshotTestdataRepos(t, wsRoot)
		for path, before := range beforeRepoSnapshots {
			if !bytes.Equal(before, afterRepoSnapshots[path]) {
				t.Errorf("sandbox apply/reset modified git-tracked file %s", path)
			}
		}
	})

	t.Run("PostApply_AllowWriteTrue_WritesPatchedHCLToTempWorkspacePreservingComments", func(t *testing.T) {
		tmpWs := copyWorkspaceToTemp(t)
		writableSrv, err := NewServer(Config{
			Addr:         "127.0.0.1:0",
			WorkspaceDir: tmpWs,
			PolicyPath:   "testdata/policies/storage_encryption.rego",
			SchemaPath:   "testdata/schemas/multicloud_schema.json",
			CorpusDir:    "testdata/plans",
			ReposDir:     "testdata/repos",
			Workers:      2,
			AllowWrite:   true,
		})
		if err != nil {
			t.Fatalf("NewServer with AllowWrite=true failed: %v", err)
		}

		applyBody, _ := json.Marshal(ApplyRequest{
			Write: true,
		})
		req := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader(applyBody))
		rec := httptest.NewRecorder()
		writableSrv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for disk write apply, got %d: %s", rec.Code, rec.Body.String())
		}

		var applyResp ApplyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &applyResp); err != nil {
			t.Fatalf("unmarshaling ApplyResponse: %v", err)
		}
		if !applyResp.WrittenToDisk {
			t.Error("expected WrittenToDisk == true when AllowWrite=true and write=true")
		}

		checks := []struct {
			relPath          string
			wantSnippet      string
			preservedComment string
		}{
			{
				relPath:          filepath.Join("testdata", "repos", "payments-aws", "main.tf"),
				wantSnippet:      `sse_algorithm = "aws:kms"`,
				preservedComment: "# Payments Service - AWS Storage Infrastructure",
			},
			{
				relPath:          filepath.Join("testdata", "repos", "data-azure", "main.tf"),
				wantSnippet:      `https_traffic_only_enabled = true`,
				preservedComment: "# Data Platform - Azure Storage Infrastructure",
			},
			{
				relPath:          filepath.Join("testdata", "repos", "ml-gcp", "main.tf"),
				wantSnippet:      `uniform_bucket_level_access = true`,
				preservedComment: "# Machine Learning Platform - GCP Cloud Storage Infrastructure",
			},
		}

		for _, chk := range checks {
			raw, err := os.ReadFile(filepath.Join(tmpWs, chk.relPath))
			if err != nil {
				t.Fatalf("reading patched %s: %v", chk.relPath, err)
			}
			content := string(raw)
			if !strings.Contains(content, chk.wantSnippet) {
				t.Errorf("expected %s on disk to contain %q, got:\n%s", chk.relPath, chk.wantSnippet, content)
			}
			if !strings.Contains(content, chk.preservedComment) {
				t.Errorf("expected %s on disk to preserve comment %q, got:\n%s", chk.relPath, chk.preservedComment, content)
			}
		}
	})

	t.Run("PostApply_AllowWriteTrue_WriteFalse_DoesNotMutateDisk", func(t *testing.T) {
		tmpWs := copyWorkspaceToTemp(t)
		beforeSnapshots := snapshotTestdataRepos(t, tmpWs)

		writableSrv, err := NewServer(Config{
			Addr:         "127.0.0.1:0",
			WorkspaceDir: tmpWs,
			PolicyPath:   "testdata/policies/storage_encryption.rego",
			SchemaPath:   "testdata/schemas/multicloud_schema.json",
			CorpusDir:    "testdata/plans",
			ReposDir:     "testdata/repos",
			Workers:      2,
			AllowWrite:   true,
		})
		if err != nil {
			t.Fatalf("NewServer with AllowWrite=true failed: %v", err)
		}

		applyBody, _ := json.Marshal(ApplyRequest{
			Write: false,
		})
		req := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader(applyBody))
		rec := httptest.NewRecorder()
		writableSrv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for apply with write=false, got %d: %s", rec.Code, rec.Body.String())
		}

		var applyResp ApplyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &applyResp); err != nil {
			t.Fatalf("unmarshaling ApplyResponse: %v", err)
		}
		if !applyResp.Applied {
			t.Error("expected Applied == true")
		}
		if applyResp.WrittenToDisk {
			t.Error("expected WrittenToDisk == false when AllowWrite=true and write=false")
		}
		if applyResp.State != StateEnforceReady {
			t.Errorf("expected state %q after in-memory apply, got %q", StateEnforceReady, applyResp.State)
		}

		afterSnapshots := snapshotTestdataRepos(t, tmpWs)
		for path, before := range beforeSnapshots {
			if !bytes.Equal(before, afterSnapshots[path]) {
				t.Errorf("POST /api/apply with write=false mutated file on disk: %s", path)
			}
		}
	})

	t.Run("PostRemediate_AllowWriteTrue_WriteFalse_DoesNotMutateDisk", func(t *testing.T) {
		tmpWs := copyWorkspaceToTemp(t)
		beforeSnapshots := snapshotTestdataRepos(t, tmpWs)

		writableSrv, err := NewServer(Config{
			Addr:         "127.0.0.1:0",
			WorkspaceDir: tmpWs,
			PolicyPath:   "testdata/policies/storage_encryption.rego",
			SchemaPath:   "testdata/schemas/multicloud_schema.json",
			CorpusDir:    "testdata/plans",
			ReposDir:     "testdata/repos",
			Workers:      2,
			AllowWrite:   true,
		})
		if err != nil {
			t.Fatalf("NewServer with AllowWrite=true failed: %v", err)
		}

		remBody, _ := json.Marshal(RemediateRequest{
			PolicyPath: "testdata/policies/storage_encryption.rego",
			Apply:      true,
			Write:      false,
		})
		req := newJSONRequest(http.MethodPost, "/api/remediate", bytes.NewReader(remBody))
		rec := httptest.NewRecorder()
		writableSrv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for remediate with apply=true write=false, got %d: %s", rec.Code, rec.Body.String())
		}

		var remResp RemediateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &remResp); err != nil {
			t.Fatalf("unmarshaling RemediateResponse: %v", err)
		}
		if !remResp.Applied {
			t.Error("expected Applied == true")
		}
		if remResp.WrittenToDisk {
			t.Error("expected WrittenToDisk == false when AllowWrite=true and write=false")
		}

		afterSnapshots := snapshotTestdataRepos(t, tmpWs)
		for path, before := range beforeSnapshots {
			if !bytes.Equal(before, afterSnapshots[path]) {
				t.Errorf("POST /api/remediate with apply=true write=false mutated file on disk: %s", path)
			}
		}
	})
}

// TestServer_PassCompliantExcludedFromCorpus verifies that pass_compliant.json is excluded from multi-repo corpus runs.
func TestServer_PassCompliantExcludedFromCorpus(t *testing.T) {
	tmpWs := copyWorkspaceToTemp(t)
	passCompliantPath := filepath.Join(tmpWs, "testdata", "plans", "pass_compliant.json")
	compliantJSON := `{
  "format_version": "1.2",
  "terraform_version": "1.8.0",
  "resource_changes": [
    {
      "address": "azurerm_storage_account.extra_compliant",
      "mode": "managed",
      "type": "azurerm_storage_account",
      "name": "extra_compliant",
      "provider_name": "registry.terraform.io/hashicorp/azurerm",
      "change": {
        "actions": ["create"],
        "before": null,
        "after": {
          "name": "extracompliant",
          "https_traffic_only_enabled": true
        }
      }
    }
  ]
}`
	if err := os.WriteFile(passCompliantPath, []byte(compliantJSON), 0o600); err != nil {
		t.Fatalf("writing pass_compliant.json: %v", err)
	}

	srv, err := NewServer(Config{
		WorkspaceDir: tmpWs,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	var resp WorkspaceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshaling WorkspaceResponse: %v", err)
	}
	if resp.Backtest.TotalReposAnalyzed != 3 || resp.Backtest.TotalResources != 6 {
		t.Errorf("expected pass_compliant.json to be excluded (TotalReposAnalyzed=3, TotalResources=6), got repos=%d resources=%d",
			resp.Backtest.TotalReposAnalyzed, resp.Backtest.TotalResources)
	}
}

// TestServer_StateReset_FromEnforceReadyToViolationsDetected tests state transitions via POST /api/workspace/configure and backtest reset.
func TestServer_StateReset_FromEnforceReadyToViolationsDetected(t *testing.T) {
	srv := newTestServer(t)

	// Transition to enforce-ready via POST /api/workspace/configure.
	readyBody, _ := json.Marshal(WorkspaceConfigureRequest{State: StateEnforceReady})
	reqReady := newJSONRequest(http.MethodPost, "/api/workspace/configure", bytes.NewReader(readyBody))
	recReady := httptest.NewRecorder()
	srv.ServeHTTP(recReady, reqReady)
	if recReady.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for state=enforce-ready, got %d: %s", recReady.Code, recReady.Body.String())
	}

	// Reset via POST /api/backtest {"reset": true}.
	btReq := newJSONRequest(http.MethodPost, "/api/backtest", bytes.NewReader([]byte(`{"reset": true}`)))
	btRec := httptest.NewRecorder()
	srv.ServeHTTP(btRec, btReq)
	if btRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for backtest reset, got %d", btRec.Code)
	}
	var btResp BacktestResponse
	if err := json.Unmarshal(btRec.Body.Bytes(), &btResp); err != nil {
		t.Fatalf("unmarshaling BacktestResponse: %v", err)
	}
	if btResp.State != StateViolationsDetected || btResp.BlockedPlansCount != 3 {
		t.Errorf("expected reset backtest to return %q with 3 blocked plans, got state=%q blocked=%d",
			StateViolationsDetected, btResp.State, btResp.BlockedPlansCount)
	}

	// Invalid state in POST /api/workspace/configure returns 400 Bad Request.
	badBody, _ := json.Marshal(WorkspaceConfigureRequest{State: "unknown-state"})
	reqBad := newJSONRequest(http.MethodPost, "/api/workspace/configure", bytes.NewReader(badBody))
	recBad := httptest.NewRecorder()
	srv.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request for unsupported state, got %d", recBad.Code)
	}
}

// TestServer_Security_PathTraversalBlocked verifies strict workspace path containment across all endpoints.
func TestServer_Security_PathTraversalBlocked(t *testing.T) {
	srv := newTestServer(t)
	outsideAbs := t.TempDir()

	traversalCases := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{
			name:   "PostWorkspaceConfigure_ParentTraversal",
			method: http.MethodPost,
			path:   "/api/workspace/configure",
			body:   WorkspaceConfigureRequest{State: StateViolationsDetected, PolicyPath: "../../go.mod"},
		},
		{
			name:   "PostVerify_ParentGoMod",
			method: http.MethodPost,
			path:   "/api/verify",
			body:   VerifyRequest{PolicyPath: "../../go.mod"},
		},
		{
			name:   "PostVerify_ParentDesignMd",
			method: http.MethodPost,
			path:   "/api/verify",
			body:   VerifyRequest{PolicyPath: "../DESIGN.md"},
		},
		{
			name:   "PostVerify_SchemaTraversal",
			method: http.MethodPost,
			path:   "/api/verify",
			body:   VerifyRequest{SchemaPath: "../../etc/passwd"},
		},
		{
			name:   "PostVerify_AbsolutePathOutsideWorkspace",
			method: http.MethodPost,
			path:   "/api/verify",
			body:   VerifyRequest{PolicyPath: filepath.Join(outsideAbs, "evil.rego")},
		},
		{
			name:   "PostBacktest_CorpusTraversal",
			method: http.MethodPost,
			path:   "/api/backtest",
			body:   BacktestRequest{CorpusDir: "../.."},
		},
		{
			name:   "PostBacktest_PolicyTraversal",
			method: http.MethodPost,
			path:   "/api/backtest",
			body:   BacktestRequest{PolicyPath: "../DESIGN.md"},
		},
		{
			name:   "PostRemediate_ReposTraversal",
			method: http.MethodPost,
			path:   "/api/remediate",
			body:   RemediateRequest{ReposDir: "../../outside"},
		},
		{
			name:   "PostRemediate_PolicyAbsoluteOutside",
			method: http.MethodPost,
			path:   "/api/remediate",
			body:   RemediateRequest{PolicyPath: filepath.Join(outsideAbs, "evil.rego")},
		},
		{
			name:   "PostApply_ReposTraversal",
			method: http.MethodPost,
			path:   "/api/apply",
			body:   ApplyRequest{ReposDir: "../DESIGN.md"},
		},
		{
			name:   "PostApply_PolicyAbsoluteOutside",
			method: http.MethodPost,
			path:   "/api/apply",
			body:   ApplyRequest{PolicyPath: filepath.Join(outsideAbs, "evil.rego")},
		},
	}

	for _, tc := range traversalCases {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.body != nil {
				raw, _ := json.Marshal(tc.body)
				bodyReader = bytes.NewReader(raw)
			}
			req := httptest.NewRequest(tc.method, "http://127.0.0.1"+tc.path, bodyReader)
			if tc.body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest && rec.Code != http.StatusForbidden {
				t.Fatalf("expected 400 Bad Request or 403 Forbidden for %s, got %d: %s", tc.name, rec.Code, rec.Body.String())
			}

			var errPayload map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &errPayload); err != nil {
				t.Fatalf("expected JSON error body, got %v: %s", err, rec.Body.String())
			}
			if errPayload["code"] != "path_outside_workspace" && !strings.Contains(errPayload["error"], "outside configured workspace") {
				t.Errorf("expected path_outside_workspace error, got %+v", errPayload)
			}
		})
	}
}

// TestServer_Security_WrongMethodAndForbiddenWrite verifies 405 Method Not Allowed and 403 Forbidden when AllowWrite=false.
func TestServer_Security_WrongMethodAndForbiddenWrite(t *testing.T) {
	srv := newTestServer(t)

	methodCases := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/workspace"},
		{http.MethodGet, "/api/verify"},
		{http.MethodGet, "/api/backtest"},
		{http.MethodGet, "/api/remediate"},
		{http.MethodGet, "/api/apply"},
		{http.MethodDelete, "/api/apply"},
	}

	for _, mc := range methodCases {
		t.Run(mc.method+"_"+mc.path, func(t *testing.T) {
			req := httptest.NewRequest(mc.method, "http://127.0.0.1"+mc.path, nil)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)

			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("expected 405 Method Not Allowed for %s %s, got %d", mc.method, mc.path, rec.Code)
			}
		})
	}

	t.Run("PostApply_WriteTrueWhenAllowWriteFalse_Returns403Forbidden", func(t *testing.T) {
		body, _ := json.Marshal(ApplyRequest{
			Write: true,
		})
		req := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden when write=true and AllowWrite=false, got %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("PostRemediate_WriteTrueWhenAllowWriteFalse_Returns403Forbidden", func(t *testing.T) {
		body, _ := json.Marshal(RemediateRequest{
			Write: true,
		})
		req := newJSONRequest(http.MethodPost, "/api/remediate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden when write=true and AllowWrite=false, got %d: %s", rec.Code, rec.Body.String())
		}
	})
}

// TestServer_Security_MaxBytesReaderOversizedBody verifies that >2 MiB POST bodies are rejected with 413 Request Entity Too Large.
func TestServer_Security_MaxBytesReaderOversizedBody(t *testing.T) {
	srv := newTestServer(t)
	oversized := `{"policy_content":"` + strings.Repeat("a", MaxRequestBodyBytes+1024) + `"}`

	for _, endpoint := range []string{"/api/verify", "/api/backtest", "/api/remediate", "/api/apply"} {
		t.Run("Oversized_"+endpoint, func(t *testing.T) {
			req := newJSONRequest(http.MethodPost, endpoint, strings.NewReader(oversized))
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)

			if rec.Code != http.StatusRequestEntityTooLarge && rec.Code != http.StatusBadRequest {
				t.Errorf("expected 413 Request Entity Too Large or 400 Bad Request for %s, got %d", endpoint, rec.Code)
			}
		})
	}
}

// TestServer_InvalidJSONAndMissingFiles verifies error handling for malformed JSON and missing files inside the workspace.
func TestServer_InvalidJSONAndMissingFiles(t *testing.T) {
	srv := newTestServer(t)

	t.Run("MalformedJSON_Returns400", func(t *testing.T) {
		req := newJSONRequest(http.MethodPost, "/api/verify", strings.NewReader(`{"policy_path": `))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 Bad Request for malformed JSON, got %d", rec.Code)
		}
	})

	t.Run("MissingPolicyFileInsideWorkspace_Returns404Or400", func(t *testing.T) {
		body, _ := json.Marshal(VerifyRequest{
			PolicyPath: "testdata/policies/does_not_exist.rego",
		})
		req := newJSONRequest(http.MethodPost, "/api/verify", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
			t.Errorf("expected 404 Not Found or 400 Bad Request for missing file, got %d", rec.Code)
		}
	})
}

// TestServer_ListenAndServe_EphemeralPortAndGracefulShutdown verifies live TCP binding on 127.0.0.1:0 and context shutdown.
func TestServer_ListenAndServe_EphemeralPortAndGracefulShutdown(t *testing.T) {
	srv := newTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe(ctx)
	}()

	// Wait until srv.Addr() reflects the bound ephemeral port (not ":0").
	var boundAddr string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		addr := srv.Addr()
		if addr != "" && !strings.HasSuffix(addr, ":0") {
			boundAddr = addr
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if boundAddr == "" {
		cancel()
		t.Fatal("server did not bind to an ephemeral port within timeout")
	}

	resp, err := http.Get("http://" + boundAddr + "/api/workspace")
	if err != nil {
		cancel()
		t.Fatalf("GET /api/workspace over live TCP failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("expected 200 OK from live server, got %d", resp.StatusCode)
	}

	cancel()
	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			t.Fatalf("expected nil error on graceful context shutdown, got %v", serveErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not return within 5s after context cancellation")
	}
}

// TestServer_EmptyWorkspaceAndCustomUpload verifies the 0-loaded empty workspace state,
// starting in a fresh directory without testdata/, browser file uploads via POST /api/workspace/upload,
// and workspace path configuration via POST /api/workspace/configure.
func TestServer_EmptyWorkspaceAndCustomUpload(t *testing.T) {
	t.Run("FreshDirectoryWithoutTestdata_DefaultsToEmptyState", func(t *testing.T) {
		emptyDir := t.TempDir()
		srv, err := NewServer(Config{
			WorkspaceDir: emptyDir,
		})
		if err != nil {
			t.Fatalf("NewServer on empty directory failed: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK on empty workspace, got %d: %s", rec.Code, rec.Body.String())
		}

		var ws WorkspaceResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &ws); err != nil {
			t.Fatalf("unmarshaling empty WorkspaceResponse: %v", err)
		}
		if !ws.EmptyWorkspace || ws.State != StateEmpty {
			t.Errorf("expected EmptyWorkspace=true and state=%q, got EmptyWorkspace=%v state=%q", StateEmpty, ws.EmptyWorkspace, ws.State)
		}
		if ws.Backtest == nil || ws.Backtest.TotalReposAnalyzed != 0 || ws.Backtest.TotalViolations != 0 {
			t.Errorf("expected 0 repos and 0 violations in empty workspace, got %+v", ws.Backtest)
		}
		if len(ws.SnapshotRows) != 0 {
			t.Errorf("expected 0 snapshot rows in empty workspace, got %d", len(ws.SnapshotRows))
		}
	})

	t.Run("UploadCustomFiles_EvaluatesAndGeneratesPatches", func(t *testing.T) {
		srv := newTestServer(t)
		defer srv.clearUploadSandbox()

		customPlan := `{
  "format_version": "1.2",
  "terraform_version": "1.6.0",
  "resource_changes": [
    {
      "address": "azurerm_storage_account.custom_upload_acct",
      "mode": "managed",
      "type": "azurerm_storage_account",
      "name": "custom_upload_acct",
      "provider_name": "registry.terraform.io/hashicorp/azurerm",
      "change": {
        "actions": ["create"],
        "before": null,
        "after": {
          "name": "customuploadacct",
          "https_traffic_only_enabled": false
        }
      }
    }
  ]
}`
		customTF := `resource "azurerm_storage_account" "custom_upload_acct" {
  name                       = "customuploadacct"
  https_traffic_only_enabled = false
}
`
		uploadPayload := WorkspaceUploadRequest{
			UseBuiltinSchema: true,
			PlanFiles: []UploadedFile{
				{Name: "my_custom_azure/plan.json", Content: customPlan},
			},
			TFFiles: []UploadedFile{
				{Name: "my_custom_azure/main.tf", Content: customTF},
			},
		}
		body, _ := json.Marshal(uploadPayload)

		req := newJSONRequest(http.MethodPost, "/api/workspace/upload", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK from /api/workspace/upload, got %d: %s", rec.Code, rec.Body.String())
		}

		var ws WorkspaceResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &ws); err != nil {
			t.Fatalf("unmarshaling uploaded WorkspaceResponse: %v", err)
		}
		if !ws.CustomUploaded || ws.EmptyWorkspace {
			t.Errorf("expected CustomUploaded=true and EmptyWorkspace=false, got CustomUploaded=%v EmptyWorkspace=%v", ws.CustomUploaded, ws.EmptyWorkspace)
		}
		if ws.Backtest == nil || ws.Backtest.TotalReposAnalyzed != 1 || ws.Backtest.TotalViolations != 1 {
			t.Fatalf("expected 1 repo analyzed and 1 violation for custom upload, got %+v", ws.Backtest)
		}
		if len(ws.SnapshotRows) != 1 || ws.SnapshotRows[0].RepoName != "my_custom_azure" {
			t.Errorf("expected SnapshotRows[0].RepoName='my_custom_azure', got %+v", ws.SnapshotRows)
		}
		if len(ws.Patches) != 1 || ws.Patches[0].ResourceAddress != "azurerm_storage_account.custom_upload_acct" {
			t.Errorf("expected 1 surgical HCL patch for azurerm_storage_account.custom_upload_acct, got %+v", ws.Patches)
		}

		// Switching to state=empty via POST /api/workspace/configure should clear the workspace to 0 / 0
		emptyBody, _ := json.Marshal(WorkspaceConfigureRequest{State: StateEmpty})
		emptyReq := newJSONRequest(http.MethodPost, "/api/workspace/configure", bytes.NewReader(emptyBody))
		emptyRec := httptest.NewRecorder()
		srv.ServeHTTP(emptyRec, emptyReq)
		if emptyRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for state=empty, got %d: %s", emptyRec.Code, emptyRec.Body.String())
		}
		var emptyWS WorkspaceResponse
		_ = json.Unmarshal(emptyRec.Body.Bytes(), &emptyWS)
		if !emptyWS.EmptyWorkspace || emptyWS.Backtest.TotalReposAnalyzed != 0 {
			t.Errorf("expected state=empty to reset repos to 0, got %+v", emptyWS.Backtest)
		}
	})

	t.Run("GetWorkspaceReadOnly_ProtectsUploadSandboxFromCrossOriginGET", func(t *testing.T) {
		emptyDir := t.TempDir()
		srv, err := NewServer(Config{WorkspaceDir: emptyDir})
		if err != nil {
			t.Fatalf("NewServer(emptyDir) failed: %v", err)
		}

		customPlan := `{
  "format_version": "1.2",
  "planned_values": { "root_module": { "resources": [] } },
  "resource_changes": [
    {
      "address": "azurerm_storage_account.sandbox_acct",
      "type": "azurerm_storage_account",
      "name": "sandbox_acct",
      "change": {
        "actions": ["create"],
        "after": {
          "name": "sandboxacct",
          "https_traffic_only_enabled": false
        }
      }
    }
  ]
}`
		uploadPayload := WorkspaceUploadRequest{
			UseBuiltinSchema: true,
			PlanFiles: []UploadedFile{
				{Name: "sandbox_azure/plan.json", Content: customPlan},
			},
		}
		body, _ := json.Marshal(uploadPayload)
		uploadReq := newJSONRequest(http.MethodPost, "/api/workspace/upload", bytes.NewReader(body))
		uploadReq.Header.Set("Origin", "http://127.0.0.1:8080")
		uploadRec := httptest.NewRecorder()
		srv.ServeHTTP(uploadRec, uploadReq)
		if uploadRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK from /api/workspace/upload, got %d: %s", uploadRec.Code, uploadRec.Body.String())
		}

		srv.mu.RLock()
		sandboxDir := srv.uploadDirAbs
		srv.mu.RUnlock()
		if sandboxDir == "" {
			t.Fatalf("expected active upload sandbox directory to be set")
		}
		t.Cleanup(func() { _ = os.RemoveAll(sandboxDir) })

		// 1. Cross-origin GET /api/workspace?state=empty must be rejected with no side effects.
		getStateReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace?state=empty", nil)
		getStateReq.Header.Set("Origin", "https://untrusted.example")
		getStateRec := httptest.NewRecorder()
		srv.ServeHTTP(getStateRec, getStateReq)
		if getStateRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request for GET /api/workspace?state=empty, got %d: %s", getStateRec.Code, getStateRec.Body.String())
		}

		// 2. Cross-origin GET /api/workspace?policy=... must also be rejected with no side effects.
		getPolicyReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace?policy=../../go.mod", nil)
		getPolicyReq.Header.Set("Origin", "https://untrusted.example")
		getPolicyRec := httptest.NewRecorder()
		srv.ServeHTTP(getPolicyRec, getPolicyReq)
		if getPolicyRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request for GET /api/workspace?policy=..., got %d: %s", getPolicyRec.Code, getPolicyRec.Body.String())
		}

		// 3. Cross-origin POST /api/workspace/configure must be blocked with 403 Forbidden.
		emptyBody, _ := json.Marshal(WorkspaceConfigureRequest{State: StateEmpty})
		crossPostReq := newJSONRequest(http.MethodPost, "/api/workspace/configure", bytes.NewReader(emptyBody))
		crossPostReq.Header.Set("Origin", "https://untrusted.example")
		crossPostRec := httptest.NewRecorder()
		srv.ServeHTTP(crossPostRec, crossPostReq)
		if crossPostRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for cross-origin POST /api/workspace/configure, got %d: %s", crossPostRec.Code, crossPostRec.Body.String())
		}

		// 4. Verify the upload sandbox directory still exists on disk and GET /api/workspace still reports the uploaded state.
		if _, err := os.Stat(sandboxDir); err != nil {
			t.Fatalf("expected upload sandbox directory %q to still exist on disk, got stat error: %v", sandboxDir, err)
		}
		checkReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
		checkRec := httptest.NewRecorder()
		srv.ServeHTTP(checkRec, checkReq)
		if checkRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK from read-only GET /api/workspace, got %d: %s", checkRec.Code, checkRec.Body.String())
		}
		var checkWS WorkspaceResponse
		if err := json.Unmarshal(checkRec.Body.Bytes(), &checkWS); err != nil {
			t.Fatalf("unmarshaling WorkspaceResponse: %v", err)
		}
		if !checkWS.CustomUploaded || checkWS.EmptyWorkspace || checkWS.State == StateEmpty {
			t.Fatalf("expected uploaded workspace state to remain intact, got state=%q customUploaded=%v empty=%v",
				checkWS.State, checkWS.CustomUploaded, checkWS.EmptyWorkspace)
		}

		// 5. Same-origin POST /api/workspace/configure with state=empty succeeds and clears the sandbox.
		validPostReq := newJSONRequest(http.MethodPost, "/api/workspace/configure", bytes.NewReader(emptyBody))
		validPostReq.Header.Set("Origin", "http://127.0.0.1:8080")
		validPostRec := httptest.NewRecorder()
		srv.ServeHTTP(validPostRec, validPostReq)
		if validPostRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for loopback POST /api/workspace/configure, got %d: %s", validPostRec.Code, validPostRec.Body.String())
		}
		var clearedWS WorkspaceResponse
		if err := json.Unmarshal(validPostRec.Body.Bytes(), &clearedWS); err != nil {
			t.Fatalf("unmarshaling cleared WorkspaceResponse: %v", err)
		}
		if !clearedWS.EmptyWorkspace || clearedWS.State != StateEmpty {
			t.Fatalf("expected state=empty after loopback POST /api/workspace/configure, got state=%q empty=%v",
				clearedWS.State, clearedWS.EmptyWorkspace)
		}
	})

	t.Run("WorkspaceConfigure_ModesAndPathTraversal", func(t *testing.T) {
		srv := newTestServer(t)

		// 1. Configure mode=empty
		emptyBody, _ := json.Marshal(WorkspaceConfigureRequest{Mode: "empty"})
		reqEmpty := newJSONRequest(http.MethodPost, "/api/workspace/configure", bytes.NewReader(emptyBody))
		recEmpty := httptest.NewRecorder()
		srv.ServeHTTP(recEmpty, reqEmpty)
		if recEmpty.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for configure mode=empty, got %d", recEmpty.Code)
		}

		// 2. Configure mode=demo restores the 3-cloud corpus
		demoBody, _ := json.Marshal(WorkspaceConfigureRequest{Mode: "demo"})
		reqDemo := newJSONRequest(http.MethodPost, "/api/workspace/configure", bytes.NewReader(demoBody))
		recDemo := httptest.NewRecorder()
		srv.ServeHTTP(recDemo, reqDemo)
		if recDemo.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for configure mode=demo, got %d", recDemo.Code)
		}
		var demoWS WorkspaceResponse
		_ = json.Unmarshal(recDemo.Body.Bytes(), &demoWS)
		if demoWS.EmptyWorkspace || demoWS.Backtest.TotalReposAnalyzed != 3 {
			t.Errorf("expected mode=demo to restore 3 repos, got %+v", demoWS.Backtest)
		}

		// 3. Reject path traversal in configure
		badBody, _ := json.Marshal(WorkspaceConfigureRequest{
			Mode:       "paths",
			PolicyPath: "../../../etc/passwd",
		})
		reqBad := newJSONRequest(http.MethodPost, "/api/workspace/configure", bytes.NewReader(badBody))
		recBad := httptest.NewRecorder()
		srv.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusBadRequest {
			t.Errorf("expected 400 Bad Request for path traversal in /api/workspace/configure, got %d", recBad.Code)
		}
	})
}

// TestServer_Security_CSRFAndOriginProtection verifies that mutating endpoints enforce Content-Type: application/json
// and reject non-loopback / cross-site Origin headers.
func TestServer_Security_CSRFAndOriginProtection(t *testing.T) {
	srv := newTestServer(t)

	mutatingEndpoints := []string{
		"/api/workspace/upload",
		"/api/workspace/configure",
		"/api/verify",
		"/api/backtest",
		"/api/remediate",
		"/api/apply",
	}

	dummyJSON := []byte(`{"policy_path":"testdata/policies/storage_encryption.rego"}`)

	t.Run("MissingContentType_Returns415", func(t *testing.T) {
		for _, endpoint := range mutatingEndpoints {
			t.Run(endpoint, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+endpoint, bytes.NewReader(dummyJSON))
				// Do not set Content-Type
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)

				if rec.Code != http.StatusUnsupportedMediaType {
					t.Errorf("expected 415 Unsupported Media Type for %s without Content-Type, got %d: %s", endpoint, rec.Code, rec.Body.String())
				}
			})
		}
	})

	t.Run("TextPlainContentType_Returns415", func(t *testing.T) {
		for _, endpoint := range mutatingEndpoints {
			t.Run(endpoint, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+endpoint, bytes.NewReader(dummyJSON))
				req.Header.Set("Content-Type", "text/plain")
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)

				if rec.Code != http.StatusUnsupportedMediaType {
					t.Errorf("expected 415 Unsupported Media Type for %s with text/plain, got %d: %s", endpoint, rec.Code, rec.Body.String())
				}
			})
		}
	})

	t.Run("FormUrlEncodedContentType_Returns415", func(t *testing.T) {
		for _, endpoint := range mutatingEndpoints {
			t.Run(endpoint, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+endpoint, strings.NewReader("foo=bar"))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)

				if rec.Code != http.StatusUnsupportedMediaType {
					t.Errorf("expected 415 Unsupported Media Type for %s with form-urlencoded, got %d: %s", endpoint, rec.Code, rec.Body.String())
				}
			})
		}
	})

	t.Run("CrossSiteOrigin_Returns403", func(t *testing.T) {
		for _, endpoint := range mutatingEndpoints {
			for _, badOrigin := range []string{"http://evil.com", "https://attacker.example.org:8080", "null"} {
				t.Run(endpoint+"_"+badOrigin, func(t *testing.T) {
					req := newJSONRequest(http.MethodPost, endpoint, bytes.NewReader(dummyJSON))
					req.Header.Set("Origin", badOrigin)
					rec := httptest.NewRecorder()
					srv.ServeHTTP(rec, req)

					if rec.Code != http.StatusForbidden {
						t.Errorf("expected 403 Forbidden for %s with Origin %q, got %d: %s", endpoint, badOrigin, rec.Code, rec.Body.String())
					}
				})
			}
		}
	})

	t.Run("ValidLoopbackOrigins_Allowed", func(t *testing.T) {
		for _, goodOrigin := range []string{
			"http://localhost:8080",
			"http://127.0.0.1:8080",
			"http://[::1]:8080",
			"http://127.0.0.1:3000",
		} {
			t.Run(goodOrigin, func(t *testing.T) {
				req := newJSONRequest(http.MethodPost, "/api/verify", bytes.NewReader(dummyJSON))
				req.Header.Set("Origin", goodOrigin)
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK {
					t.Errorf("expected 200 OK for valid loopback Origin %q, got %d: %s", goodOrigin, rec.Code, rec.Body.String())
				}
			})
		}
	})
}

// TestServer_RemediateDiagnosticsInWorkspaceAndRemediateAPI verifies skipped diagnostics in /api/workspace and /api/remediate.
func TestServer_RemediateDiagnosticsInWorkspaceAndRemediateAPI(t *testing.T) {
	srcRoot := resolveTestWorkspaceRoot(t)
	wsRoot := t.TempDir()

	for _, dir := range []string{
		filepath.Join(wsRoot, "policies"),
		filepath.Join(wsRoot, "schemas"),
		filepath.Join(wsRoot, "plans"),
		filepath.Join(wsRoot, "repos", "demo"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	ebsPolicy, err := os.ReadFile(filepath.Join(srcRoot, "policies", "aws", "ebs.rego"))
	if err != nil {
		t.Fatalf("read ebs.rego: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsRoot, "policies", "ebs.rego"), ebsPolicy, 0o600); err != nil {
		t.Fatalf("write ebs.rego: %v", err)
	}

	schemaBytes, err := os.ReadFile(filepath.Join(srcRoot, "testdata", "schemas", "starter_pack_schema.json"))
	if err != nil {
		t.Fatalf("read starter_pack_schema.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsRoot, "schemas", "schema.json"), schemaBytes, 0o600); err != nil {
		t.Fatalf("write schema.json: %v", err)
	}

	mainTF := `variable "enable_ebs" {
  type    = bool
  default = false
}

module "ext_ebs" {
  source = "terraform-aws-modules/ebs/aws"
}

resource "aws_ebs_volume" "local_bad" {
  availability_zone = "us-east-1a"
  size              = 20
  encrypted         = false
}

resource "aws_ebs_volume" "var_driven" {
  availability_zone = "us-east-1a"
  size              = 20
  encrypted         = var.enable_ebs
}
`
	if err := os.WriteFile(filepath.Join(wsRoot, "repos", "demo", "main.tf"), []byte(mainTF), 0o600); err != nil {
		t.Fatalf("write main.tf: %v", err)
	}

	plan := map[string]any{
		"format_version":    "1.2",
		"terraform_version": "1.9.0",
		"resource_changes": []map[string]any{
			{
				"address": "aws_ebs_volume.local_bad",
				"mode":    "managed",
				"type":    "aws_ebs_volume",
				"name":    "local_bad",
				"change": map[string]any{
					"actions": []string{"create"},
					"after":   map[string]any{"encrypted": false},
				},
			},
			{
				"address": "module.ext_ebs.aws_ebs_volume.this",
				"mode":    "managed",
				"type":    "aws_ebs_volume",
				"name":    "this",
				"change": map[string]any{
					"actions": []string{"create"},
					"after":   map[string]any{"encrypted": false},
				},
			},
			{
				"address": "aws_ebs_volume.var_driven",
				"mode":    "managed",
				"type":    "aws_ebs_volume",
				"name":    "var_driven",
				"change": map[string]any{
					"actions": []string{"create"},
					"after":   map[string]any{"encrypted": false},
				},
			},
		},
	}
	planBytes, _ := json.Marshal(plan)
	if err := os.WriteFile(filepath.Join(wsRoot, "plans", "demo.json"), planBytes, 0o600); err != nil {
		t.Fatalf("write demo.json: %v", err)
	}

	srv, err := NewServer(Config{
		Addr:         "127.0.0.1:0",
		WorkspaceDir: wsRoot,
		PolicyPath:   "policies/ebs.rego",
		SchemaPath:   "schemas/schema.json",
		CorpusDir:    "plans",
		ReposDir:     "repos",
		Workers:      2,
		AllowWrite:   false,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	type diagEnvelope struct {
		Patches []json.RawMessage             `json:"patches"`
		Skipped []model.RemediationDiagnostic `json:"skipped"`
	}

	assertDiagnostics := func(t *testing.T, body []byte) {
		t.Helper()
		var env diagEnvelope
		if err := json.Unmarshal(body, &env); err != nil {
			t.Fatalf("unmarshal response: %v\n%s", err, string(body))
		}
		if len(env.Patches) != 1 {
			t.Fatalf("expected 1 patch, got %d", len(env.Patches))
		}
		if env.Skipped == nil || len(env.Skipped) != 2 {
			t.Fatalf("expected 2 non-nil skipped diagnostics, got %+v", env.Skipped)
		}
		byReason := map[model.RemediationSkipReason]model.RemediationDiagnostic{}
		for _, d := range env.Skipped {
			byReason[d.Reason] = d
		}
		extDiag, ok := byReason[model.SkipReasonExternalModuleSource]
		if !ok {
			t.Fatalf("missing external_module_source diagnostic in %+v", env.Skipped)
		}
		if extDiag.FilePath != "repos/demo/main.tf" {
			t.Errorf("expected workspace-relative FilePath 'repos/demo/main.tf', got %q", extDiag.FilePath)
		}
		varDiag, ok := byReason[model.SkipReasonUnsupportedExpression]
		if !ok {
			t.Fatalf("missing unsupported_expression diagnostic in %+v", env.Skipped)
		}
		if varDiag.FilePath != "repos/demo/main.tf" {
			t.Errorf("expected workspace-relative FilePath 'repos/demo/main.tf', got %q", varDiag.FilePath)
		}
	}

	t.Run("GET_Workspace", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/workspace status = %d: %s", rec.Code, rec.Body.String())
		}
		assertDiagnostics(t, rec.Body.Bytes())
	})

	t.Run("POST_Remediate", func(t *testing.T) {
		req := newJSONRequest(http.MethodPost, "/api/remediate", bytes.NewReader([]byte(`{}`)))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/remediate status = %d: %s", rec.Code, rec.Body.String())
		}
		assertDiagnostics(t, rec.Body.Bytes())
	})

	t.Run("POST_Remediate_FilteredByAddress", func(t *testing.T) {
		req := newJSONRequest(http.MethodPost, "/api/remediate", bytes.NewReader([]byte(`{"resource_address":"aws_ebs_volume.var_driven"}`)))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/remediate filtered status = %d: %s", rec.Code, rec.Body.String())
		}
		var env diagEnvelope
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("unmarshal filtered response: %v", err)
		}
		if len(env.Patches) != 0 {
			t.Errorf("expected 0 patches for var_driven filter, got %d", len(env.Patches))
		}
		if len(env.Skipped) != 1 || env.Skipped[0].Reason != model.SkipReasonUnsupportedExpression {
			t.Errorf("expected 1 unsupported_expression diagnostic, got %+v", env.Skipped)
		}
	})
}

// TestServer_Security_RestrictPolicyReadsToBoundedRego verifies that all HTTP policy entry points
// reject non-.rego files, directories, escaping/non-.rego symlinks, and oversized .rego files
// with HTTP 400 without leaking file contents, while allowing valid .rego and .REGO files.
func TestServer_Security_RestrictPolicyReadsToBoundedRego(t *testing.T) {
	wsDir := copyWorkspaceToTemp(t)

	const canaryMarker = "TF_SIM_SECRET_CANARY_DO_NOT_LEAK_9f1c8495"

	nonRegoFiles := map[string]string{
		"canary.env":       "API_KEY=" + canaryMarker + "\n",
		"terraform.tfvars": "db_password = \"" + canaryMarker + "\"\n",
		".git/config":      "[core]\n\trepositoryformatversion = 0\n\t# " + canaryMarker + "\n",
	}
	for rel, content := range nonRegoFiles {
		abs := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatalf("mkdir for %s: %v", rel, err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	// Create a directory with a .rego suffix to ensure directories are rejected.
	if err := os.MkdirAll(filepath.Join(wsDir, "dir.rego"), 0o755); err != nil {
		t.Fatalf("mkdir dir.rego: %v", err)
	}

	// Create an uppercase .REGO valid policy file.
	validPolicyBytes, err := os.ReadFile(filepath.Join(wsDir, "testdata", "policies", "storage_encryption.rego"))
	if err != nil {
		t.Fatalf("read baseline policy: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "testdata", "policies", "UPPER_POLICY.REGO"), validPolicyBytes, 0o600); err != nil {
		t.Fatalf("write UPPER_POLICY.REGO: %v", err)
	}

	// Create an oversized .rego file (> MaxPolicyFileBytes) with a unique canary prefix.
	const oversizedMarker = "TF_SIM_OVERSIZED_CANARY_MARKER_7b2e"
	oversizedContent := []byte("# " + oversizedMarker + "\n" + strings.Repeat("a", MaxPolicyFileBytes+1024))
	if err := os.WriteFile(filepath.Join(wsDir, "testdata", "policies", "oversized.rego"), oversizedContent, 0o600); err != nil {
		t.Fatalf("write oversized.rego: %v", err)
	}

	// Create symlinks where supported: one pointing to canary.env inside workspace, one escaping workspace.
	outsideDir := t.TempDir()
	outsidePolicy := filepath.Join(outsideDir, "outside.rego")
	if err := os.WriteFile(outsidePolicy, []byte("# "+canaryMarker+"\npackage terraform.security\n"), 0o600); err != nil {
		t.Fatalf("write outside.rego: %v", err)
	}
	symlinkToEnvPath := filepath.Join(wsDir, "testdata", "policies", "link_to_env.rego")
	symlinkEscapePath := filepath.Join(wsDir, "testdata", "policies", "escape.rego")
	symlinksCreated := os.Symlink(filepath.Join(wsDir, "canary.env"), symlinkToEnvPath) == nil &&
		os.Symlink(outsidePolicy, symlinkEscapePath) == nil

	newIsolatedServer := func(t *testing.T) *Server {
		t.Helper()
		srv, err := NewServer(Config{
			Addr:         "127.0.0.1:0",
			WorkspaceDir: wsDir,
			PolicyPath:   "testdata/policies/storage_encryption.rego",
			SchemaPath:   "testdata/schemas/multicloud_schema.json",
			CorpusDir:    "testdata/plans",
			ReposDir:     "testdata/repos",
			Workers:      2,
			AllowWrite:   false,
		})
		if err != nil {
			t.Fatalf("NewServer failed: %v", err)
		}
		return srv
	}

	type endpointCase struct {
		name   string
		method string
		target func(policyPath string) string
		body   func(policyPath string) any
	}
	endpoints := []endpointCase{
		{
			name:   "POST_Verify",
			method: http.MethodPost,
			target: func(string) string { return "/api/verify" },
			body:   func(p string) any { return VerifyRequest{PolicyPath: p} },
		},
		{
			name:   "POST_WorkspaceConfigure_WithState",
			method: http.MethodPost,
			target: func(string) string { return "/api/workspace/configure" },
			body:   func(p string) any { return WorkspaceConfigureRequest{State: StateViolationsDetected, PolicyPath: p} },
		},
		{
			name:   "POST_Backtest",
			method: http.MethodPost,
			target: func(string) string { return "/api/backtest" },
			body:   func(p string) any { return BacktestRequest{PolicyPath: p} },
		},
		{
			name:   "POST_WorkspaceConfigure",
			method: http.MethodPost,
			target: func(string) string { return "/api/workspace/configure" },
			body:   func(p string) any { return WorkspaceConfigureRequest{PolicyPath: p} },
		},
		{
			name:   "POST_Remediate",
			method: http.MethodPost,
			target: func(string) string { return "/api/remediate" },
			body:   func(p string) any { return RemediateRequest{PolicyPath: p} },
		},
		{
			name:   "POST_Apply",
			method: http.MethodPost,
			target: func(string) string { return "/api/apply" },
			body:   func(p string) any { return ApplyRequest{PolicyPath: p} },
		},
	}

	sendReq := func(srv *Server, ep endpointCase, policyPath string) *httptest.ResponseRecorder {
		var bodyReader io.Reader
		if ep.body != nil {
			raw, _ := json.Marshal(ep.body(policyPath))
			bodyReader = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(ep.method, "http://127.0.0.1"+ep.target(policyPath), bodyReader)
		if ep.body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	t.Run("RejectsNonRegoFilesAcrossAllEndpoints", func(t *testing.T) {
		badPaths := []string{"canary.env", "terraform.tfvars", ".git/config", "dir.rego"}
		if symlinksCreated {
			badPaths = append(badPaths,
				"testdata/policies/link_to_env.rego",
				"testdata/policies/escape.rego",
			)
		}
		for _, badPath := range badPaths {
			for _, ep := range endpoints {
				t.Run(ep.name+"_"+badPath, func(t *testing.T) {
					srv := newIsolatedServer(t)
					rec := sendReq(srv, ep, badPath)
					if rec.Code != http.StatusBadRequest {
						t.Fatalf("expected 400 Bad Request for %s with %q, got %d: %s", ep.name, badPath, rec.Code, rec.Body.String())
					}
					if strings.Contains(rec.Body.String(), canaryMarker) {
						t.Fatalf("response leaked canary marker for %s with %q: %s", ep.name, badPath, rec.Body.String())
					}
				})
			}
		}
	})

	t.Run("RejectsOversizedRegoFilesAcrossEndpoints", func(t *testing.T) {
		oversizedEndpoints := endpoints[:4] // verify, workspace/configure (state), backtest, workspace/configure
		for _, ep := range oversizedEndpoints {
			t.Run(ep.name, func(t *testing.T) {
				srv := newIsolatedServer(t)
				rec := sendReq(srv, ep, "testdata/policies/oversized.rego")
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("expected 400 Bad Request for oversized.rego on %s, got %d: %s", ep.name, rec.Code, rec.Body.String())
				}
				body := rec.Body.String()
				if strings.Contains(body, oversizedMarker) {
					t.Fatalf("response leaked oversized file content on %s", ep.name)
				}
				if !strings.Contains(body, "maximum allowed size") {
					t.Errorf("expected size limit error message on %s, got %s", ep.name, body)
				}
			})
		}
	})

	t.Run("AllowsValidRegoAndUppercaseRegoFiles", func(t *testing.T) {
		validPaths := []string{
			"testdata/policies/storage_encryption.rego",
			"testdata/policies/UPPER_POLICY.REGO",
		}
		for _, vp := range validPaths {
			for _, ep := range endpoints[:4] {
				t.Run(ep.name+"_"+filepath.Base(vp), func(t *testing.T) {
					srv := newIsolatedServer(t)
					rec := sendReq(srv, ep, vp)
					if rec.Code != http.StatusOK {
						t.Fatalf("expected 200 OK for valid policy %q on %s, got %d: %s", vp, ep.name, rec.Code, rec.Body.String())
					}
				})
			}
		}
	})

	t.Run("ReadPolicyFileUnderRoot_ExactBoundaryCap", func(t *testing.T) {
		exactPath := filepath.Join(wsDir, "testdata", "policies", "exact_cap.rego")
		exactData := bytes.Repeat([]byte("#"), MaxPolicyFileBytes)
		if err := os.WriteFile(exactPath, exactData, 0o600); err != nil {
			t.Fatalf("write exact_cap.rego: %v", err)
		}
		got, err := readPolicyFileUnderRoot(wsDir, exactPath)
		if err != nil {
			t.Fatalf("expected file of exact MaxPolicyFileBytes to succeed, got %v", err)
		}
		if len(got) != MaxPolicyFileBytes {
			t.Fatalf("expected %d bytes, got %d", MaxPolicyFileBytes, len(got))
		}

		overPath := filepath.Join(wsDir, "testdata", "policies", "over_cap.rego")
		overData := bytes.Repeat([]byte("#"), MaxPolicyFileBytes+1)
		if err := os.WriteFile(overPath, overData, 0o600); err != nil {
			t.Fatalf("write over_cap.rego: %v", err)
		}
		if _, err := readPolicyFileUnderRoot(wsDir, overPath); err == nil {
			t.Fatal("expected file of MaxPolicyFileBytes+1 to be rejected, got nil error")
		}
	})
}

// TestServer_Security_HostHeaderValidation verifies DNS rebinding protection via Host header validation
// across GET and POST routes, loopback bindings, explicit bind hosts, wildcard bindings, and AllowedHosts.
func TestServer_Security_HostHeaderValidation(t *testing.T) {
	wsRoot := resolveTestWorkspaceRoot(t)

	newServerWithAddr := func(t *testing.T, addr string, allowedHosts []string) *Server {
		t.Helper()
		srv, err := NewServer(Config{
			Addr:         addr,
			WorkspaceDir: wsRoot,
			PolicyPath:   "testdata/policies/storage_encryption.rego",
			SchemaPath:   "testdata/schemas/multicloud_schema.json",
			CorpusDir:    "testdata/plans",
			ReposDir:     "testdata/repos",
			Workers:      2,
			AllowWrite:   false,
			AllowedHosts: allowedHosts,
		})
		if err != nil {
			t.Fatalf("NewServer(addr=%q) failed: %v", addr, err)
		}
		return srv
	}

	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/", ""},
		{http.MethodGet, "/api/workspace", ""},
		{http.MethodPost, "/api/workspace/upload", `{}`},
		{http.MethodPost, "/api/workspace/configure", `{"mode":"demo"}`},
		{http.MethodPost, "/api/verify", `{"policy_path":"testdata/policies/storage_encryption.rego"}`},
		{http.MethodPost, "/api/backtest", `{}`},
		{http.MethodPost, "/api/remediate", `{}`},
		{http.MethodPost, "/api/apply", `{}`},
	}

	t.Run("RejectsNonLoopbackAndMalformedHosts_AllRoutes", func(t *testing.T) {
		srv := newServerWithAddr(t, "127.0.0.1:8080", nil)

		badHosts := []string{
			"rebind.example:8080",
			"evil.localhost.example:8080",
			"localhost.attacker.example:8080",
			"169.254.169.254:8080",
			"0.0.0.0:8080",
			"[::]:8080",
			"",
			" ",
			"localhost:8080 ",
			" 127.0.0.1:8080",
			"127.0.0.1\t:8080",
			"127.0.0.1:",
			":8080",
			"::1",
			"[::1]:abc",
			"127.0.0.1:99999",
			"127.0.0.1:0",
			"[127.0.0.1]:8080",
			"http://127.0.0.1:8080",
			"127.0.0.1/api/workspace",
			"127.0.0.1:9999",
			"localhost:9090",
			"[::1]:1234",
		}

		for _, route := range routes {
			for _, badHost := range badHosts {
				t.Run(route.method+"_"+route.path+"_"+badHost, func(t *testing.T) {
					var bodyReader io.Reader
					if route.body != "" {
						bodyReader = strings.NewReader(route.body)
					}
					req := httptest.NewRequest(route.method, "http://127.0.0.1:8080"+route.path, bodyReader)
					req.Host = badHost
					if route.method == http.MethodPost {
						req.Header.Set("Content-Type", "application/json")
					}
					rec := httptest.NewRecorder()
					srv.ServeHTTP(rec, req)

					if rec.Code != http.StatusForbidden {
						t.Fatalf("expected 403 Forbidden for %s %s with Host %q, got %d: %s",
							route.method, route.path, badHost, rec.Code, rec.Body.String())
					}
					var errResp map[string]string
					if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
						t.Fatalf("expected JSON error response for Host %q, got %v: %s", badHost, err, rec.Body.String())
					}
					if errResp["error"] == "" {
						t.Errorf("expected non-empty error message for Host %q", badHost)
					}
					bodyStr := rec.Body.String()
					if strings.Contains(bodyStr, "raw_policy_source") || strings.Contains(bodyStr, "original_hcl") {
						t.Errorf("403 response unexpectedly leaked workspace payload for Host %q", badHost)
					}
				})
			}
		}
	})

	t.Run("AllowsValidLoopbackHosts_OnBoundPortAndBareHost", func(t *testing.T) {
		srv := newServerWithAddr(t, "127.0.0.1:8080", nil)

		goodHosts := []string{
			"127.0.0.1:8080",
			"localhost:8080",
			"LOCALHOST:8080",
			"[::1]:8080",
			"127.0.0.2:8080",
			"127.0.0.1",
			"localhost",
			"[::1]",
		}

		for _, goodHost := range goodHosts {
			t.Run("GET_Workspace_"+goodHost, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/workspace", nil)
				req.Host = goodHost
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("expected 200 OK for GET /api/workspace with Host %q, got %d: %s",
						goodHost, rec.Code, rec.Body.String())
				}
			})

			t.Run("GET_Index_"+goodHost, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
				req.Host = goodHost
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("expected 200 OK for GET / with Host %q, got %d: %s",
						goodHost, rec.Code, rec.Body.String())
				}
			})

			t.Run("POST_Verify_"+goodHost, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/verify",
					strings.NewReader(`{"policy_path":"testdata/policies/storage_encryption.rego"}`))
				req.Host = goodHost
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("expected 200 OK for POST /api/verify with Host %q, got %d: %s",
						goodHost, rec.Code, rec.Body.String())
				}
			})
		}
	})

	t.Run("ExplicitNonLoopbackBindAddr_AllowsConfiguredHostAndLoopback", func(t *testing.T) {
		srv := newServerWithAddr(t, "devbox.internal:8080", nil)

		for _, allowed := range []string{"devbox.internal:8080", "DEVBOX.INTERNAL:8080", "devbox.internal", "127.0.0.1:8080", "localhost:8080", "[::1]:8080"} {
			req := httptest.NewRequest(http.MethodGet, "http://devbox.internal:8080/api/workspace", nil)
			req.Host = allowed
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("expected 200 OK for Host %q on explicit bind addr, got %d: %s", allowed, rec.Code, rec.Body.String())
			}
		}

		for _, rejected := range []string{"rebind.example:8080", "sub.devbox.internal:8080", "devbox.internal:9999"} {
			req := httptest.NewRequest(http.MethodGet, "http://devbox.internal:8080/api/workspace", nil)
			req.Host = rejected
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("expected 403 Forbidden for Host %q on explicit bind addr, got %d", rejected, rec.Code)
			}
		}
	})

	t.Run("WildcardBindAddr_StillRestrictsToLoopback", func(t *testing.T) {
		for _, wildcardAddr := range []string{"0.0.0.0:8080", "[::]:8080", ":8080"} {
			srv := newServerWithAddr(t, wildcardAddr, nil)

			for _, allowed := range []string{"localhost:8080", "127.0.0.1:8080", "[::1]:8080"} {
				req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/workspace", nil)
				req.Host = allowed
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("addr=%s: expected 200 OK for loopback Host %q, got %d", wildcardAddr, allowed, rec.Code)
				}
			}

			for _, rejected := range []string{"0.0.0.0:8080", "[::]:8080", "rebind.example:8080"} {
				req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/workspace", nil)
				req.Host = rejected
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Errorf("addr=%s: expected 403 Forbidden for Host %q, got %d", wildcardAddr, rejected, rec.Code)
				}
			}
		}
	})

	t.Run("ExplicitAllowedHostsConfig", func(t *testing.T) {
		srv := newServerWithAddr(t, "127.0.0.1:8080", []string{"proxy.internal", "app.example.com:8443", "*"})

		for _, allowed := range []string{"proxy.internal", "PROXY.INTERNAL:443", "app.example.com:8443", "127.0.0.1:8080"} {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/workspace", nil)
			req.Host = allowed
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("expected 200 OK for AllowedHosts entry %q, got %d: %s", allowed, rec.Code, rec.Body.String())
			}
		}

		for _, rejected := range []string{"app.example.com:9999", "sub.proxy.internal", "rebind.example:8080"} {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/workspace", nil)
			req.Host = rejected
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("expected 403 Forbidden for unlisted Host %q, got %d", rejected, rec.Code)
			}
		}
	})
}

// TestServer_OptInResponseFields_WorkspaceAndVerify verifies opt-in query parameters on /api/workspace
// and matching boolean request fields on POST /api/verify.
func TestServer_OptInResponseFields_WorkspaceAndVerify(t *testing.T) {
	srv := newTestServer(t)

	t.Run("Workspace_OptInQueryParams", func(t *testing.T) {
		req := httptest.NewRequest(
			http.MethodGet,
			"http://127.0.0.1/api/workspace?include_schemas=true&include_policy_lines=true&include_original_hcl=true&include_policy_source=true",
			nil,
		)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp WorkspaceResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshaling WorkspaceResponse: %v", err)
		}
		if len(resp.Schemas) < 3 {
			t.Errorf("expected schemas to be populated when include_schemas=true, got %d", len(resp.Schemas))
		}
		if len(resp.PolicyLines) == 0 {
			t.Errorf("expected policy_lines to be populated when include_policy_lines=true")
		}
		if resp.PolicySource == "" || resp.PolicySource != resp.RawPolicySource {
			t.Errorf("expected policy_source to match raw_policy_source when include_policy_source=true")
		}
		if len(resp.Patches) == 0 {
			t.Fatal("expected non-empty patches")
		}
		for i, p := range resp.Patches {
			if strings.TrimSpace(p.OriginalHCL) == "" {
				t.Errorf("expected patches[%d].original_hcl to be populated when include_original_hcl=true", i)
			}
		}
	})

	t.Run("Verify_DefaultOmissionAndOptInFields", func(t *testing.T) {
		defaultBody, _ := json.Marshal(VerifyRequest{
			PolicyPath: "testdata/policies/storage_encryption.rego",
		})
		req := newJSONRequest(http.MethodPost, "/api/verify", bytes.NewReader(defaultBody))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}

		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
			t.Fatalf("unmarshaling raw verify response: %v", err)
		}
		for _, omittedKey := range []string{"schemas", "policy_lines", "policy_source"} {
			if _, exists := rawMap[omittedKey]; exists {
				t.Errorf("expected default POST /api/verify JSON to omit %q", omittedKey)
			}
		}
		if _, exists := rawMap["raw_policy_source"]; !exists {
			t.Errorf("expected default POST /api/verify JSON to preserve raw_policy_source")
		}

		optInBody, _ := json.Marshal(VerifyRequest{
			PolicyPath:          "testdata/policies/storage_encryption.rego",
			IncludeSchemas:      true,
			IncludePolicyLines:  true,
			IncludePolicySource: true,
		})
		optReq := newJSONRequest(http.MethodPost, "/api/verify", bytes.NewReader(optInBody))
		optRec := httptest.NewRecorder()
		srv.ServeHTTP(optRec, optReq)
		if optRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for opt-in verify, got %d: %s", optRec.Code, optRec.Body.String())
		}

		var optResp VerifyResponse
		if err := json.Unmarshal(optRec.Body.Bytes(), &optResp); err != nil {
			t.Fatalf("unmarshaling opt-in VerifyResponse: %v", err)
		}
		if len(optResp.Schemas) < 3 {
			t.Errorf("expected schemas to be populated when include_schemas=true, got %d", len(optResp.Schemas))
		}
		if len(optResp.PolicyLines) == 0 {
			t.Errorf("expected policy_lines to be populated when include_policy_lines=true")
		}
		if optResp.PolicySource == "" || optResp.PolicySource != optResp.RawPolicySource {
			t.Errorf("expected policy_source to match raw_policy_source when include_policy_source=true")
		}
	})
}

// TestServer_CompactJSONAndGzipCompression verifies compact JSON serialization and Accept-Encoding: gzip middleware.
func TestServer_CompactJSONAndGzipCompression(t *testing.T) {
	srv := newTestServer(t)

	t.Run("CompactJSONWithoutIndentation", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		if rec.Header().Get("Content-Encoding") != "" {
			t.Errorf("expected no Content-Encoding when client does not send Accept-Encoding, got %q", rec.Header().Get("Content-Encoding"))
		}
		if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
			t.Errorf("expected Vary header to contain Accept-Encoding, got %q", rec.Header().Get("Vary"))
		}

		body := strings.TrimSuffix(rec.Body.String(), "\n")
		if strings.Contains(body, "\n") {
			t.Errorf("expected compact single-line JSON without newlines, got multi-line output")
		}
		if strings.Contains(body, "\n  ") {
			t.Errorf("expected compact JSON without two-space indentation")
		}
	})

	t.Run("GzipCompressedJSONPreservesHeadersAndPayload", func(t *testing.T) {
		plainReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
		plainRec := httptest.NewRecorder()
		srv.ServeHTTP(plainRec, plainReq)
		if plainRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for uncompressed request, got %d", plainRec.Code)
		}

		gzReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
		gzReq.Header.Set("Accept-Encoding", "gzip, deflate, br")
		gzRec := httptest.NewRecorder()
		srv.ServeHTTP(gzRec, gzReq)

		if gzRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for gzip request, got %d", gzRec.Code)
		}
		if gzRec.Header().Get("Content-Encoding") != "gzip" {
			t.Errorf("expected Content-Encoding: gzip, got %q", gzRec.Header().Get("Content-Encoding"))
		}
		if !strings.Contains(gzRec.Header().Get("Vary"), "Accept-Encoding") {
			t.Errorf("expected Vary: Accept-Encoding, got %q", gzRec.Header().Get("Vary"))
		}
		if gzRec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("expected X-Content-Type-Options: nosniff, got %q", gzRec.Header().Get("X-Content-Type-Options"))
		}
		if gzRec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("expected X-Frame-Options: DENY, got %q", gzRec.Header().Get("X-Frame-Options"))
		}
		if gzRec.Header().Get("Cache-Control") != "no-store, no-cache, must-revalidate" {
			t.Errorf("expected Cache-Control header intact, got %q", gzRec.Header().Get("Cache-Control"))
		}

		gr, err := gzip.NewReader(bytes.NewReader(gzRec.Body.Bytes()))
		if err != nil {
			t.Fatalf("creating gzip reader: %v", err)
		}
		defer gr.Close()

		decompressed, err := io.ReadAll(gr)
		if err != nil {
			t.Fatalf("decompressing gzip response: %v", err)
		}

		var gzResp WorkspaceResponse
		if err := json.Unmarshal(decompressed, &gzResp); err != nil {
			t.Fatalf("unmarshaling decompressed WorkspaceResponse: %v", err)
		}
		if gzResp.State != StateViolationsDetected {
			t.Errorf("expected state %q, got %q", StateViolationsDetected, gzResp.State)
		}
		if gzRec.Body.Len() >= plainRec.Body.Len() {
			t.Errorf("expected gzipped response (%d bytes) to be smaller than uncompressed response (%d bytes)",
				gzRec.Body.Len(), plainRec.Body.Len())
		}
	})

	t.Run("GzipRejectedWhenQualityZero", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
		req.Header.Set("Accept-Encoding", "gzip;q=0")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		if rec.Header().Get("Content-Encoding") != "" {
			t.Errorf("expected no Content-Encoding when gzip;q=0, got %q", rec.Header().Get("Content-Encoding"))
		}
		var resp WorkspaceResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("expected plain JSON when gzip;q=0: %v", err)
		}
	})

	t.Run("StaticAssetGzipDeletesContentLength", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/app.js", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for GET /app.js, got %d", rec.Code)
		}
		if rec.Header().Get("Content-Encoding") != "gzip" {
			t.Errorf("expected Content-Encoding: gzip for /app.js, got %q", rec.Header().Get("Content-Encoding"))
		}
		if rec.Header().Get("Content-Length") != "" {
			t.Errorf("expected Content-Length to be removed for gzipped static asset, got %q", rec.Header().Get("Content-Length"))
		}
		gr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
		if err != nil {
			t.Fatalf("creating gzip reader for /app.js: %v", err)
		}
		defer gr.Close()
		jsBytes, err := io.ReadAll(gr)
		if err != nil {
			t.Fatalf("reading gzipped /app.js: %v", err)
		}
		if !strings.Contains(string(jsBytes), "/api/workspace") {
			t.Errorf("expected decompressed /app.js to contain /api/workspace")
		}
	})
}

// buildLargeSchemaTestServer creates a Server in a temp workspace whose provider schema includes
// 120 synthetic resource types in addition to the default multi-cloud schemas.
func buildLargeSchemaTestServer(tb testing.TB) *Server {
	tb.Helper()

	srcRoot := ""
	for _, cand := range []string{filepath.Join("..", ".."), "."} {
		abs, err := filepath.Abs(cand)
		if err != nil {
			continue
		}
		if info, statErr := os.Stat(filepath.Join(abs, "testdata", "policies", "storage_encryption.rego")); statErr == nil && !info.IsDir() {
			srcRoot = abs
			break
		}
	}
	if srcRoot == "" {
		tb.Fatal("unable to locate repository workspace root containing testdata/")
	}

	dstRoot := tb.TempDir()
	err := filepath.Walk(filepath.Join(srcRoot, "testdata"), func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dstRoot, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		tb.Fatalf("copying testdata: %v", err)
	}

	schemaPath := filepath.Join(dstRoot, "testdata", "schemas", "multicloud_schema.json")
	rawSchema, err := os.ReadFile(schemaPath)
	if err != nil {
		tb.Fatalf("reading base schema: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawSchema, &doc); err != nil {
		tb.Fatalf("unmarshaling base schema: %v", err)
	}
	providerSchemas := doc["provider_schemas"].(map[string]any)
	awsProvider := providerSchemas["registry.terraform.io/hashicorp/aws"].(map[string]any)
	awsResources := awsProvider["resource_schemas"].(map[string]any)
	for i := range 120 {
		attrs := make(map[string]any, 20)
		for a := range 20 {
			attrs[fmt.Sprintf("attribute_%02d", a)] = map[string]any{
				"type":     "string",
				"optional": true,
				"computed": a%2 == 0,
			}
		}
		awsResources[fmt.Sprintf("aws_synthetic_resource_%03d", i)] = map[string]any{
			"version": 1,
			"block": map[string]any{
				"attributes": attrs,
			},
		}
	}
	augmented, err := json.Marshal(doc)
	if err != nil {
		tb.Fatalf("marshaling augmented schema: %v", err)
	}
	if err := os.WriteFile(schemaPath, augmented, 0o600); err != nil {
		tb.Fatalf("writing augmented schema: %v", err)
	}

	srv, err := NewServer(Config{
		Addr:         "127.0.0.1:0",
		WorkspaceDir: dstRoot,
		PolicyPath:   "testdata/policies/storage_encryption.rego",
		SchemaPath:   "testdata/schemas/multicloud_schema.json",
		CorpusDir:    "testdata/plans",
		ReposDir:     "testdata/repos",
		Workers:      2,
		AllowWrite:   false,
	})
	if err != nil {
		tb.Fatalf("NewServer failed: %v", err)
	}
	return srv
}

// TestServer_PayloadSizeReduction_LargeSchema verifies measurable payload byte reduction from
// omitting heavy fields by default, compact JSON serialization, and gzip compression.
func TestServer_PayloadSizeReduction_LargeSchema(t *testing.T) {
	srv := buildLargeSchemaTestServer(t)

	// Measure opt-in full response (pretty-printed equivalent represents pre-change baseline).
	fullReq := httptest.NewRequest(
		http.MethodGet,
		"http://127.0.0.1/api/workspace?include_schemas=true&include_policy_lines=true&include_original_hcl=true&include_policy_source=true",
		nil,
	)
	fullRec := httptest.NewRecorder()
	srv.ServeHTTP(fullRec, fullReq)
	if fullRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for full opt-in workspace, got %d", fullRec.Code)
	}
	var prettyBuf bytes.Buffer
	if err := json.Indent(&prettyBuf, fullRec.Body.Bytes(), "", "  "); err != nil {
		t.Fatalf("indenting full response for baseline comparison: %v", err)
	}
	baselineBytes := prettyBuf.Len()

	// Measure default compact uncompressed response.
	compactReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
	compactRec := httptest.NewRecorder()
	srv.ServeHTTP(compactRec, compactReq)
	if compactRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for default workspace, got %d", compactRec.Code)
	}
	compactBytes := compactRec.Body.Len()

	// Measure default compact gzipped response.
	gzReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
	gzReq.Header.Set("Accept-Encoding", "gzip")
	gzRec := httptest.NewRecorder()
	srv.ServeHTTP(gzRec, gzReq)
	if gzRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for gzipped default workspace, got %d", gzRec.Code)
	}
	gzipBytes := gzRec.Body.Len()

	t.Logf("Workspace payload size (large schema): baseline_pretty_full=%d B, default_compact=%d B (%.1f%% smaller), default_compact_gzip=%d B (%.1f%% smaller)",
		baselineBytes,
		compactBytes, 100.0*(1.0-float64(compactBytes)/float64(baselineBytes)),
		gzipBytes, 100.0*(1.0-float64(gzipBytes)/float64(baselineBytes)),
	)

	if compactBytes >= baselineBytes/4 {
		t.Errorf("expected default compact payload (%d B) to be less than 25%% of baseline full pretty payload (%d B)", compactBytes, baselineBytes)
	}
	if gzipBytes >= compactBytes {
		t.Errorf("expected gzipped default payload (%d B) to be smaller than uncompressed compact payload (%d B)", gzipBytes, compactBytes)
	}
}

func BenchmarkServer_GetWorkspacePayload(b *testing.B) {
	srv := buildLargeSchemaTestServer(b)

	b.Run("OptInAll_CompactUncompressed", func(b *testing.B) {
		var totalBytes int64
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req := httptest.NewRequest(
				http.MethodGet,
				"http://127.0.0.1/api/workspace?include_schemas=true&include_policy_lines=true&include_original_hcl=true&include_policy_source=true",
				nil,
			)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("unexpected status %d", rec.Code)
			}
			totalBytes += int64(rec.Body.Len())
		}
		b.ReportMetric(float64(totalBytes)/float64(b.N), "B/response")
	})

	b.Run("Default_CompactUncompressed", func(b *testing.B) {
		var totalBytes int64
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("unexpected status %d", rec.Code)
			}
			totalBytes += int64(rec.Body.Len())
		}
		b.ReportMetric(float64(totalBytes)/float64(b.N), "B/response")
	})

	b.Run("Default_CompactGzip", func(b *testing.B) {
		var totalBytes int64
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/workspace", nil)
			req.Header.Set("Accept-Encoding", "gzip")
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("unexpected status %d", rec.Code)
			}
			totalBytes += int64(rec.Body.Len())
		}
		b.ReportMetric(float64(totalBytes)/float64(b.N), "B/response")
	})
}

type countingRunner struct {
	inner backtestRunner

	mu                  sync.Mutex
	loadCalls           int
	backtestCalls       int
	backtestPolicyPaths [][]string
}

func (c *countingRunner) LoadSnapshotsFromDir(ctx context.Context, dir string) ([]*model.PlanSnapshot, error) {
	c.mu.Lock()
	c.loadCalls++
	c.mu.Unlock()
	return c.inner.LoadSnapshotsFromDir(ctx, dir)
}

func (c *countingRunner) RunBacktest(ctx context.Context, policyPaths []string, snapshots []*model.PlanSnapshot) (*model.BlastRadiusReport, error) {
	c.mu.Lock()
	c.backtestCalls++
	copied := append([]string(nil), policyPaths...)
	c.backtestPolicyPaths = append(c.backtestPolicyPaths, copied)
	c.mu.Unlock()
	return c.inner.RunBacktest(ctx, policyPaths, snapshots)
}

func (c *countingRunner) reset() {
	c.mu.Lock()
	c.loadCalls = 0
	c.backtestCalls = 0
	c.backtestPolicyPaths = nil
	c.mu.Unlock()
}

func (c *countingRunner) stats() (loads, backtests int, paths [][]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	copied := make([][]string, len(c.backtestPolicyPaths))
	copy(copied, c.backtestPolicyPaths)
	return c.loadCalls, c.backtestCalls, copied
}

type countingPatcher struct {
	inner remediationPatcher

	mu            sync.Mutex
	generateCalls int
	applyCalls    int
}

func (c *countingPatcher) GenerateRemediationReport(ctx context.Context, repoRoot string, violations []model.PolicyViolation) (*model.RemediationReport, error) {
	c.mu.Lock()
	c.generateCalls++
	c.mu.Unlock()
	return c.inner.GenerateRemediationReport(ctx, repoRoot, violations)
}

func (c *countingPatcher) ApplyPatches(ctx context.Context, repoRoot string, patches []model.RemediationPatch) error {
	c.mu.Lock()
	c.applyCalls++
	c.mu.Unlock()
	return c.inner.ApplyPatches(ctx, repoRoot, patches)
}

func (c *countingPatcher) reset() {
	c.mu.Lock()
	c.generateCalls = 0
	c.applyCalls = 0
	c.mu.Unlock()
}

func (c *countingPatcher) stats() (generates, applies int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generateCalls, c.applyCalls
}

func attachTestCounters(srv *Server) (*countingRunner, *countingPatcher) {
	cr := &countingRunner{inner: srv.runner}
	cp := &countingPatcher{inner: srv.patcher}
	srv.runner = cr
	srv.patcher = cp
	return cr, cp
}

// TestServer_PostBacktest_LivePolicySkipsWorkspaceBuild verifies Requirement 1:
// POST /api/backtest with non-empty policy_content evaluates the live policy directly
// without first building and discarding the on-disk workspace state.
func TestServer_PostBacktest_LivePolicySkipsWorkspaceBuild(t *testing.T) {
	wsRoot := resolveTestWorkspaceRoot(t)
	policyBytes, err := os.ReadFile(filepath.Join(wsRoot, "testdata", "policies", "storage_encryption.rego"))
	if err != nil {
		t.Fatalf("reading policy: %v", err)
	}

	srv := newTestServer(t)
	cr, cp := attachTestCounters(srv)

	// Use a policy_path that does not exist on disk to prove buildWorkspaceState
	// is never invoked when policy_content is provided.
	body, err := json.Marshal(BacktestRequest{
		PolicyPath:    "testdata/policies/unsaved_live_draft.rego",
		PolicyContent: string(policyBytes),
	})
	if err != nil {
		t.Fatalf("marshaling request: %v", err)
	}

	req := newJSONRequest(http.MethodPost, "/api/backtest", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for live policy backtest, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp BacktestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshaling BacktestResponse: %v", err)
	}
	if resp.TotalReposAnalyzed != 3 || resp.BlockedPlansCount != 3 || resp.TotalViolations != 3 {
		t.Errorf("unexpected live backtest counts: repos=%d blocked=%d violations=%d",
			resp.TotalReposAnalyzed, resp.BlockedPlansCount, resp.TotalViolations)
	}
	if resp.EvalDurationMs <= 0 {
		t.Errorf("expected positive EvalDurationMs, got %v", resp.EvalDurationMs)
	}

	loads, backtests, policyPaths := cr.stats()
	generates, _ := cp.stats()
	if loads != 1 {
		t.Errorf("expected exactly 1 corpus disk load for live policy backtest, got %d", loads)
	}
	if backtests != 1 {
		t.Errorf("expected exactly 1 RunBacktest call for live policy backtest, got %d", backtests)
	}
	if generates != 3 {
		t.Errorf("expected 1 patch generation pass (3 repos), got %d GenerateRemediationReport calls", generates)
	}
	if len(policyPaths) == 1 && len(policyPaths[0]) == 1 {
		if !strings.Contains(filepath.Base(policyPaths[0][0]), "tfsim-live-") {
			t.Errorf("expected RunBacktest to evaluate live temp policy, got %q", policyPaths[0][0])
		}
	}
}

// TestServer_DeduplicatedCorpusLoadsAndSandboxEvaluation verifies Requirements 2-5:
// buildWorkspaceState, handlePostRemediate, and handlePostApply invoke corpus disk loading
// at most once per request, reuse baseline results, and skip sandbox re-evaluation in
// preview-only handlePostRemediate when no sandbox patches are active.
func TestServer_DeduplicatedCorpusLoadsAndSandboxEvaluation(t *testing.T) {
	t.Run("BuildWorkspaceState_WithActiveSandbox_LoadsCorpusOnce", func(t *testing.T) {
		srv := newTestServer(t)
		cr, cp := attachTestCounters(srv)

		// Activate sandbox patches first.
		applyReq := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader([]byte(`{"write":false}`)))
		applyRec := httptest.NewRecorder()
		srv.ServeHTTP(applyRec, applyReq)
		if applyRec.Code != http.StatusOK {
			t.Fatalf("setup apply failed: %d: %s", applyRec.Code, applyRec.Body.String())
		}

		cr.reset()
		cp.reset()

		wsReq := newJSONRequest(http.MethodGet, "/api/workspace", nil)
		wsRec := httptest.NewRecorder()
		srv.ServeHTTP(wsRec, wsReq)
		if wsRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for GET /api/workspace, got %d: %s", wsRec.Code, wsRec.Body.String())
		}

		var wsResp WorkspaceResponse
		if err := json.Unmarshal(wsRec.Body.Bytes(), &wsResp); err != nil {
			t.Fatalf("unmarshaling WorkspaceResponse: %v", err)
		}
		if wsResp.State != StateEnforceReady || wsResp.Backtest.TotalViolations != 0 {
			t.Errorf("expected enforce-ready with 0 violations, got state=%q violations=%d",
				wsResp.State, wsResp.Backtest.TotalViolations)
		}

		loads, backtests, _ := cr.stats()
		if loads != 1 {
			t.Errorf("expected buildWorkspaceState with active sandbox to load corpus from disk once, got %d", loads)
		}
		if backtests != 2 {
			t.Errorf("expected baseline + sandbox RunBacktest (2 calls), got %d", backtests)
		}
	})

	t.Run("PostRemediate_PreviewWithoutSandbox_SkipsSandboxReeval", func(t *testing.T) {
		srv := newTestServer(t)
		cr, cp := attachTestCounters(srv)

		body, _ := json.Marshal(RemediateRequest{
			PolicyPath: "testdata/policies/storage_encryption.rego",
			Apply:      false,
			Write:      false,
		})
		req := newJSONRequest(http.MethodPost, "/api/remediate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for remediate preview, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp RemediateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshaling RemediateResponse: %v", err)
		}
		if resp.State != StateViolationsDetected || resp.Applied || len(resp.Patches) != 3 {
			t.Errorf("unexpected preview response: state=%q applied=%v patches=%d",
				resp.State, resp.Applied, len(resp.Patches))
		}
		if resp.Backtest == nil || resp.Backtest.TotalViolations != 3 {
			t.Errorf("expected 3 violations in preview backtest, got %+v", resp.Backtest)
		}

		loads, backtests, _ := cr.stats()
		generates, _ := cp.stats()
		if loads != 1 {
			t.Errorf("expected 1 corpus disk load for remediate preview, got %d", loads)
		}
		if backtests != 1 {
			t.Errorf("expected 1 RunBacktest (skipping sandbox re-eval) for remediate preview, got %d", backtests)
		}
		if generates != 3 {
			t.Errorf("expected 1 patch generation pass (3 repos), got %d", generates)
		}
	})

	t.Run("PostRemediate_PreviewWithActiveSandbox_LoadsCorpusOnce", func(t *testing.T) {
		srv := newTestServer(t)
		cr, cp := attachTestCounters(srv)

		// Activate sandbox patches first.
		applyReq := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader([]byte(`{"write":false}`)))
		applyRec := httptest.NewRecorder()
		srv.ServeHTTP(applyRec, applyReq)
		if applyRec.Code != http.StatusOK {
			t.Fatalf("setup apply failed: %d: %s", applyRec.Code, applyRec.Body.String())
		}

		cr.reset()
		cp.reset()

		body, _ := json.Marshal(RemediateRequest{
			PolicyPath: "testdata/policies/storage_encryption.rego",
			Apply:      false,
			Write:      false,
		})
		req := newJSONRequest(http.MethodPost, "/api/remediate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for remediate preview with active sandbox, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp RemediateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshaling RemediateResponse: %v", err)
		}
		if resp.State != StateEnforceReady || resp.Backtest.TotalViolations != 0 {
			t.Errorf("expected enforce-ready with 0 violations, got state=%q violations=%d",
				resp.State, resp.Backtest.TotalViolations)
		}
		for _, pv := range resp.Patches {
			if pv.Applied {
				t.Errorf("expected preview patch %q Applied == false when req.Apply == false", pv.Key)
			}
		}

		loads, backtests, _ := cr.stats()
		generates, _ := cp.stats()
		if loads != 1 {
			t.Errorf("expected 1 corpus disk load, got %d", loads)
		}
		if backtests != 2 {
			t.Errorf("expected 2 RunBacktest calls (baseline + sandbox), got %d", backtests)
		}
		if generates != 3 {
			t.Errorf("expected 1 patch generation pass (3 repos), got %d", generates)
		}
	})

	t.Run("PostRemediate_ApplyTrue_LoadsCorpusOnce", func(t *testing.T) {
		srv := newTestServer(t)
		cr, cp := attachTestCounters(srv)

		body, _ := json.Marshal(RemediateRequest{
			PolicyPath: "testdata/policies/storage_encryption.rego",
			Apply:      true,
			Write:      false,
		})
		req := newJSONRequest(http.MethodPost, "/api/remediate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for remediate apply, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp RemediateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshaling RemediateResponse: %v", err)
		}
		if !resp.Applied || resp.State != StateEnforceReady || resp.Backtest.TotalViolations != 0 {
			t.Errorf("expected applied enforce-ready with 0 violations, got applied=%v state=%q violations=%d",
				resp.Applied, resp.State, resp.Backtest.TotalViolations)
		}

		loads, backtests, _ := cr.stats()
		generates, _ := cp.stats()
		if loads != 1 {
			t.Errorf("expected 1 corpus disk load for remediate apply, got %d", loads)
		}
		if backtests != 2 {
			t.Errorf("expected 2 RunBacktest calls (baseline + sandbox), got %d", backtests)
		}
		if generates != 3 {
			t.Errorf("expected 1 patch generation pass (3 repos), got %d", generates)
		}
	})

	t.Run("PostApply_Sandbox_LoadsCorpusOnce", func(t *testing.T) {
		srv := newTestServer(t)
		cr, cp := attachTestCounters(srv)

		body, _ := json.Marshal(ApplyRequest{Write: false})
		req := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for sandbox apply, got %d: %s", rec.Code, rec.Body.String())
		}

		var resp ApplyResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshaling ApplyResponse: %v", err)
		}
		if !resp.Applied || resp.State != StateEnforceReady || resp.TotalViolations != 0 || resp.AppliedCount != 3 {
			t.Errorf("unexpected apply response: applied=%v state=%q violations=%d count=%d",
				resp.Applied, resp.State, resp.TotalViolations, resp.AppliedCount)
		}

		loads, backtests, _ := cr.stats()
		generates, _ := cp.stats()
		if loads != 1 {
			t.Errorf("expected 1 corpus disk load for POST /api/apply, got %d", loads)
		}
		if backtests != 2 {
			t.Errorf("expected 2 RunBacktest calls (baseline + sandbox) for POST /api/apply, got %d", backtests)
		}
		if generates != 3 {
			t.Errorf("expected 1 patch generation pass (3 repos) for POST /api/apply, got %d", generates)
		}
	})
}

// TestServer_CloneSnapshotsWithSandboxRemediations_PreservesRawImmutability ensures in-memory
// sandbox cloning never mutates the underlying rawSnapshots attributes.
func TestServer_CloneSnapshotsWithSandboxRemediations_PreservesRawImmutability(t *testing.T) {
	srv := newTestServer(t)
	corpusAbs, _, err := srv.ResolveWorkspaceRel(srv.defaultCorpusDir())
	if err != nil {
		t.Fatalf("resolving corpus dir: %v", err)
	}

	rawSnapshots, err := srv.loadCorpusSnapshots(context.Background(), corpusAbs, false)
	if err != nil {
		t.Fatalf("loading raw snapshots: %v", err)
	}
	beforeRawJSON, err := json.Marshal(rawSnapshots)
	if err != nil {
		t.Fatalf("marshaling raw snapshots before clone: %v", err)
	}

	srv.mu.Lock()
	srv.forcedState = StateEnforceReady
	srv.mu.Unlock()

	cloned := srv.cloneSnapshotsWithSandboxRemediations(rawSnapshots)
	afterRawJSON, err := json.Marshal(rawSnapshots)
	if err != nil {
		t.Fatalf("marshaling raw snapshots after clone: %v", err)
	}
	if !bytes.Equal(beforeRawJSON, afterRawJSON) {
		t.Fatal("cloneSnapshotsWithSandboxRemediations mutated rawSnapshots in place")
	}

	clonedJSON, err := json.Marshal(cloned)
	if err != nil {
		t.Fatalf("marshaling cloned snapshots: %v", err)
	}
	if bytes.Equal(beforeRawJSON, clonedJSON) {
		t.Fatal("expected cloned snapshots to contain sandbox remediation attribute changes")
	}
}

func newBenchServer(b *testing.B) (*Server, string) {
	b.Helper()
	var wsRoot string
	for _, cand := range []string{filepath.Join("..", ".."), "."} {
		abs, err := filepath.Abs(cand)
		if err != nil {
			continue
		}
		if info, statErr := os.Stat(filepath.Join(abs, "testdata", "policies", "storage_encryption.rego")); statErr == nil && !info.IsDir() {
			wsRoot = abs
			break
		}
	}
	if wsRoot == "" {
		b.Fatal("unable to locate repository workspace root containing testdata/")
	}
	srv, err := NewServer(Config{
		Addr:         "127.0.0.1:0",
		WorkspaceDir: wsRoot,
		PolicyPath:   "testdata/policies/storage_encryption.rego",
		SchemaPath:   "testdata/schemas/multicloud_schema.json",
		CorpusDir:    "testdata/plans",
		ReposDir:     "testdata/repos",
		Workers:      2,
		AllowWrite:   false,
	})
	if err != nil {
		b.Fatalf("NewServer failed: %v", err)
	}
	return srv, wsRoot
}

func BenchmarkServer_PostBacktest_LivePolicy(b *testing.B) {
	srv, wsRoot := newBenchServer(b)
	policyBytes, err := os.ReadFile(filepath.Join(wsRoot, "testdata", "policies", "storage_encryption.rego"))
	if err != nil {
		b.Fatalf("reading policy: %v", err)
	}
	payload, err := json.Marshal(BacktestRequest{
		PolicyPath:    "testdata/policies/storage_encryption.rego",
		PolicyContent: string(policyBytes),
	})
	if err != nil {
		b.Fatalf("marshaling request: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := newJSONRequest(http.MethodPost, "/api/backtest", bytes.NewReader(payload))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkServer_PostRemediate_Preview(b *testing.B) {
	srv, _ := newBenchServer(b)
	payload, err := json.Marshal(RemediateRequest{
		PolicyPath: "testdata/policies/storage_encryption.rego",
	})
	if err != nil {
		b.Fatalf("marshaling request: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := newJSONRequest(http.MethodPost, "/api/remediate", bytes.NewReader(payload))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkServer_PostApply_Sandbox(b *testing.B) {
	srv, _ := newBenchServer(b)
	payload, err := json.Marshal(ApplyRequest{
		Write: false,
	})
	if err != nil {
		b.Fatalf("marshaling request: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := newJSONRequest(http.MethodPost, "/api/apply", bytes.NewReader(payload))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}
	}
}

// TestEmbeddedAppJS_SingleRequestApplyAndLiveVerify ensures Stage C Apply Patch renders
// POST /api/apply directly without a follow-up GET /api/workspace and Stage B Live Verify
// executes only POST /api/backtest without a discarded POST /api/remediate request.
func TestEmbeddedAppJS_SingleRequestApplyAndLiveVerify(t *testing.T) {
	raw, err := staticEmbedFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("reading embedded static/app.js: %v", err)
	}
	src := string(raw)

	extractBlock := func(startMarker, endMarker string) string {
		t.Helper()
		startIdx := strings.Index(src, startMarker)
		if startIdx == -1 {
			t.Fatalf("start marker %q not found in embedded static/app.js", startMarker)
		}
		rest := src[startIdx:]
		endIdx := strings.Index(rest, endMarker)
		if endIdx == -1 {
			t.Fatalf("end marker %q not found after %q in embedded static/app.js", endMarker, startMarker)
		}
		return rest[:endIdx]
	}

	t.Run("LiveVerify_SingleBacktestRequest_NoRemediateCall", func(t *testing.T) {
		block := extractBlock("if (verifyLiveBtn && liveTextarea)", "if (resetEditorBtn && liveTextarea)")
		if !strings.Contains(block, "requestJSON('/api/backtest'") {
			t.Error("expected btn-verify-live handler to call requestJSON('/api/backtest')")
		}
		if strings.Contains(block, "/api/remediate") {
			t.Error("btn-verify-live handler must not call /api/remediate")
		}
		if got := strings.Count(block, "requestJSON("); got != 1 {
			t.Errorf("expected exactly 1 requestJSON() call in btn-verify-live handler, got %d", got)
		}
		if strings.Contains(block, "fetch(") {
			t.Error("expected btn-verify-live handler to route through shared requestJSON helper")
		}
	})

	t.Run("ApplyPatch_SingleApplyRequest_NoWorkspaceRefetch", func(t *testing.T) {
		block := extractBlock("const applyPatchBtn = document.getElementById('btn-apply-patch');", "// Stage C Export .patch File button")
		if !strings.Contains(block, "requestJSON('/api/apply'") {
			t.Error("expected Stage C apply handler to call requestJSON('/api/apply')")
		}
		if strings.Contains(block, "/api/workspace") {
			t.Error("Stage C apply handler must not call /api/workspace")
		}
		if !strings.Contains(block, "renderFullWorkspaceFromAPI(") {
			t.Error("expected Stage C apply handler to pass ApplyResponse directly to renderFullWorkspaceFromAPI")
		}
		if strings.Contains(block, "syncFromServerState('enforce-ready')") {
			t.Error("Stage C apply handler must not fall back to syncFromServerState('enforce-ready') on failure")
		}
		if got := strings.Count(block, "requestJSON("); got != 1 {
			t.Errorf("expected exactly 1 requestJSON() call in Stage C apply handler, got %d", got)
		}
		if strings.Contains(block, "fetch(") {
			t.Error("expected Stage C apply handler to route through shared requestJSON helper")
		}
	})
}

// TestServer_InlineErrorBannersAndHonestScopedApply verifies inline alert/status regions,
// honest Stage C write-mode labels, dual scoped apply actions, and removal of silent fallbacks.
func TestServer_InlineErrorBannersAndHonestScopedApply(t *testing.T) {
	htmlBytes, err := staticEmbedFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatalf("reading embedded static/index.html: %v", err)
	}
	cssBytes, err := staticEmbedFS.ReadFile("static/styles.css")
	if err != nil {
		t.Fatalf("reading embedded static/styles.css: %v", err)
	}
	jsBytes, err := staticEmbedFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("reading embedded static/app.js: %v", err)
	}

	html := string(htmlBytes)
	css := string(cssBytes)
	js := string(jsBytes)

	t.Run("IndexHTML_InlineBannersAndReadOnlyDefaults", func(t *testing.T) {
		for _, want := range []string{
			`id="cfg-paths-error-banner" class="inline-feedback-banner feedback-error" role="alert" hidden`,
			`id="rego-editor-error" class="inline-feedback-banner feedback-error" role="alert" hidden`,
			`id="rego-editor-status" class="inline-feedback-banner feedback-info" role="status" hidden`,
			`id="stage-c-write-mode-badge"`,
			`id="btn-apply-patch"`,
			`Simulate Selected Patch (In-Memory)`,
			`id="btn-apply-all-patches"`,
			`Simulate All Patches (In-Memory)`,
			`id="stage-c-error-banner" class="inline-feedback-banner feedback-error" role="alert" hidden`,
			`id="stage-c-status-banner" class="inline-feedback-banner feedback-success" role="status" hidden`,
		} {
			if !strings.Contains(html, want) {
				t.Errorf("expected index.html to contain %q", want)
			}
		}
		if strings.Contains(html, "Apply Patch &amp; Re-Verify Corpus") || strings.Contains(html, "(-&#45;write)") || strings.Contains(html, "(--write)") {
			t.Error("expected static index.html Stage C buttons not to hardcode (--write) in default read-only mode")
		}
	})

	t.Run("StylesCSS_TokenCompliantFeedbackBanners", func(t *testing.T) {
		for _, want := range []string{
			".inline-feedback-banner",
			".inline-feedback-banner.feedback-error",
			".inline-feedback-banner.feedback-success",
			".inline-feedback-banner.feedback-info",
			"span.badge-stamp.stamp-info",
			"button.tactile-btn:disabled",
		} {
			if !strings.Contains(css, want) {
				t.Errorf("expected styles.css to contain %q", want)
			}
		}
	})

	t.Run("AppJS_SharedRequestHelperAndSafeErrorPaths", func(t *testing.T) {
		for _, want := range []string{
			"async function requestJSON(",
			"function updateStageCApplyControls(",
			"Apply Selected Patch to Disk (--write)",
			"Simulate Selected Patch (In-Memory)",
			"Apply All Patches to Disk (--write)",
			"Simulate All Patches (In-Memory)",
			"runStageCApply('selected'",
			"runStageCApply('all'",
			"written_to_disk",
			"applied_count",
		} {
			if !strings.Contains(js, want) {
				t.Errorf("expected app.js to contain %q", want)
			}
		}

		// Ensure verify-live catch block never calls renderPolicySourceLines(..., []).
		verifyStart := strings.Index(js, "if (verifyLiveBtn && liveTextarea)")
		verifyEnd := strings.Index(js[verifyStart:], "if (resetEditorBtn && liveTextarea)")
		if verifyStart == -1 || verifyEnd == -1 {
			t.Fatal("could not locate verifyLiveBtn block in app.js")
		}
		verifyBlock := js[verifyStart : verifyStart+verifyEnd]
		catchIdx := strings.Index(verifyBlock, "catch (err)")
		if catchIdx == -1 {
			t.Fatal("could not locate catch block in verifyLiveBtn handler")
		}
		catchBlock := verifyBlock[catchIdx:]
		if strings.Contains(catchBlock, "renderPolicySourceLines(") {
			t.Error("verifyLiveBtn catch block must never call renderPolicySourceLines (prevents false [AST VALID] on error)")
		}
	})
}

// TestServer_StageATableAccessibilitySemantics verifies that Stage A table markup, dynamic
// rendering, and CSS enforce WCAG 2.2 table header scopes, contextual button labels,
// non-interactive rows, and high-contrast button focus indicators.
func TestServer_StageATableAccessibilitySemantics(t *testing.T) {
	srv := newTestServer(t)

	getAsset := func(path string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d", path, rec.Code)
		}
		return rec.Body.String()
	}

	t.Run("StaticIndexHTML", func(t *testing.T) {
		html := getAsset("/")
		tableStart := strings.Index(html, `<table class="swiss-matrix"`)
		tableEnd := strings.Index(html[tableStart:], `</table>`)
		if tableStart == -1 || tableEnd == -1 {
			t.Fatal("could not locate table.swiss-matrix in index.html")
		}
		tableHTML := html[tableStart : tableStart+tableEnd]

		if got := strings.Count(tableHTML, `<th scope="col">`); got != 6 {
			t.Errorf("expected 6 <th scope=\"col\"> headers in thead, got %d", got)
		}
		if got := strings.Count(tableHTML, `<th scope="row">`); got != 3 {
			t.Errorf("expected 3 <th scope=\"row\"> cells in tbody, got %d", got)
		}
		if strings.Contains(tableHTML, `tabindex="0"`) {
			t.Error("table.swiss-matrix must not set tabindex=\"0\" on rows")
		}
		for _, repo := range []string{"repo_payments_aws", "repo_data_azure", "repo_ml_gcp"} {
			wantPreview := fmt.Sprintf(`aria-label="Preview HCL Patch for %s"`, repo)
			wantInspect := fmt.Sprintf(`aria-label="Inspect Rule for %s"`, repo)
			if !strings.Contains(tableHTML, wantPreview) {
				t.Errorf("expected static table to contain %s", wantPreview)
			}
			if !strings.Contains(tableHTML, wantInspect) {
				t.Errorf("expected static table to contain %s", wantInspect)
			}
		}
	})

	t.Run("DynamicAppJS", func(t *testing.T) {
		js := getAsset("/app.js")
		bindStart := strings.Index(js, "function bindDynamicTableActions()")
		renderStart := strings.Index(js, "function renderSnapshotRowsTable(")
		renderEnd := strings.Index(js, "function updateProviderFilterCountsAndStrip(")
		if bindStart == -1 || renderStart == -1 || renderEnd == -1 {
			t.Fatal("could not locate dynamic table functions in app.js")
		}

		bindBlock := js[bindStart:renderStart]
		if strings.Contains(bindBlock, "row.onclick") || strings.Contains(bindBlock, "row.onkeydown") {
			t.Error("bindDynamicTableActions must not bind row.onclick or row.onkeydown")
		}

		renderBlock := js[renderStart:renderEnd]
		if strings.Contains(renderBlock, `tabindex="0"`) {
			t.Error("renderSnapshotRowsTable must not emit tabindex=\"0\" on tr elements")
		}
		if !strings.Contains(renderBlock, `<th scope="row">`) {
			t.Error("renderSnapshotRowsTable must render repository cells as <th scope=\"row\">")
		}
		if !strings.Contains(renderBlock, `aria-label="Preview HCL Patch for ' + escapeHtml(r.repo_name) + '"`) {
			t.Error("renderSnapshotRowsTable must set escaped contextual aria-label on Preview HCL Patch button")
		}
		if !strings.Contains(renderBlock, `aria-label="Inspect Rule for ' + escapeHtml(r.repo_name) + '"`) {
			t.Error("renderSnapshotRowsTable must set escaped contextual aria-label on Inspect Rule button")
		}
	})

	t.Run("StylesCSS", func(t *testing.T) {
		css := getAsset("/styles.css")
		for _, want := range []string{
			"table.swiss-matrix thead th {",
			"table.swiss-matrix tbody th {",
			"table.swiss-matrix thead th:first-child,",
			"table.swiss-matrix tbody th:first-child {",
			"table.swiss-matrix tbody tr:focus-within td,",
			"table.swiss-matrix tbody tr:focus-within th {",
			"table.swiss-matrix .row-actions button:focus-visible {",
			"outline: 2px solid var(--text);",
		} {
			if !strings.Contains(css, want) {
				t.Errorf("expected styles.css to contain %q", want)
			}
		}
		for _, forbidden := range []string{
			`tbody tr[tabindex="0"]`,
			`tbody tr:focus-visible td`,
		} {
			if strings.Contains(css, forbidden) {
				t.Errorf("expected styles.css not to contain %q", forbidden)
			}
		}
	})
}

// TestServer_StaticAccessibilityStructure verifies WCAG 2.2 Level A landmark, heading, and ARIA group structure
// in the embedded static assets.
func TestServer_StaticAccessibilityStructure(t *testing.T) {
	htmlBytes, err := staticEmbedFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatalf("reading embedded static/index.html: %v", err)
	}
	cssBytes, err := staticEmbedFS.ReadFile("static/styles.css")
	if err != nil {
		t.Fatalf("reading embedded static/styles.css: %v", err)
	}
	jsBytes, err := staticEmbedFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("reading embedded static/app.js: %v", err)
	}

	html := string(htmlBytes)
	css := string(cssBytes)
	js := string(jsBytes)

	t.Run("SkipLinkAndMainLandmark", func(t *testing.T) {
		skipIdx := strings.Index(html, `<a class="skip-link" href="#main-content">Skip to main content</a>`)
		headerIdx := strings.Index(html, `<header class="top-ledger-bar">`)
		mainIdx := strings.Index(html, `<main class="stage-viewport" id="main-content" tabindex="-1">`)
		verdictIdx := strings.Index(html, `<section class="verdict-ledger"`)
		navIdx := strings.Index(html, `<nav class="stage-nav-bar"`)

		if skipIdx == -1 {
			t.Fatal("expected skip-link anchor targeting #main-content in index.html")
		}
		if headerIdx == -1 || skipIdx > headerIdx {
			t.Errorf("expected skip-link (%d) to precede header (%d)", skipIdx, headerIdx)
		}
		if mainIdx == -1 {
			t.Fatal("expected <main class=\"stage-viewport\" id=\"main-content\" tabindex=\"-1\"> in index.html")
		}
		if verdictIdx == -1 || verdictIdx < mainIdx {
			t.Errorf("expected section.verdict-ledger (%d) inside <main> (%d)", verdictIdx, mainIdx)
		}
		if navIdx == -1 || navIdx < mainIdx {
			t.Errorf("expected nav.stage-nav-bar (%d) inside <main> (%d)", navIdx, mainIdx)
		}
	})

	t.Run("HeadingOrderStartsAtH1", func(t *testing.T) {
		before, _, ok := strings.Cut(html, `<h1 `)
		if !ok {
			t.Fatal("expected <h1> in index.html")
		}
		beforeH1 := before
		headingRe := regexp.MustCompile(`<h[1-6]\b`)
		if matches := headingRe.FindAllString(beforeH1, -1); len(matches) > 0 {
			t.Errorf("found headings before <h1>: %v", matches)
		}
		if strings.Contains(css, "h3.pane-heading") {
			t.Error("expected h3.pane-heading selector in styles.css to be generalized to .pane-heading")
		}
		if !strings.Contains(css, ".pane-heading {") {
			t.Error("expected generalized .pane-heading rule in styles.css")
		}
	})

	t.Run("NoButtonInsideVerdictTitleAndSiblingUploadAction", func(t *testing.T) {
		if !strings.Contains(html, `id="btn-verdict-open-loader" data-open-loader="open"`) {
			t.Error("expected sibling upload button #btn-verdict-open-loader in .verdict-actions")
		}
		if strings.Contains(js, `title.innerHTML = 'Workspace Ready: <em>0 of 0 repositories</em> loaded · Click <button`) {
			t.Error("expected empty-state #verdict-title in app.js not to nest a <button>")
		}
	})

	t.Run("ValidRolesAndNamedButtonGroups", func(t *testing.T) {
		for _, want := range []string{
			`<div class="context-strip" role="group" aria-label="Active Workspace Corpus">`,
			`<section class="verdict-telemetry-col" aria-label="Corpus Blast-Radius Telemetry">`,
			`<section class="provider-strip" aria-label="Cloud Provider Breakdown">`,
			`<div class="kv-item" role="group" aria-label="Filter Provider">`,
			`<div class="kv-item" role="group" aria-label="Inspect Policy File">`,
			`<div class="kv-item" role="group" aria-label="Select Repository Patch">`,
		} {
			if !strings.Contains(html, want) {
				t.Errorf("expected index.html to contain %q", want)
			}
		}
		if strings.Contains(js, `class="filter-label"`) || strings.Contains(js, `class="filter-btn"`) {
			t.Error("expected app.js Stage C patch rebuild to emit .kv-label and .deep-link-btn instead of undefined .filter-label/.filter-btn")
		}
		if !strings.Contains(js, `<span class="kv-label">Repository Target:</span>`) || !strings.Contains(js, `class="deep-link-btn" data-select-patch="`) {
			t.Error("expected app.js Stage C patch rebuild to emit .kv-label and .deep-link-btn")
		}
	})
}

func TestClampElapsedMs(t *testing.T) {
	cases := []struct {
		name string
		in   float64
		want float64
	}{
		{name: "Negative", in: -5.0, want: 0.1},
		{name: "Zero", in: 0.0, want: 0.1},
		{name: "BelowFloor", in: 0.05, want: 0.1},
		{name: "ExactFloor", in: 0.1, want: 0.1},
		{name: "AboveFloor", in: 12.34, want: 12.34},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := clampElapsedMs(tc.in); got != tc.want {
				t.Errorf("clampElapsedMs(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestNewEmptyBlastRadiusReport(t *testing.T) {
	rep := newEmptyBlastRadiusReport("policies/test.rego", 3)
	if rep.PolicyPath != "policies/test.rego" {
		t.Errorf("PolicyPath = %q, want %q", rep.PolicyPath, "policies/test.rego")
	}
	if rep.TotalReposAnalyzed != 3 || rep.TotalPlansAnalyzed != 3 {
		t.Errorf("TotalReposAnalyzed=%d TotalPlansAnalyzed=%d, want 3/3", rep.TotalReposAnalyzed, rep.TotalPlansAnalyzed)
	}
	if rep.ImpactedReposCount != 0 || rep.BlockedPlansCount != 0 || rep.TotalResources != 0 || rep.TotalViolations != 0 {
		t.Errorf("expected zero impact/violation counters, got %+v", rep)
	}
	if rep.BreakdownByProvider == nil || len(rep.BreakdownByProvider) != 0 {
		t.Errorf("expected empty non-nil BreakdownByProvider, got %#v", rep.BreakdownByProvider)
	}
	if rep.RepoImpacts == nil || len(rep.RepoImpacts) != 0 {
		t.Errorf("expected empty non-nil RepoImpacts, got %#v", rep.RepoImpacts)
	}
}

func TestGateOptionalWorkspacePayloads(t *testing.T) {
	sampleSchemas := model.ProviderSchemaMap{
		"aws_s3_bucket": {ResourceType: "aws_s3_bucket"},
	}
	const sampleSource = "package terraform.guardrails\n"

	cases := []struct {
		name                string
		includeSchemas      bool
		includePolicySource bool
		wantSchemas         bool
		wantSource          string
	}{
		{name: "Neither", includeSchemas: false, includePolicySource: false, wantSchemas: false, wantSource: ""},
		{name: "SchemasOnly", includeSchemas: true, includePolicySource: false, wantSchemas: true, wantSource: ""},
		{name: "SourceOnly", includeSchemas: false, includePolicySource: true, wantSchemas: false, wantSource: sampleSource},
		{name: "Both", includeSchemas: true, includePolicySource: true, wantSchemas: true, wantSource: sampleSource},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotSchemas, gotSource := gateOptionalWorkspacePayloads(sampleSchemas, sampleSource, tc.includeSchemas, tc.includePolicySource)
			if tc.wantSchemas {
				if len(gotSchemas) != len(sampleSchemas) {
					t.Errorf("expected schemas to be included, got %#v", gotSchemas)
				}
			} else if gotSchemas != nil {
				t.Errorf("expected nil schemas when excluded, got %#v", gotSchemas)
			}
			if gotSource != tc.wantSource {
				t.Errorf("policySource = %q, want %q", gotSource, tc.wantSource)
			}
		})
	}
}

func TestWriteTempRegoFile(t *testing.T) {
	t.Run("SuccessAndCleanup", func(t *testing.T) {
		const content = "package terraform.guardrails\n"
		path, cleanup, err := writeTempRegoFile("tfsim-helper-test-*.rego", content)
		if err != nil {
			t.Fatalf("writeTempRegoFile failed: %v", err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading temp rego file: %v", err)
		}
		if string(got) != content {
			t.Errorf("content = %q, want %q", string(got), content)
		}
		cleanup()
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected temp file %q to be removed after cleanup, stat err = %v", path, err)
		}
	})

	t.Run("CreateError", func(t *testing.T) {
		path, cleanup, err := writeTempRegoFile("invalid/dir/pattern-*.rego", "package test\n")
		if err == nil {
			if cleanup != nil {
				cleanup()
			}
			t.Fatalf("expected error for invalid temp file pattern, got path %q", path)
		}
		if !strings.Contains(err.Error(), "creating temporary policy file") {
			t.Errorf("unexpected error message: %v", err)
		}
	})

	t.Run("WriteErrorCleansUpTempFile", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "tfsim-write-err-*.rego")
		if err != nil {
			t.Fatalf("CreateTemp: %v", err)
		}
		tmpPath := f.Name()
		// Close before writing so WriteString fails deterministically on all platforms.
		if err := f.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		path, cleanup, err := finalizeTempRegoFile(f, "package terraform.guardrails\n")
		if err == nil {
			if cleanup != nil {
				cleanup()
			}
			t.Fatalf("expected write error, got path %q", path)
		}
		if !strings.Contains(err.Error(), "writing temporary policy file") {
			t.Errorf("unexpected error message: %v", err)
		}
		if _, statErr := os.Stat(tmpPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("expected temp file %q to be cleaned up on write error, stat err = %v", tmpPath, statErr)
		}
	})
}

func TestWorkspaceHelpers_ResolveLoadAndBuildResponse(t *testing.T) {
	srv := newTestServer(t)
	ctx := context.Background()

	t.Run("ResolveWorkspacePathsAndSchemas", func(t *testing.T) {
		paths, err := srv.resolveWorkspacePaths(srv.defaultCorpusDir(), "")
		if err != nil {
			t.Fatalf("resolveWorkspacePaths failed: %v", err)
		}
		if paths.schemaAbs == "" || paths.corpusAbs == "" || paths.reposAbs == "" {
			t.Errorf("expected non-empty resolved absolute paths, got %+v", paths)
		}
		if paths.schemaRelSlash == "" || paths.corpusRelSlash == "" || paths.reposRelSlash == "" {
			t.Errorf("expected non-empty resolved relative paths, got %+v", paths)
		}
		schemas, err := srv.loadWorkspaceSchemas(ctx, paths.schemaAbs)
		if err != nil {
			t.Fatalf("loadWorkspaceSchemas failed: %v", err)
		}
		if len(schemas) == 0 {
			t.Errorf("expected non-empty loaded provider schemas")
		}
		if _, err := srv.resolveWorkspacePaths("../outside", ""); err == nil {
			t.Errorf("expected error for path traversal in corpusRel")
		}
	})

	t.Run("LoadCorpusSnapshotsOrEmpty", func(t *testing.T) {
		missingDir := filepath.Join(t.TempDir(), "does-not-exist")
		if _, err := srv.loadCorpusSnapshotsOrEmpty(ctx, missingDir, false); err == nil {
			t.Errorf("expected error for missing corpus dir when not custom uploaded")
		}

		srv.mu.Lock()
		origUploaded := srv.uploadDirAbs
		srv.uploadDirAbs = t.TempDir()
		srv.mu.Unlock()
		t.Cleanup(func() {
			srv.mu.Lock()
			srv.uploadDirAbs = origUploaded
			srv.mu.Unlock()
		})

		snaps, err := srv.loadCorpusSnapshotsOrEmpty(ctx, missingDir, false)
		if err != nil {
			t.Fatalf("expected empty fallback for custom uploaded workspace, got err: %v", err)
		}
		if snaps == nil || len(snaps) != 0 {
			t.Errorf("expected empty non-nil snapshot slice, got %#v", snaps)
		}
	})

	t.Run("BuildWorkspaceResponse", func(t *testing.T) {
		sampleSchemas := model.ProviderSchemaMap{
			"aws_s3_bucket": {ResourceType: "aws_s3_bucket"},
		}
		paths := workspacePaths{
			corpusRelSlash: "testdata/corpus",
			schemaRelSlash: "testdata/schemas/providers.json",
			reposRelSlash:  "testdata/repos",
		}
		resp := srv.buildWorkspaceResponse(workspaceResponseParams{
			state:        StateEnforceReady,
			activePolicy: "testdata/policies/storage_encryption.rego",
			policyDirAbs: filepath.Join(srv.activeWorkspaceAbs(), "testdata", "policies"),
			paths:        paths,
			elapsedMs:    0.0,
			verification: &model.VerificationResult{Valid: true},
			rawSource:    "package terraform.guardrails\n",
			schemas:      sampleSchemas,
			backtest:     newEmptyBlastRadiusReport("testdata/policies/storage_encryption.rego", 0),
			snapshotRows: []SnapshotRow{},
			patches:      []PatchView{},
			skipped:      nil,
			opts:         workspaceResponseOptions{includeSchemas: false, includePolicySource: true},
		})
		if resp.EvalDurationMs != 0.1 {
			t.Errorf("EvalDurationMs = %v, want 0.1", resp.EvalDurationMs)
		}
		if resp.ActivePolicyName != "storage_encryption.rego" {
			t.Errorf("ActivePolicyName = %q, want %q", resp.ActivePolicyName, "storage_encryption.rego")
		}
		if resp.Schemas != nil {
			t.Errorf("expected nil Schemas when includeSchemas is false, got %#v", resp.Schemas)
		}
		if resp.PolicySource != "package terraform.guardrails\n" {
			t.Errorf("PolicySource = %q, want raw source", resp.PolicySource)
		}
		if resp.Skipped == nil {
			t.Errorf("expected non-nil Skipped slice")
		}
		if resp.CorpusDir != paths.corpusRelSlash || resp.SchemaPath != paths.schemaRelSlash || resp.ReposDir != paths.reposRelSlash {
			t.Errorf("unexpected workspace paths on response: %+v", resp)
		}
	})
}

func TestEmbeddedAppJS_SharedVerdictAndTelemetryRenderer(t *testing.T) {
	raw, err := staticEmbedFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("reading embedded static/app.js: %v", err)
	}
	src := string(raw)

	extractBlock := func(startMarker, endMarker string) string {
		t.Helper()
		startIdx := strings.Index(src, startMarker)
		if startIdx == -1 {
			t.Fatalf("start marker %q not found in embedded static/app.js", startMarker)
		}
		rest := src[startIdx:]
		endIdx := strings.Index(rest, endMarker)
		if endIdx == -1 {
			t.Fatalf("end marker %q not found after %q in embedded static/app.js", endMarker, startMarker)
		}
		return rest[:endIdx]
	}

	helperBlock := extractBlock("function renderVerdictAndTelemetry(", "function renderFullWorkspaceFromAPI(")
	apiBlock := extractBlock("function renderFullWorkspaceFromAPI(", "function applyDomState(")
	fallbackBlock := extractBlock("function applyDomState(", "async function syncFromServerState(")

	if !strings.Contains(apiBlock, "renderVerdictAndTelemetry(") {
		t.Error("expected renderFullWorkspaceFromAPI to call renderVerdictAndTelemetry")
	}
	if !strings.Contains(fallbackBlock, "renderVerdictAndTelemetry(") {
		t.Error("expected applyDomState to call renderVerdictAndTelemetry")
	}

	// Verdict banner and telemetry card DOM updates must live in renderVerdictAndTelemetry
	// rather than being duplicated in renderFullWorkspaceFromAPI or applyDomState.
	// Other helpers (e.g., buildWorkspaceStatusAnnouncement) may still read these elements.
	for _, id := range []string{
		"verdict-stamp",
		"verdict-ast-pill",
		"verdict-title",
		"verdict-desc",
		"metric-repos",
		"metric-violations",
		"metric-schema",
		"metric-patches",
	} {
		quoted := "'" + id + "'"
		if !strings.Contains(helperBlock, quoted) {
			t.Errorf("expected renderVerdictAndTelemetry to update %s", id)
		}
		if strings.Contains(apiBlock, quoted) {
			t.Errorf("expected renderFullWorkspaceFromAPI not to directly touch %s", id)
		}
		if strings.Contains(fallbackBlock, quoted) {
			t.Errorf("expected applyDomState not to directly touch %s", id)
		}
	}

	if strings.Contains(src, "LINE 12") {
		t.Error("expected stale hardcoded 'LINE 12' string to be removed from app.js")
	}
	if !strings.Contains(helperBlock, "(diags[0] && diags[0].line) ? diags[0].line : 14") {
		t.Error("expected renderVerdictAndTelemetry to default fail-open-caught firstLine to 14")
	}
	if strings.Contains(fallbackBlock, "100.0% corpus blast radius") {
		t.Error("expected applyDomState not to hardcode '100.0% corpus blast radius'")
	}
}

func TestEmbeddedAppJS_SharedStageBAndCHTMLHelpers(t *testing.T) {
	raw, err := staticEmbedFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("reading embedded static/app.js: %v", err)
	}
	src := string(raw)

	extractBlock := func(startMarker, endMarker string) string {
		t.Helper()
		startIdx := strings.Index(src, startMarker)
		if startIdx == -1 {
			t.Fatalf("start marker %q not found in embedded static/app.js", startMarker)
		}
		rest := src[startIdx:]
		endIdx := strings.Index(rest, endMarker)
		if endIdx == -1 {
			t.Fatalf("end marker %q not found after %q in embedded static/app.js", endMarker, startMarker)
		}
		return rest[:endIdx]
	}

	codeLineHelper := extractBlock("function renderCodeLine(", "function renderLineErrorBadge(")
	lineErrorBadgeHelper := extractBlock("function renderLineErrorBadge(", "function renderDiagnosticBanner(")
	diagBannerHelper := extractBlock("function renderDiagnosticBanner(", "function renderInvalidSchemaAttrItem(")
	invalidAttrHelper := extractBlock("function renderInvalidSchemaAttrItem(", "const announceTimers = {};")

	patchBlock := extractBlock("function renderPatch(", "function invalidateSchemaCache(")
	schemaExplorerBlock := extractBlock("function renderSchemaExplorer(", "async function ensureSchemasLoadedForStageB(")
	policySourceBlock := extractBlock("function renderPolicySourceLines(", "function applyProviderFilter(")

	for _, want := range []string{`class="code-line`, `class="code-ln"`, `class="code-src"`, `escapeHtml(`} {
		if !strings.Contains(codeLineHelper, want) {
			t.Errorf("expected renderCodeLine to contain %q", want)
		}
	}
	for _, want := range []string{`class="line-error-badge"`, `aria-hidden="true"`, `[ERR]`, `class="sr-only"`, `escapeHtml(`} {
		if !strings.Contains(lineErrorBadgeHelper, want) {
			t.Errorf("expected renderLineErrorBadge to contain %q", want)
		}
	}
	for _, want := range []string{`class="diagnostic-banner-heading"`, `class="diagnostic-list"`, `class="diagnostic-item"`, `class="diagnostic-jump-btn"`, `data-jump-line=`, `bindDiagnosticJumpHandlers(banner)`} {
		if !strings.Contains(diagBannerHelper, want) {
			t.Errorf("expected renderDiagnosticBanner to contain %q", want)
		}
	}
	for _, want := range []string{`class="schema-attr-invalid"`, `invalid_path`, `escapeHtml(`} {
		if !strings.Contains(invalidAttrHelper, want) {
			t.Errorf("expected renderInvalidSchemaAttrItem to contain %q", want)
		}
	}

	// renderSchemaExplorer must delegate .schema-attr-invalid items to renderInvalidSchemaAttrItem.
	if !strings.Contains(schemaExplorerBlock, "renderInvalidSchemaAttrItem(d, 'unknown')") {
		t.Error("expected renderSchemaExplorer matched loop to delegate to renderInvalidSchemaAttrItem(d, 'unknown')")
	}
	if !strings.Contains(schemaExplorerBlock, "renderInvalidSchemaAttrItem(d, rt)") {
		t.Error("expected renderSchemaExplorer unmatched loop to delegate to renderInvalidSchemaAttrItem(d, rt)")
	}
	if strings.Contains(schemaExplorerBlock, "schema-attr-invalid") {
		t.Error("expected renderSchemaExplorer not to inline .schema-attr-invalid markup")
	}

	// renderPolicySourceLines must delegate banner, line error badges, and code lines to the shared helpers.
	if strings.Count(policySourceBlock, "renderDiagnosticBanner(") < 2 {
		t.Error("expected renderPolicySourceLines to call renderDiagnosticBanner in both live and fallback branches")
	}
	if strings.Count(policySourceBlock, "renderLineErrorBadge(") < 2 {
		t.Error("expected renderPolicySourceLines to call renderLineErrorBadge in both live and fallback branches")
	}
	if strings.Count(policySourceBlock, "renderCodeLine(") < 5 {
		t.Error("expected renderPolicySourceLines to delegate all code-line branches to renderCodeLine")
	}
	for _, forbid := range []string{
		"diagnostic-banner-heading",
		"diagnostic-list",
		"diagnostic-jump-btn",
		"bindDiagnosticJumpHandlers(",
		"line-error-badge",
		`class="code-line`,
	} {
		if strings.Contains(policySourceBlock, forbid) {
			t.Errorf("expected renderPolicySourceLines not to inline %q", forbid)
		}
	}

	// renderPatch must delegate all .code-line rows to renderCodeLine while preserving diff SR cues.
	if strings.Count(patchBlock, "renderCodeLine(") < 3 {
		t.Error("expected renderPatch to call renderCodeLine across skipped, empty, and diff branches")
	}
	if !strings.Contains(patchBlock, `<span class="sr-only">Added: </span>`) {
		t.Error("expected renderPatch to preserve Added screen-reader diff cue")
	}
	if !strings.Contains(patchBlock, `<span class="sr-only">Removed: </span>`) {
		t.Error("expected renderPatch to preserve Removed screen-reader diff cue")
	}
	if strings.Contains(patchBlock, `class="code-line`) {
		t.Error("expected renderPatch not to inline .code-line markup")
	}
}

func TestServer_LocalHelpers_RoutesResponsesAndPathChecks(t *testing.T) {
	t.Run("HandlePost_RejectsNonPostAcrossAllSixRoutes", func(t *testing.T) {
		srv := newTestServer(t)
		for _, path := range []string{
			"/api/workspace/upload",
			"/api/workspace/configure",
			"/api/verify",
			"/api/backtest",
			"/api/remediate",
			"/api/apply",
		} {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("GET %s: expected 405, got %d: %s", path, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("BuildApplyResponse_MapsAllFields", func(t *testing.T) {
		ws := &WorkspaceResponse{
			State:            StateEnforceReady,
			EmptyWorkspace:   false,
			CustomUploaded:   true,
			ActivePolicy:     "policies/test.rego",
			ActivePolicyName: "test.rego",
			CorpusDir:        "corpus",
			SchemaPath:       "schema.json",
			ReposDir:         "repos",
			EvalDurationMs:   42,
			RawPolicySource:  "package terraform.policy",
			Workers:          4,
			Patches:          []PatchView{{Key: "repo-a", ResourceAddress: "aws_s3_bucket.b"}},
			Skipped:          nil,
			Backtest: &model.BlastRadiusReport{
				TotalReposAnalyzed: 3,
				BlockedPlansCount:  1,
				TotalResources:     10,
				TotalViolations:    2,
			},
		}

		resetResp := buildApplyResponse(ws, false, false, 0)
		if resetResp.Applied || resetResp.WrittenToDisk || resetResp.AppliedCount != 0 {
			t.Fatalf("unexpected reset flags: %+v", resetResp)
		}
		if resetResp.Skipped == nil {
			t.Fatalf("expected non-nil Skipped slice in reset response")
		}
		if resetResp.EvalMs != 42 || resetResp.TotalReposAnalyzed != 3 || resetResp.BlockedPlansCount != 1 || resetResp.TotalResources != 10 || resetResp.TotalViolations != 2 {
			t.Fatalf("unexpected reset summary fields: %+v", resetResp)
		}

		appliedResp := buildApplyResponse(ws, true, true, 1)
		if !appliedResp.Applied || !appliedResp.WrittenToDisk || appliedResp.AppliedCount != 1 {
			t.Fatalf("unexpected applied flags: %+v", appliedResp)
		}
		if appliedResp.State != ws.State || appliedResp.ActivePolicy != ws.ActivePolicy || appliedResp.Workers != ws.Workers {
			t.Fatalf("unexpected applied fields: %+v", appliedResp)
		}
	})

	t.Run("IsPathEscape", func(t *testing.T) {
		if !isPathEscape("..") {
			t.Error("expected '..' to be treated as path escape")
		}
		if !isPathEscape(".." + string(filepath.Separator) + "secret.rego") {
			t.Error("expected '../secret.rego' to be treated as path escape")
		}
		if isPathEscape("..hidden.rego") {
			t.Error("expected '..hidden.rego' not to be treated as path escape")
		}
		if isPathEscape(filepath.Join("policies", "ok.rego")) {
			t.Error("expected 'policies/ok.rego' not to be treated as path escape")
		}
	})

	t.Run("PathAndSymlinkHelpers_PreserveEdgeCases", func(t *testing.T) {
		rootDir := t.TempDir()
		outsideDir := t.TempDir()

		outsideRego := filepath.Join(outsideDir, "outside.rego")
		if err := os.WriteFile(outsideRego, []byte("package terraform.policy\n"), 0o644); err != nil {
			t.Fatalf("write outside rego: %v", err)
		}

		// resolvePathUnderRoot tolerates a non-existent target file under root.
		gotAbs, gotRel, err := resolvePathUnderRoot(rootDir, "future/new_policy.rego")
		if err != nil {
			t.Fatalf("expected non-existent path under root to resolve, got err: %v", err)
		}
		if gotRel != "future/new_policy.rego" || !strings.HasSuffix(gotAbs, filepath.Join("future", "new_policy.rego")) {
			t.Fatalf("unexpected resolved path: abs=%q rel=%q", gotAbs, gotRel)
		}

		// Dangling symlink: resolvePolicyFileUnderRoot wraps with custom message; readPolicyFileUnderRoot returns raw error.
		danglingLink := filepath.Join(rootDir, "dangling.rego")
		if err := os.Symlink(filepath.Join(rootDir, "does_not_exist.rego"), danglingLink); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if _, _, err := resolvePolicyFileUnderRoot(rootDir, "dangling.rego"); err == nil || !strings.Contains(err.Error(), "cannot resolve symlink") {
			t.Errorf("resolvePolicyFileUnderRoot(dangling): expected 'cannot resolve symlink' error, got %v", err)
		}
		if _, err := readPolicyFileUnderRoot(rootDir, danglingLink); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("readPolicyFileUnderRoot(dangling): expected raw os.ErrNotExist, got %v", err)
		}

		// Escaping symlink: all three functions reject with ErrPathTraversal.
		escapeLink := filepath.Join(rootDir, "escape.rego")
		if err := os.Symlink(outsideRego, escapeLink); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if _, _, err := resolvePathUnderRoot(rootDir, "escape.rego"); !errors.Is(err, ErrPathTraversal) {
			t.Errorf("resolvePathUnderRoot(escape): expected ErrPathTraversal, got %v", err)
		}
		if _, _, err := resolvePolicyFileUnderRoot(rootDir, "escape.rego"); !errors.Is(err, ErrPathTraversal) {
			t.Errorf("resolvePolicyFileUnderRoot(escape): expected ErrPathTraversal, got %v", err)
		}
		if _, err := readPolicyFileUnderRoot(rootDir, escapeLink); !errors.Is(err, ErrPathTraversal) {
			t.Errorf("readPolicyFileUnderRoot(escape): expected ErrPathTraversal, got %v", err)
		}
	})

	t.Run("IsLoopbackOrigin_DelegatesToIsLoopbackHost", func(t *testing.T) {
		for _, okOrigin := range []string{"", "http://localhost:8080", "https://LOCALHOST:8443", "http://127.0.0.1:8080", "http://[::1]:8080"} {
			if !isLoopbackOrigin(okOrigin) {
				t.Errorf("expected origin %q to be allowed", okOrigin)
			}
		}
		for _, badOrigin := range []string{"http://evil.example", "ftp://localhost:8080", "null", "://bad"} {
			if isLoopbackOrigin(badOrigin) {
				t.Errorf("expected origin %q to be rejected", badOrigin)
			}
		}
	})
}

func TestServer_StageBDynamicHydrationAssets(t *testing.T) {
	srv := newTestServer(t)

	t.Run("IndexHTML_DynamicStageBContainersWithoutHardcodedDemoRemnants", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			`id="verify-policy-picker"`,
			`id="schema-pane-heading"`,
			`id="schema-count-badge"`,
			`id="schema-tree-list"`,
			`id="fixture-assertions-meta"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("expected index.html to contain %q", want)
			}
		}
		for _, forbid := range []string{
			`id="btn-pol-valid"`,
			`id="btn-pol-broken"`,
			`Provider Schema Tree · multicloud_schema.json`,
			`compliant_plan.json`,
			`non_compliant_plan.json`,
		} {
			if strings.Contains(body, forbid) {
				t.Errorf("expected index.html NOT to contain hardcoded Stage B remnant %q", forbid)
			}
		}
	})

	t.Run("AppJS_StageBLazySchemaAndPolicyHydration", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/app.js", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		js := rec.Body.String()
		for _, want := range []string{
			"/api/workspace?include_schemas=true",
			"/api/verify",
			"verify-policy-picker",
			"renderSchemaExplorer",
			"renderFixtureAssertions",
			"invalid_path",
		} {
			if !strings.Contains(js, want) {
				t.Errorf("expected app.js to contain %q", want)
			}
		}
	})
}

func TestServer_CompactHeaderDrawerPresetsAndDynamicVerdictCTA(t *testing.T) {
	htmlBytes, err := staticEmbedFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatalf("reading embedded static/index.html: %v", err)
	}
	jsBytes, err := staticEmbedFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("reading embedded static/app.js: %v", err)
	}

	html := string(htmlBytes)
	js := string(jsBytes)

	t.Run("DemoPresetsMovedFromHeaderToDrawer", func(t *testing.T) {
		headerStart := strings.Index(html, `<header class="top-ledger-bar">`)
		headerEnd := strings.Index(html, `</header>`)
		if headerStart == -1 || headerEnd == -1 || headerEnd <= headerStart {
			t.Fatal("could not locate <header class=\"top-ledger-bar\"> block in index.html")
		}
		headerHTML := html[headerStart:headerEnd]
		if strings.Contains(headerHTML, `state-switcher-cell`) || strings.Contains(headerHTML, `data-set-state=`) {
			t.Error("expected header.top-ledger-bar not to contain demo state preset buttons")
		}

		drawerStart := strings.Index(html, `id="workspace-loader-drawer"`)
		mainStart := strings.Index(html, `<main class="stage-viewport"`)
		if drawerStart == -1 || mainStart == -1 || mainStart <= drawerStart {
			t.Fatal("could not locate #workspace-loader-drawer block in index.html")
		}
		drawerHTML := html[drawerStart:mainStart]
		for _, preset := range []string{
			`data-set-state="empty"`,
			`data-set-state="violations-detected"`,
			`data-set-state="fail-open-caught"`,
			`data-set-state="enforce-ready"`,
		} {
			if !strings.Contains(drawerHTML, preset) {
				t.Errorf("expected #workspace-loader-drawer to host preset %s", preset)
			}
		}
	})

	t.Run("DynamicVerdictRemediateCTA", func(t *testing.T) {
		if !strings.Contains(html, `id="btn-verdict-remediate" data-goto-view="remediate"`) {
			t.Error("expected stable ID #btn-verdict-remediate on verdict remediation button")
		}
		for _, want := range []string{
			"function updateVerdictRemediateButton(",
			"document.getElementById('btn-verdict-remediate')",
			"Manual ",
			"No Patches Staged",
		} {
			if !strings.Contains(js, want) {
				t.Errorf("expected app.js to contain %q", want)
			}
		}
	})
}

