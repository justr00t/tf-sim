# Repository Guardrails, Architectural Invariants & Non-Goals

This document defines the strict scope and engineering boundaries for `justr00t/tf-sim`. All human and automated contributors (including autonomous PR agents) must adhere to these invariants.

---

## 1. Core Mandate

`tf-sim` is a **cloud-agnostic, local-first Terraform & OpenTofu policy lifecycle engine** focused on solving *Audit-to-Enforce Paralysis* through five deterministic stages:

1. **Verify (`verify`)**: Statically prove Rego v1 policies against `terraform providers schema -json` and pass/fail fixtures to eliminate silent fail-open typos.
2. **Backtest (`backtest`)**: Simulate org-wide blast radius concurrently across historical `terraform show -json` plan corpora.
3. **Evaluate (`eval`)**: Stream and enforce policies on single plans in CI/CD with deterministic exit codes and SARIF/Markdown/JSON/JUnit outputs.
4. **Remediate (`remediate`)**: Generate surgical, comment-preserving HCL patches (`hclwrite`) and unified `.patch` diffs—or emit one of the 7 deterministic skip diagnostics when a resource cannot be safely auto-patched.
5. **Scrub (`scrub`)**: Sanitize `plan.json` client-side by stripping state/config bloat and redacting sensitive values while preserving `after_unknown` masks and 100% policy verdict parity.

---

## 2. Non-Negotiable Architectural Invariants

Every pull request **must** preserve the following guarantees:

* **Pure Go, Zero-Dependency Single Binary (`CGO_ENABLED=0`)**:
  * Must compile cleanly with `CGO_ENABLED=0` for `linux`, `darwin`, and `windows` (`amd64` and `arm64`).
  * No CGO, no external runtime binaries required for core commands, and no heavy transitive dependencies (e.g., cloud SDKs, container/OCI runtimes, or database drivers) added to `go.mod`.
* **Offline & Deterministic Execution**:
  * `verify`, `eval`, `backtest`, `remediate`, and `scrub` must never make outbound network calls or require cloud credentials.
  * OPA evaluation must keep restricted capabilities (blocking `http.send` and runtime/network built-ins).
  * Outputs (violations, warnings, diagnostics, patches, diffs, SARIF, JUnit, tables) must be deterministically sorted across OSes and runs.
* **Bounded Memory & Safe I/O**:
  * Plan parsing and scrubbing must remain streaming (`O(1)` over `prior_state` / `configuration` blobs).
  * All file reads/writes must enforce path containment (`--repo-root` / `--tf-dir` / `WorkspaceDir`), reject symlink escapes, and keep bounded payload limits.
* **Fail-Closed Semantics & Exit Codes**:
  * Preserve deterministic CLI exit codes: `0` (`ExitOK`), `1` (`ExitViolation`), `2` (`ExitError`).
  * Unknown config/exception keys, expired waivers, and unrecognized severities must fail closed.
* **Deterministic AST-Only Remediation**:
  * HCL patches must be produced exclusively via `hashicorp/hcl/v2` (`hclsyntax` + `hclwrite`), preserving comments and formatting.
  * Never silently drop unpatchable violations and never use regex/string-replacement heuristics on `.tf` files; classify unpatchable cases into explicit `RemediationDiagnostic` skip reasons.
* **Zero-Build Embedded Web Workbench (`tf-sim serve`)**:
  * Frontend assets in `internal/server/static/` (`index.html`, `styles.css`, `app.js`) must remain vanilla HTML/CSS/JS compiled via `//go:embed` with **no** Node build step, React/Vue/Tailwind migration, or external CDN dependencies.
  * Preserve the 3-stage editorial ledger layout (**Stage A: Backtest**, **Stage B: Policy & Schema Studio**, **Stage C: HCL Remediation**) and localhost-only default binding (`127.0.0.1:8080`) with read-only `GET` endpoints and explicit `--allow-write` gating.

---

## 3. Explicit Non-Goals (Out of Scope)

Do **not** open PRs that move `tf-sim` into any of the following territories:

1. **No Generic Static `.tf` Vulnerability Scanner**: Do not bypass `terraform show -json` plan evaluation to build a raw HCL static linter or bulk-import hundreds of low-signal Checkov/Trivy/tfsec-style rules.
2. **No Multi-Tenant SaaS / Backend Infrastructure in This Repo**: Do not add user authentication, OAuth, RBAC, persistent databases (SQLite/Postgres), multi-tenant APIs, or billing into this OSS repository.
3. **No Cloud-Provider API Integrations or Policy Deployers**: Do not add AWS/Azure/GCP API clients, live drift fetching, or cloud-native policy deployment (AWS SCPs, Azure Policy, GCP Org Policy).
4. **No Remote Bundle Pullers / Registry Clients**: Do not add `oci://`, `git::`, or remote HTTP policy/data downloaders into the core CLI runtime.
5. **No LLM / Non-Deterministic Auto-Fixing**: Remediation must remain 100% deterministic and reproducible offline.

---

## 4. Starter Policy Pack (`policies/`) Boundaries

Changes to embedded starter packs (`policies/aws`, `policies/azure`, `policies/gcp`) must stay high-signal and curated:

* Add at most **1–2 high-consensus security/compliance rules per PR** (no bulk rule dumps).
* Every rule **must**:
  1. Use Rego v1 (`import rego.v1`) and handle `delete` actions and `after_unknown` computed attributes cleanly.
  2. Pass `tf-sim verify` against `testdata/schemas/starter_pack_schema.json`.
  3. Include a deterministic `remediation` metadata block where safely auto-patchable (or an explicit advisory rationale).
  4. Ship with passing and failing plan fixtures plus `.tf` remediation E2E tests.

---

## 5. PR Contract & Verification Gate

Before a PR is considered ready:

* `CGO_ENABLED=0 go build ./cmd/tf-sim`
* `go vet ./...`
* `CGO_ENABLED=0 go test ./...` (cross-platform safe for both Linux and Windows path/CRLF semantics)
* Any CLI flag, `.tf-sim.yaml` key, `TFSIM_*` env var, or exit-code change must stay in sync across `cmd/tf-sim/`, `action.yml`, `.github/action/`, `internal/server/static/` CLI previews, and `README.md`.
