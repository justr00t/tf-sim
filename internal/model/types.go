package model

import (
	"context"
	"io"
)

// ResourceChange represents a single cloud-agnostic resource mutation extracted from a Terraform plan.
type ResourceChange struct {
	Address       string         `json:"address"`                 // e.g., "module.db.aws_s3_bucket.logs"
	ModuleAddress string         `json:"module_address"`          // e.g., "module.db"
	Type          string         `json:"type"`                    // e.g., "aws_s3_bucket", "azurerm_storage_account", "google_storage_bucket"
	Name          string         `json:"name"`                    // e.g., "logs"
	ProviderName  string         `json:"provider_name"`           // e.g., "registry.terraform.io/hashicorp/aws"
	Actions       []string       `json:"actions"`                 // e.g., ["create"], ["update"], ["delete"]
	Before        map[string]any `json:"before"`                  // Resolved attributes prior to change
	After         map[string]any `json:"after"`                   // Resolved attributes after change
	AfterUnknown  any            `json:"after_unknown,omitempty"` // Structural unknown-value mask (map[string]any, []any, bool, or nil)
}

// PlanSnapshot represents metadata + extracted resource changes for a single Terraform plan execution.
type PlanSnapshot struct {
	SnapshotID      string           `json:"snapshot_id"`
	RepoName        string           `json:"repo_name"`
	TerraformVer    string           `json:"terraform_version,omitempty"`
	SourcePath      string           `json:"source_path"`
	ResourceChanges []ResourceChange `json:"resource_changes"`
}

// ResourceSchema represents the valid attributes and nested blocks for a single Terraform resource type.
type ResourceSchema struct {
	ResourceType string                    `json:"resource_type"`
	NestingMode  string                    `json:"nesting_mode,omitempty"` // "single", "list", "set", "map", "group"
	Attributes   map[string]AttributeDef   `json:"attributes"`
	NestedBlocks map[string]ResourceSchema `json:"nested_blocks,omitempty"`
}

// AttributeDef describes an individual attribute within a resource or nested block.
type AttributeDef struct {
	Name             string                  `json:"name"`
	Type             string                  `json:"type"` // "string", "bool", "number", "list", "map", "object", "dynamic"
	Optional         bool                    `json:"optional"`
	Required         bool                    `json:"required"`
	Computed         bool                    `json:"computed"`
	ElementType      *AttributeDef           `json:"element_type,omitempty"`
	ObjectAttributes map[string]AttributeDef `json:"object_attributes,omitempty"`
}

// ProviderSchemaMap maps a Terraform resource type (e.g. "aws_s3_bucket") to its schema definition.
type ProviderSchemaMap map[string]ResourceSchema

// SchemaDiagnostic represents a static analysis finding in a Rego policy.
type SchemaDiagnostic struct {
	PolicyFile   string `json:"policy_file"`
	Line         int    `json:"line"`
	ResourceType string `json:"resource_type,omitempty"`
	InvalidPath  string `json:"invalid_path,omitempty"`
	Message      string `json:"message"`
	Severity     string `json:"severity"` // "ERROR" | "WARNING"
}

// VerificationResult is returned by ASTVerifier.VerifyPolicy.
type VerificationResult struct {
	PolicyPath  string             `json:"policy_path"`
	PackageName string             `json:"package_name"`
	Valid       bool               `json:"valid"`
	Diagnostics []SchemaDiagnostic `json:"diagnostics"`
}

// RemediationSpec describes a deterministic HCL attribute fix emitted by a Rego deny rule.
type RemediationSpec struct {
	AttributePath []string `json:"attribute_path"`  // e.g., ["server_side_encryption_configuration", "rule", "bucket_key_enabled"]
	SuggestedVal  any      `json:"suggested_value"` // string, bool, number
	Description   string   `json:"description"`
}

// Canonical policy violation severity constants.
const (
	SeverityLow      = "LOW"
	SeverityMedium   = "MEDIUM"
	SeverityHigh     = "HIGH"
	SeverityCritical = "CRITICAL"
)

// WaiverStatus indicates whether a matched policy exception is active or expired.
type WaiverStatus string

const (
	WaiverStatusActive  WaiverStatus = "active"
	WaiverStatusExpired WaiverStatus = "expired"
)

// WaiverInfo records metadata from a matched policy exception/waiver entry.
type WaiverInfo struct {
	Status          WaiverStatus `json:"status"`                     // "active" or "expired"
	RuleID          string       `json:"rule_id"`                    // Matched exception rule_id
	ResourcePattern string       `json:"resource_address"`           // Matched exception resource_address pattern
	Repo            string       `json:"repo,omitempty"`             // Optional repo scope from exception
	Reason          string       `json:"reason,omitempty"`           // Optional human justification
	Expires         string       `json:"expires,omitempty"`          // Optional YYYY-MM-DD UTC expiration date
	Note            string       `json:"note,omitempty"`             // Formatted status note (always populated on expired waivers)
}

// PolicyViolation represents a single non-compliant resource flagged during policy evaluation.
type PolicyViolation struct {
	RuleID          string           `json:"rule_id"`
	Severity        string           `json:"severity"` // "CRITICAL", "HIGH", "MEDIUM", "LOW"
	Message         string           `json:"message"`
	ResourceAddress string           `json:"resource_address"` // e.g., "azurerm_storage_account.main"
	ResourceType    string           `json:"resource_type"`    // e.g., "azurerm_storage_account"
	ResourceName    string           `json:"resource_name"`    // e.g., "main"
	Remediation     *RemediationSpec `json:"remediation,omitempty"`
	Waiver          *WaiverInfo      `json:"waiver,omitempty"`
}

// EvalResult summarizes policy evaluation against a single PlanSnapshot.
type EvalResult struct {
	SnapshotID       string            `json:"snapshot_id"`
	RepoName         string            `json:"repo_name"`
	TotalResources   int               `json:"total_resources"`
	Passed           bool              `json:"passed"`
	FailOnSeverity   string            `json:"fail_on_severity,omitempty"`
	FailOnWarn       bool              `json:"fail_on_warn,omitempty"`
	Violations       []PolicyViolation `json:"violations"`
	Warnings         []PolicyViolation `json:"warnings,omitempty"`
	WaivedViolations []PolicyViolation `json:"waived_violations,omitempty"`
	WaivedWarnings   []PolicyViolation `json:"waived_warnings,omitempty"`
}

// RepoImpact summarizes how a proposed policy affects a specific repository's historical plans.
type RepoImpact struct {
	RepoName          string            `json:"repo_name"`
	TotalPlansTested  int               `json:"total_plans_tested"`
	BlockedPlansCount int               `json:"blocked_plans_count"`
	WarnedPlansCount  int               `json:"warned_plans_count,omitempty"`
	Violations        []PolicyViolation `json:"violations"`
	Warnings          []PolicyViolation `json:"warnings,omitempty"`
	WaivedViolations  []PolicyViolation `json:"waived_violations,omitempty"`
	WaivedWarnings    []PolicyViolation `json:"waived_warnings,omitempty"`
}

// BlastRadiusReport aggregates the cross-repo impact of flipping a policy to "deny" mode.
type BlastRadiusReport struct {
	PolicyPath            string         `json:"policy_path"`
	FailOnSeverity        string         `json:"fail_on_severity,omitempty"`
	FailOnWarn            bool           `json:"fail_on_warn,omitempty"`
	TotalReposAnalyzed    int            `json:"total_repos_analyzed"`
	ImpactedReposCount    int            `json:"impacted_repos_count"`
	TotalPlansAnalyzed    int            `json:"total_plans_analyzed"`
	BlockedPlansCount     int            `json:"blocked_plans_count"`
	WarnedPlansCount      int            `json:"warned_plans_count,omitempty"`
	TotalResources        int            `json:"total_resources"`
	TotalViolations       int            `json:"total_violations"`
	TotalWarnings         int            `json:"total_warnings,omitempty"`
	WaivedViolationsCount int            `json:"waived_violations_count,omitempty"`
	WaivedWarningsCount   int            `json:"waived_warnings_count,omitempty"`
	BreakdownByProvider   map[string]int `json:"breakdown_by_provider"`
	RepoImpacts           []RepoImpact   `json:"repo_impacts"`
}

// RemediationPatch contains the surgical HCL mutation and unified diff for a violated resource.
type RemediationPatch struct {
	FilePath        string `json:"file_path"`
	ResourceAddress string `json:"resource_address"`
	RuleID          string `json:"rule_id,omitempty"`
	OriginalHCL     string `json:"original_hcl"`
	PatchedHCL      string `json:"patched_hcl"`
	UnifiedDiff     string `json:"unified_diff"`
}

// RemediationSkipReason identifies why a PolicyViolation was skipped for manual review instead of auto-patched.
type RemediationSkipReason string

const (
	SkipReasonMissingRemediationMetadata RemediationSkipReason = "missing_remediation_metadata"
	SkipReasonExternalModuleSource       RemediationSkipReason = "external_module_source"
	SkipReasonUnresolvedLocalModule      RemediationSkipReason = "unresolved_local_module"
	SkipReasonPathTraversalBlocked       RemediationSkipReason = "path_traversal_blocked"
	SkipReasonResourceBlockNotFound      RemediationSkipReason = "resource_block_not_found"
	SkipReasonUnsupportedExpression      RemediationSkipReason = "unsupported_expression"
	SkipReasonInvalidResourceAddress     RemediationSkipReason = "invalid_resource_address"
)

// RemediationDiagnostic explains why a specific PolicyViolation was not auto-patched.
type RemediationDiagnostic struct {
	RuleID          string                `json:"rule_id"`
	Severity        string                `json:"severity"`
	ResourceAddress string                `json:"resource_address"`
	ResourceType    string                `json:"resource_type,omitempty"`
	ResourceName    string                `json:"resource_name,omitempty"`
	Reason          RemediationSkipReason `json:"reason"`
	FilePath        string                `json:"file_path,omitempty"`
	ModuleSource    string                `json:"module_source,omitempty"`
	AttributePath   []string              `json:"attribute_path,omitempty"`
	Detail          string                `json:"detail"`
	Guidance        string                `json:"guidance"`
}

// RemediationSummary provides deterministic aggregate counts for a RemediationReport.
type RemediationSummary struct {
	TotalViolations int            `json:"total_violations"`
	PatchedCount    int            `json:"patched_count"`
	SkippedCount    int            `json:"skipped_count"`
	ByReason        map[string]int `json:"by_reason"`
}

// RemediationReport encapsulates surgical HCL patches, skipped diagnostics, and summary counts.
type RemediationReport struct {
	Patches []RemediationPatch      `json:"patches"`
	Skipped []RemediationDiagnostic `json:"skipped"`
	Summary RemediationSummary      `json:"summary"`
}

// PolicyContent represents an in-memory Rego policy source paired with its logical or filesystem path.
type PolicyContent struct {
	Path    string `json:"path"`
	Content []byte `json:"content"`
}

// PlanParser defines the contract for plan and provider schema parsing.
type PlanParser interface {
	ParsePlanFile(ctx context.Context, path string, repoName string) (*PlanSnapshot, error)
	LoadProviderSchemas(ctx context.Context, schemaPath string) (ProviderSchemaMap, error)
}

// ASTVerifier defines the contract for static Rego AST schema verification.
type ASTVerifier interface {
	VerifyPolicy(ctx context.Context, policyPath string, schemas ProviderSchemaMap) (*VerificationResult, error)
	VerifyPolicies(ctx context.Context, policyPaths []string, schemas ProviderSchemaMap) (*VerificationResult, error)
}

// ContentASTVerifier extends ASTVerifier with in-memory PolicyContent verification methods.
type ContentASTVerifier interface {
	ASTVerifier
	VerifyPolicyContents(ctx context.Context, policy PolicyContent, schemas ProviderSchemaMap) (*VerificationResult, error)
	VerifyPoliciesContents(ctx context.Context, policies []PolicyContent, schemas ProviderSchemaMap) (*VerificationResult, error)
}

// PolicyEvaluator defines the contract for running Rego policies against a PlanSnapshot.
type PolicyEvaluator interface {
	EvaluatePlan(ctx context.Context, policyPaths []string, snapshot *PlanSnapshot) (*EvalResult, error)
}

// ContentPolicyEvaluator extends PolicyEvaluator with in-memory PolicyContent evaluation.
type ContentPolicyEvaluator interface {
	PolicyEvaluator
	EvaluatePlanContents(ctx context.Context, policies []PolicyContent, snapshot *PlanSnapshot) (*EvalResult, error)
}

// BacktestRunner defines the contract for cross-repo blast-radius evaluation.
type BacktestRunner interface {
	RunBacktest(ctx context.Context, policyPaths []string, snapshots []*PlanSnapshot) (*BlastRadiusReport, error)
}

// ContentBacktestRunner extends BacktestRunner with in-memory PolicyContent backtesting.
type ContentBacktestRunner interface {
	BacktestRunner
	RunBacktestContents(ctx context.Context, policies []PolicyContent, snapshots []*PlanSnapshot) (*BlastRadiusReport, error)
}

// RemediationGenerator defines the contract for surgical HCL AST patching.
type RemediationGenerator interface {
	GeneratePatches(ctx context.Context, tfDir string, violations []PolicyViolation) ([]RemediationPatch, error)
}

// DetailedRemediationGenerator extends RemediationGenerator with structured skipped-violation diagnostics.
type DetailedRemediationGenerator interface {
	RemediationGenerator
	GenerateRemediationReport(ctx context.Context, tfDir string, violations []PolicyViolation) (*RemediationReport, error)
}

// ScrubSummary summarizes the streaming redaction and sanitization pass over a Terraform plan.
type ScrubSummary struct {
	FormatVersion         string `json:"format_version,omitempty"`
	TerraformVersion      string `json:"terraform_version,omitempty"`
	ResourceChangesCount  int    `json:"resource_changes_count"`
	RedactedByMaskCount   int    `json:"redacted_by_mask_count"`
	RedactedByKeyCount    int    `json:"redacted_by_key_count"`
	RedactedByValueCount  int    `json:"redacted_by_value_count"`
	TotalRedactedLeaves   int    `json:"total_redacted_leaves"`
	SkippedTopLevelFields int    `json:"skipped_top_level_fields"`
}

// PlanScrubber defines the contract for streaming sanitization of Terraform/OpenTofu JSON plans.
type PlanScrubber interface {
	ScrubStream(ctx context.Context, r io.Reader, w io.Writer) (*ScrubSummary, error)
	ScrubFile(ctx context.Context, inPath, outPath string) (*ScrubSummary, error)
}
