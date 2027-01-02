package verifier_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/parser"
	"github.com/justr00t/tf-sim/internal/verifier"
)

func TestVerifyPolicy_ValidMultiCloud(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	v := verifier.NewVerifier()

	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil VerificationResult")
	}
	if !res.Valid {
		t.Errorf("expected Valid == true, got false with diagnostics: %+v", res.Diagnostics)
	}
	if len(res.Diagnostics) != 0 {
		t.Errorf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
	if res.PackageName != "tfsim" {
		t.Errorf("expected PackageName == 'tfsim', got %q", res.PackageName)
	}
	if res.PolicyPath != policyPath {
		t.Errorf("expected PolicyPath == %q, got %q", policyPath, res.PolicyPath)
	}
}

func TestVerifyPolicy_CatchFailOpenTypos(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policyPath := filepath.Join("..", "..", "testdata", "policies", "broken_fail_open.rego")
	v := verifier.NewVerifier()

	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res == nil {
		t.Fatal("expected non-nil VerificationResult")
	}
	if res.Valid {
		t.Fatalf("expected Valid == false for broken policy with fail-open typos, got true")
	}
	if len(res.Diagnostics) < 2 {
		t.Fatalf("expected at least 2 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}

	var foundAzureTypo, foundAwsTypo bool
	for _, diag := range res.Diagnostics {
		if diag.ResourceType == "azurerm_storage_account" && diag.InvalidPath == "https_only_enabled" {
			foundAzureTypo = true
			if diag.Severity != "ERROR" {
				t.Errorf("expected Severity == ERROR for azure typo, got %q", diag.Severity)
			}
			if diag.Line != 14 {
				t.Errorf("expected line 14 for azure typo, got line %d", diag.Line)
			}
			if !strings.Contains(diag.Message, "https_only_enabled") {
				t.Errorf("expected message to mention 'https_only_enabled', got %q", diag.Message)
			}
		}
		if diag.ResourceType == "aws_s3_bucket" && diag.InvalidPath == "invalid_encrypt" {
			foundAwsTypo = true
			if diag.Severity != "ERROR" {
				t.Errorf("expected Severity == ERROR for aws typo, got %q", diag.Severity)
			}
			if diag.Line != 30 {
				t.Errorf("expected line 30 for aws typo, got line %d", diag.Line)
			}
			if !strings.Contains(diag.Message, "invalid_encrypt") {
				t.Errorf("expected message to mention 'invalid_encrypt', got %q", diag.Message)
			}
		}
	}

	if !foundAzureTypo {
		t.Errorf("did not find expected diagnostic for azurerm_storage_account.https_only_enabled; diagnostics: %+v", res.Diagnostics)
	}
	if !foundAwsTypo {
		t.Errorf("did not find expected diagnostic for aws_s3_bucket.invalid_encrypt; diagnostics: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicy_UnknownResourceType(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_nonexistent_bucket"
	rc.change.after.foo == true
	violation := {
		"rule_id": "UNKNOWN-001",
		"severity": "HIGH",
		"message": "test unknown",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "unknown_type.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Errorf("expected Valid == false for unknown resource type, got true")
	}

	var foundUnknownType bool
	for _, diag := range res.Diagnostics {
		if diag.ResourceType == "aws_nonexistent_bucket" && strings.Contains(strings.ToLower(diag.Message), "unknown resource type") {
			foundUnknownType = true
			if diag.Severity != "ERROR" {
				t.Errorf("expected Severity == ERROR for unknown resource type, got %q", diag.Severity)
			}
		}
	}
	if !foundUnknownType {
		t.Errorf("expected diagnostic mentioning unknown resource type 'aws_nonexistent_bucket', got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicy_MissingEnforcementEntrypoint(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

helper_func if {
	true
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "no_entrypoint.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Errorf("expected Valid == false for policy missing deny/violation rules, got true")
	}

	var foundEntrypointDiag bool
	for _, diag := range res.Diagnostics {
		msg := strings.ToLower(diag.Message)
		if strings.Contains(msg, "deny") && strings.Contains(msg, "violation") {
			foundEntrypointDiag = true
			if diag.Severity != "ERROR" {
				t.Errorf("expected Severity == ERROR, got %q", diag.Severity)
			}
		}
	}
	if !foundEntrypointDiag {
		t.Errorf("expected diagnostic mentioning missing 'deny' or 'violation' entrypoint, got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicy_SyntaxError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "syntax_error.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Errorf("expected Valid == false for syntax error, got true")
	}
	if len(res.Diagnostics) == 0 {
		t.Fatalf("expected diagnostics for syntax error, got 0")
	}

	firstDiag := res.Diagnostics[0]
	if firstDiag.Severity != "ERROR" {
		t.Errorf("expected Severity == ERROR for syntax error, got %q", firstDiag.Severity)
	}
	if firstDiag.Line <= 0 {
		t.Errorf("expected positive line number for syntax error, got %d", firstDiag.Line)
	}
	if firstDiag.Message == "" {
		t.Errorf("expected non-empty message for syntax error")
	}
}

func TestVerifyPolicy_UnboundVariable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	x == 1
	violation := {
		"rule_id": "UNBOUND-001",
		"severity": "HIGH",
		"message": "unbound variable test",
		"resource_address": "test",
		"resource_type": "test",
		"resource_name": "test",
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "unbound_var.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Errorf("expected Valid == false for unbound variable, got true")
	}
	if len(res.Diagnostics) == 0 {
		t.Fatalf("expected diagnostics for unbound variable, got 0")
	}

	var foundUnboundDiag bool
	for _, diag := range res.Diagnostics {
		msg := strings.ToLower(diag.Message)
		if strings.Contains(msg, "unsafe") || strings.Contains(msg, "unbound") || strings.Contains(msg, "x") {
			foundUnboundDiag = true
			if diag.Severity != "ERROR" {
				t.Errorf("expected Severity == ERROR for compiler error, got %q", diag.Severity)
			}
		}
	}
	if !foundUnboundDiag {
		t.Errorf("expected diagnostic mentioning unsafe/unbound variable 'x', got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicy_EmptySchemaMap(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	emptySchemas := model.ProviderSchemaMap{}
	v := verifier.NewVerifier()

	res, err := v.VerifyPolicy(ctx, policyPath, emptySchemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if !res.Valid {
		t.Errorf("expected Valid == true when schemas are empty, got false with diagnostics: %+v", res.Diagnostics)
	}
	if len(res.Diagnostics) != 0 {
		t.Errorf("expected 0 diagnostics with empty schemas, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
}

func TestVerifyPolicy_ContextCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	v := verifier.NewVerifier()

	_, err := v.VerifyPolicy(ctx, policyPath, model.ProviderSchemaMap{})
	if err == nil {
		t.Fatal("expected error with cancelled context, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected error to be context.Canceled, got %v", err)
	}
}

func TestVerifyPolicy_NonexistentFile(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policyPath := filepath.Join(t.TempDir(), "nonexistent_policy.rego")
	v := verifier.NewVerifier()

	_, err := v.VerifyPolicy(ctx, policyPath, model.ProviderSchemaMap{})
	if err == nil {
		t.Fatal("expected error reading nonexistent policy file, got nil")
	}
}

func TestVerifyPolicy_MapObjectDynamicChildAccess(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after.tags.Environment != "prod"
	rc.change.after.tags["CostCenter"] != "cc-100"
	violation := {
		"rule_id": "AWS-TAGS-001",
		"severity": "MEDIUM",
		"message": "missing required tags",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after.tags.Environment != "prod"
	rc.change.after.tags["CostCenter"] != "cc-200"
	violation := {
		"rule_id": "AZURE-TAGS-001",
		"severity": "MEDIUM",
		"message": "missing required tags",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "google_storage_bucket"
	t := rc.change.after.labels
	t.team == "ml"
	violation := {
		"rule_id": "GCP-LABELS-001",
		"severity": "LOW",
		"message": "ml team label check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "map_child_access.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if !res.Valid {
		t.Errorf("expected Valid == true for map child key access, got false with diagnostics: %+v", res.Diagnostics)
	}
	if len(res.Diagnostics) != 0 {
		t.Errorf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
}

func TestVerifyPolicy_MultiTypeRule_ValidSharedAttribute(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type in ["aws_s3_bucket", "azurerm_storage_account"]
	rc.change.after.tags.Environment == "prod"
	violation := {
		"rule_id": "MULTI-ARRAY-001",
		"severity": "MEDIUM",
		"message": "shared tags check via array literal",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type in {"aws_s3_bucket", "azurerm_storage_account"}
	rc.change.after.tags.Environment == "prod"
	violation := {
		"rule_id": "MULTI-SET-001",
		"severity": "MEDIUM",
		"message": "shared tags check via set literal",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "multi_type_valid.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if !res.Valid {
		t.Errorf("expected Valid == true for valid shared attribute across multi-type rules, got false with diagnostics: %+v", res.Diagnostics)
	}
	if len(res.Diagnostics) != 0 {
		t.Errorf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
}

func TestVerifyPolicy_MultiTypeRule_HelperPropagation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type in ["aws_s3_bucket", "azurerm_storage_account"]
	has_required_tags(rc)
	violation := {
		"rule_id": "MULTI-HELPER-001",
		"severity": "HIGH",
		"message": "helper propagation test",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

has_required_tags(rc) if {
	rc.change.after.invalid_helper_attr == true
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "multi_type_helper.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected Valid == false when helper accesses invalid attribute, got true")
	}

	var foundAWS, foundAzure bool
	for _, diag := range res.Diagnostics {
		if diag.InvalidPath == "invalid_helper_attr" && diag.Severity == "ERROR" {
			switch diag.ResourceType {
			case "aws_s3_bucket":
				foundAWS = true
			case "azurerm_storage_account":
				foundAzure = true
			}
		}
	}
	if !foundAWS {
		t.Errorf("expected ERROR diagnostic for aws_s3_bucket.invalid_helper_attr inside helper rule, got: %+v", res.Diagnostics)
	}
	if !foundAzure {
		t.Errorf("expected ERROR diagnostic for azurerm_storage_account.invalid_helper_attr inside helper rule, got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicy_DynamicAndObjectSchemaAttributes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	schemas := model.ProviderSchemaMap{
		"kubernetes_manifest": {
			ResourceType: "kubernetes_manifest",
			Attributes: map[string]model.AttributeDef{
				"custom_obj": {
					Name:     "custom_obj",
					Type:     "object",
					Optional: true,
				},
				"manifest": {
					Name:     "manifest",
					Type:     "dynamic",
					Required: true,
				},
			},
		},
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "kubernetes_manifest"
	rc.change.after.custom_obj.nested.field == "expected"
	rc.change.after.manifest.metadata.name == "my-app"
	violation := {
		"rule_id": "K8S-OBJ-DYN-001",
		"severity": "HIGH",
		"message": "object and dynamic nested traversal",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "dynamic_object_schema.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if !res.Valid {
		t.Errorf("expected Valid == true for object and dynamic attributes without NestedBlocks, got false with diagnostics: %+v", res.Diagnostics)
	}
	if len(res.Diagnostics) != 0 {
		t.Errorf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
}

func TestVerifyPolicy_MultiTypeRule_InvalidAttrOnFirstOrSecondType(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type in ["aws_s3_bucket", "azurerm_storage_account"]
	rc.change.after.https_traffic_only_enabled == false
	rc.change.after.bucket == "my-bucket"
	violation := {
		"rule_id": "MULTI-INVALID-001",
		"severity": "HIGH",
		"message": "cross-type invalid attribute check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "multi_type_invalid_both.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected Valid == false when attributes are invalid on first or second resource type, got true")
	}

	var foundInvalidOnFirst, foundInvalidOnSecond bool
	for _, diag := range res.Diagnostics {
		if diag.Severity != "ERROR" {
			continue
		}
		if diag.ResourceType == "aws_s3_bucket" && diag.InvalidPath == "https_traffic_only_enabled" {
			foundInvalidOnFirst = true
		}
		if diag.ResourceType == "azurerm_storage_account" && diag.InvalidPath == "bucket" {
			foundInvalidOnSecond = true
		}
	}

	if !foundInvalidOnFirst {
		t.Errorf("expected ERROR diagnostic for https_traffic_only_enabled on aws_s3_bucket, got: %+v", res.Diagnostics)
	}
	if !foundInvalidOnSecond {
		t.Errorf("expected ERROR diagnostic for bucket on azurerm_storage_account, got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicy_MultiTypeRule_SetLiteral_InvalidAttr(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type in {"aws_s3_bucket", "google_storage_bucket"}
	rc.change.after.uniform_bucket_level_access == false
	violation := {
		"rule_id": "MULTI-SET-INVALID-001",
		"severity": "HIGH",
		"message": "set literal invalid attr check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "multi_type_set_invalid.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected Valid == false when set literal rule accesses attribute missing on aws_s3_bucket, got true")
	}

	var foundAWS bool
	for _, diag := range res.Diagnostics {
		if diag.ResourceType == "aws_s3_bucket" && diag.InvalidPath == "uniform_bucket_level_access" && diag.Severity == "ERROR" {
			foundAWS = true
		}
		if diag.ResourceType == "google_storage_bucket" && diag.InvalidPath == "uniform_bucket_level_access" {
			t.Errorf("unexpected diagnostic for uniform_bucket_level_access on google_storage_bucket: %+v", diag)
		}
	}
	if !foundAWS {
		t.Errorf("expected ERROR diagnostic for uniform_bucket_level_access on aws_s3_bucket, got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicy_MapTypoAndPrimitiveChildAccess(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after.tgas.Environment == "prod"
	rc.change.after.bucket.sub_field == "invalid"
	violation := {
		"rule_id": "AWS-TYPO-PRIMITIVE-001",
		"severity": "HIGH",
		"message": "map typo and primitive child access",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "map_typo_primitive_child.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected Valid == false for map typo and primitive child access, got true")
	}

	var foundTgasTypo, foundBucketPrimitive bool
	for _, diag := range res.Diagnostics {
		if diag.ResourceType == "aws_s3_bucket" && diag.InvalidPath == "tgas" && diag.Severity == "ERROR" {
			if strings.Contains(diag.Message, "does not exist") {
				foundTgasTypo = true
			}
		}
		if diag.ResourceType == "aws_s3_bucket" && diag.InvalidPath == "bucket" && diag.Severity == "ERROR" {
			if strings.Contains(diag.Message, "is not a nested block") {
				foundBucketPrimitive = true
			}
		}
	}

	if !foundTgasTypo {
		t.Errorf("expected ERROR diagnostic for InvalidPath 'tgas' ('does not exist'), got: %+v", res.Diagnostics)
	}
	if !foundBucketPrimitive {
		t.Errorf("expected ERROR diagnostic for InvalidPath 'bucket' ('is not a nested block'), got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicy_RemediationAttributePath_Valid(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

# 1. Inline remediation.attribute_path in rule body (nested blocks + leaf attribute)
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after.bucket == "my-bucket"
	violation := {
		"rule_id": "AWS-S3-REM-VALID-001",
		"severity": "HIGH",
		"message": "inline body nested remediation path",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": [
				"server_side_encryption_configuration",
				"rule",
				"apply_server_side_encryption_by_default",
				"sse_algorithm",
			],
			"suggested_value": "aws:kms",
		},
	}
}

# 2. Inline remediation.attribute_path directly in rule head
deny contains {
	"rule_id": "AZURE-HTTPS-REM-VALID-001",
	"severity": "HIGH",
	"message": "inline head top-level remediation path",
	"resource_address": rc.address,
	"resource_type": rc.type,
	"resource_name": rc.name,
	"remediation": {
		"attribute_path": ["https_traffic_only_enabled"],
		"suggested_value": true,
	},
} if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after.https_traffic_only_enabled == false
}

# 3. Remediation via local variables (rem := {...} and path := [...]) and under a map attribute
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after.tags.Environment != "prod"
	path := ["tags", "Environment"]
	rem := {
		"attribute_path": path,
		"suggested_value": "prod",
	}
	violation := {
		"rule_id": "AWS-TAGS-REM-VALID-001",
		"severity": "MEDIUM",
		"message": "local variable map remediation path",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": rem,
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "remediation_valid.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if !res.Valid {
		t.Errorf("expected Valid == true for valid remediation attribute_path forms, got false with diagnostics: %+v", res.Diagnostics)
	}
	if len(res.Diagnostics) != 0 {
		t.Errorf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
}

func TestVerifyPolicies_MultiFile_ValidWithSharedHelpers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	helpersContent := `package tfsim

import rego.v1

is_delete(rc) if {
	rc.change.actions == ["delete"]
}

has_s3_encryption(rc) if {
	some ssec in rc.change.after.server_side_encryption_configuration
	some r in ssec.rule
	some d in r.apply_server_side_encryption_by_default
	d.sse_algorithm in ["aws:kms", "AES256"]
}
`

	rulesContent := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	not is_delete(rc)
	not has_s3_encryption(rc)
	violation := {
		"rule_id": "AWS-S3-MULTI-001",
		"severity": "HIGH",
		"message": "S3 bucket missing server-side encryption",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": [
				"server_side_encryption_configuration",
				"rule",
				"apply_server_side_encryption_by_default",
				"sse_algorithm",
			],
			"suggested_value": "aws:kms",
		},
	}
}
`
	tmpDir := t.TempDir()
	helpersPath := filepath.Join(tmpDir, "helpers.rego")
	rulesPath := filepath.Join(tmpDir, "rules.rego")
	if err := os.WriteFile(helpersPath, []byte(helpersContent), 0644); err != nil {
		t.Fatalf("failed to write helpers.rego: %v", err)
	}
	if err := os.WriteFile(rulesPath, []byte(rulesContent), 0644); err != nil {
		t.Fatalf("failed to write rules.rego: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicies(ctx, []string{helpersPath, rulesPath}, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicies returned unexpected error: %v", err)
	}
	if !res.Valid {
		t.Errorf("expected Valid == true for valid multi-file policies, got false with diagnostics: %+v", res.Diagnostics)
	}
	if len(res.Diagnostics) != 0 {
		t.Errorf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
	if !strings.Contains(res.PolicyPath, helpersPath) || !strings.Contains(res.PolicyPath, rulesPath) {
		t.Errorf("expected PolicyPath to contain both %q and %q, got %q", helpersPath, rulesPath, res.PolicyPath)
	}
}

func TestVerifyPolicy_RemediationAttributePath_LeafIsNestedBlock(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after.bucket == "my-bucket"
	violation := {
		"rule_id": "AWS-S3-LEAF-BLOCK-001",
		"severity": "HIGH",
		"message": "leaf segment is nested block instead of attribute",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["server_side_encryption_configuration", "rule"],
			"suggested_value": "aws:kms",
		},
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "leaf_nested_block.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected Valid == false when remediation.attribute_path leaf is a nested block, got true")
	}

	var foundNestedBlockDiag bool
	for _, diag := range res.Diagnostics {
		if diag.ResourceType == "aws_s3_bucket" && diag.InvalidPath == "rule" && diag.Severity == "ERROR" {
			if strings.Contains(strings.ToLower(diag.Message), "nested block") {
				foundNestedBlockDiag = true
			}
		}
	}
	if !foundNestedBlockDiag {
		t.Errorf("expected ERROR diagnostic with InvalidPath == 'rule' mentioning 'nested block', got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicy_RemediationAttributePath_InRuleHeadAndLocalVars(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains {
	"rule_id": "AZURE-HEAD-TYPO-001",
	"severity": "HIGH",
	"message": "typo in rule head remediation",
	"resource_address": rc.address,
	"resource_type": rc.type,
	"resource_name": rc.name,
	"remediation": {
		"attribute_path": ["typo_in_head"],
		"suggested_value": true,
	},
} if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after.https_traffic_only_enabled == false
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after.bucket == "my-bucket"
	p := ["typo_in_var"]
	rem := {
		"attribute_path": p,
		"suggested_value": "aws:kms",
	}
	violation := {
		"rule_id": "AWS-VAR-TYPO-001",
		"severity": "HIGH",
		"message": "typo in local var remediation",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": rem,
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "head_and_local_vars_typo.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected Valid == false for remediation typos in head and local vars, got true")
	}

	var foundHeadTypo, foundVarTypo bool
	for _, diag := range res.Diagnostics {
		if diag.Severity != "ERROR" {
			continue
		}
		if diag.ResourceType == "azurerm_storage_account" && diag.InvalidPath == "typo_in_head" {
			foundHeadTypo = true
		}
		if diag.ResourceType == "aws_s3_bucket" && diag.InvalidPath == "typo_in_var" {
			foundVarTypo = true
		}
	}
	if !foundHeadTypo {
		t.Errorf("expected ERROR diagnostic for InvalidPath == 'typo_in_head', got: %+v", res.Diagnostics)
	}
	if !foundVarTypo {
		t.Errorf("expected ERROR diagnostic for InvalidPath == 'typo_in_var', got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicies_MultiFile_CrossFileHelperInvalidAttr(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	helpersContent := `package tfsim

import rego.v1

check_s3(rc) if {
	rc.change.after.nonexistent_helper_attr == true
}
`

	rulesContent := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	check_s3(rc)
	violation := {
		"rule_id": "AWS-CROSS-HELPER-001",
		"severity": "HIGH",
		"message": "cross-file helper check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	tmpDir := t.TempDir()
	helpersPath := filepath.Join(tmpDir, "helpers.rego")
	rulesPath := filepath.Join(tmpDir, "rules.rego")
	if err := os.WriteFile(helpersPath, []byte(helpersContent), 0644); err != nil {
		t.Fatalf("failed to write helpers.rego: %v", err)
	}
	if err := os.WriteFile(rulesPath, []byte(rulesContent), 0644); err != nil {
		t.Fatalf("failed to write rules.rego: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicies(ctx, []string{rulesPath, helpersPath}, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicies returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected Valid == false when cross-file helper accesses invalid attribute, got true")
	}

	var foundHelperDiag bool
	for _, diag := range res.Diagnostics {
		if diag.PolicyFile == helpersPath &&
			diag.ResourceType == "aws_s3_bucket" &&
			diag.InvalidPath == "nonexistent_helper_attr" &&
			diag.Severity == "ERROR" {
			foundHelperDiag = true
		}
	}
	if !foundHelperDiag {
		t.Errorf("expected ERROR diagnostic attributed to PolicyFile %q with ResourceType 'aws_s3_bucket' and InvalidPath 'nonexistent_helper_attr', got: %+v", helpersPath, res.Diagnostics)
	}
}

func TestVerifyPolicy_RemediationAttributePath_InvalidLeafAndIntermediate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after.bucket == "my-bucket"
	violation := {
		"rule_id": "AWS-S3-LEAF-TYPO-001",
		"severity": "HIGH",
		"message": "leaf typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": [
				"server_side_encryption_configuration",
				"rule",
				"apply_server_side_encryption_by_default",
				"sse_algo_typo",
			],
			"suggested_value": "aws:kms",
		},
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after.bucket == "my-bucket"
	violation := {
		"rule_id": "AWS-S3-INTERMEDIATE-TYPO-001",
		"severity": "HIGH",
		"message": "intermediate typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": [
				"server_side_encryption_config_typo",
				"rule",
				"sse_algorithm",
			],
			"suggested_value": "aws:kms",
		},
	}
}
`
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "invalid_leaf_and_intermediate.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected Valid == false for leaf and intermediate remediation path typos, got true")
	}

	var foundLeafTypo, foundIntermediateTypo bool
	for _, diag := range res.Diagnostics {
		if diag.ResourceType == "aws_s3_bucket" && diag.InvalidPath == "sse_algo_typo" && diag.Severity == "ERROR" {
			foundLeafTypo = true
			if diag.Line != 21 {
				t.Errorf("expected line 21 for 'sse_algo_typo', got line %d", diag.Line)
			}
		}
		if diag.ResourceType == "aws_s3_bucket" && diag.InvalidPath == "server_side_encryption_config_typo" && diag.Severity == "ERROR" {
			foundIntermediateTypo = true
			if diag.Line != 41 {
				t.Errorf("expected line 41 for 'server_side_encryption_config_typo', got line %d", diag.Line)
			}
		}
	}
	if !foundLeafTypo {
		t.Errorf("expected ERROR diagnostic for 'sse_algo_typo', got: %+v", res.Diagnostics)
	}
	if !foundIntermediateTypo {
		t.Errorf("expected ERROR diagnostic for 'server_side_encryption_config_typo', got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicies_EmptyPathsAndMissingSecondFile(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	v := verifier.NewVerifier()
	schemas := model.ProviderSchemaMap{}

	_, err := v.VerifyPolicies(ctx, []string{}, schemas)
	if err == nil {
		t.Fatal("expected error when policyPaths is empty, got nil")
	}
	if !strings.Contains(err.Error(), "at least one policy path must be provided") {
		t.Errorf("expected error to contain 'at least one policy path must be provided', got %q", err.Error())
	}

	validPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	missingPath := filepath.Join(t.TempDir(), "missing_second_file.rego")

	_, err = v.VerifyPolicies(ctx, []string{validPath, missingPath}, schemas)
	if err == nil {
		t.Fatal("expected error when second policy file does not exist, got nil")
	}
	if !strings.Contains(err.Error(), "stat policy file") {
		t.Errorf("expected error to contain 'stat policy file', got %q", err.Error())
	}
}

const compliantFixturePlanJSON = `{
  "format_version": "1.2",
  "terraform_version": "1.8.0",
  "resource_changes": [
    {
      "address": "azurerm_storage_account.compliant_lake",
      "mode": "managed",
      "type": "azurerm_storage_account",
      "name": "compliant_lake",
      "provider_name": "registry.terraform.io/hashicorp/azurerm",
      "change": {
        "actions": ["create"],
        "before": null,
        "after": {
          "name": "datalakeprod",
          "https_traffic_only_enabled": true
        }
      }
    }
  ]
}`

func TestVerifyPoliciesWithFixtures_ValidPolicyAndMatchingFixtures(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	tmpDir := t.TempDir()
	passPlan := filepath.Join(tmpDir, "compliant.json")
	if err := os.WriteFile(passPlan, []byte(compliantFixturePlanJSON), 0o600); err != nil {
		t.Fatalf("failed to write compliant fixture plan: %v", err)
	}

	failPlanAWS := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")
	failPlanAzure := filepath.Join("..", "..", "testdata", "plans", "repo_data_azure.json")

	v := verifier.NewVerifier()
	res, err := v.VerifyPoliciesWithFixtures(
		ctx,
		[]string{policyPath},
		schemas,
		[]string{passPlan},
		[]string{failPlanAWS, failPlanAzure},
	)
	if err != nil {
		t.Fatalf("VerifyPoliciesWithFixtures returned unexpected error: %v", err)
	}
	if !res.Valid {
		t.Errorf("expected Valid == true, got false with diagnostics: %+v", res.Diagnostics)
	}
	if len(res.Diagnostics) != 0 {
		t.Errorf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}

	// Backward compatibility when passFixturePaths and failFixturePaths are nil
	resNoFixtures, err := v.VerifyPoliciesWithFixtures(ctx, []string{policyPath}, schemas, nil, nil)
	if err != nil {
		t.Fatalf("VerifyPoliciesWithFixtures(nil, nil) returned unexpected error: %v", err)
	}
	if !resNoFixtures.Valid || len(resNoFixtures.Diagnostics) != 0 {
		t.Errorf("expected Valid == true with 0 diagnostics when fixtures are nil, got: %+v", resNoFixtures)
	}
}

func TestVerifyPoliciesWithFixtures_DirectoryFixtures(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	passDir := t.TempDir()
	for _, name := range []string{"pass_one.json", "pass_two.json"} {
		if err := os.WriteFile(filepath.Join(passDir, name), []byte(compliantFixturePlanJSON), 0o600); err != nil {
			t.Fatalf("failed to write %s: %v", name, err)
		}
	}
	failDir := filepath.Join("..", "..", "testdata", "plans")

	v := verifier.NewVerifier()
	res, err := v.VerifyPoliciesWithFixtures(
		ctx,
		[]string{policyPath},
		schemas,
		[]string{passDir},
		[]string{failDir},
	)
	if err != nil {
		t.Fatalf("VerifyPoliciesWithFixtures with directories returned unexpected error: %v", err)
	}
	if !res.Valid {
		t.Errorf("expected Valid == true for directory fixtures, got false with diagnostics: %+v", res.Diagnostics)
	}
	if len(res.Diagnostics) != 0 {
		t.Errorf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
}

func TestVerifyPoliciesWithFixtures_PassFixtureHasViolations(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policyPath := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	nonCompliantPlan := filepath.Join("..", "..", "testdata", "plans", "repo_payments_aws.json")

	v := verifier.NewVerifier()
	res, err := v.VerifyPoliciesWithFixtures(
		ctx,
		[]string{policyPath},
		model.ProviderSchemaMap{},
		[]string{nonCompliantPlan},
		nil,
	)
	if err != nil {
		t.Fatalf("VerifyPoliciesWithFixtures returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected Valid == false when pass fixture produces violations, got true")
	}

	var foundPassDiag bool
	for _, diag := range res.Diagnostics {
		if diag.ResourceType == "fixture:pass" && diag.Severity == "ERROR" {
			if strings.Contains(diag.Message, "AWS-S3-ENCRYPT-001") {
				foundPassDiag = true
			}
		}
	}
	if !foundPassDiag {
		t.Errorf("expected ERROR diagnostic with ResourceType 'fixture:pass' mentioning 'AWS-S3-ENCRYPT-001', got: %+v", res.Diagnostics)
	}
}

func TestVerifyPoliciesWithFixtures_FailFixturePassesSilently_CatchesFailOpen(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	failPlanAzure := filepath.Join("..", "..", "testdata", "plans", "repo_data_azure.json")

	t.Run("LogicalFailOpenPolicy_WithoutSchema", func(t *testing.T) {
		// Schema-valid attribute name, but logical fail-open bug (requires action == delete instead of not delete)
		logicalFailOpenRego := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.actions == ["delete"]
	rc.change.after.https_traffic_only_enabled == false
	violation := {
		"rule_id": "AZURE-INVERTED-001",
		"severity": "HIGH",
		"message": "inverted logic bug",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
		tmpDir := t.TempDir()
		policyPath := filepath.Join(tmpDir, "inverted_logic.rego")
		if err := os.WriteFile(policyPath, []byte(logicalFailOpenRego), 0o600); err != nil {
			t.Fatalf("failed to write inverted_logic.rego: %v", err)
		}

		v := verifier.NewVerifier()
		res, err := v.VerifyPoliciesWithFixtures(
			ctx,
			[]string{policyPath},
			model.ProviderSchemaMap{},
			nil,
			[]string{failPlanAzure},
		)
		if err != nil {
			t.Fatalf("VerifyPoliciesWithFixtures returned unexpected error: %v", err)
		}
		if res.Valid {
			t.Fatalf("expected Valid == false when fail fixture passes silently, got true")
		}

		var foundFailDiag bool
		for _, diag := range res.Diagnostics {
			if diag.ResourceType == "fixture:fail" && diag.Severity == "ERROR" && strings.Contains(diag.Message, "potential silent fail-open bug") {
				foundFailDiag = true
			}
		}
		if !foundFailDiag {
			t.Errorf("expected fixture:fail diagnostic mentioning 'potential silent fail-open bug', got: %+v", res.Diagnostics)
		}
	})

	t.Run("BrokenFailOpenPolicy_WithSchemaAndFailFixture", func(t *testing.T) {
		p := parser.NewParser()
		schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
		schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
		if err != nil {
			t.Fatalf("LoadProviderSchemas failed: %v", err)
		}

		brokenPolicyPath := filepath.Join("..", "..", "testdata", "policies", "broken_fail_open.rego")
		v := verifier.NewVerifier()
		res, err := v.VerifyPoliciesWithFixtures(
			ctx,
			[]string{brokenPolicyPath},
			schemas,
			nil,
			[]string{failPlanAzure},
		)
		if err != nil {
			t.Fatalf("VerifyPoliciesWithFixtures returned unexpected error: %v", err)
		}
		if res.Valid {
			t.Fatalf("expected Valid == false, got true")
		}

		var foundSchemaTypo, foundFixtureFail bool
		for _, diag := range res.Diagnostics {
			if diag.ResourceType == "azurerm_storage_account" && diag.InvalidPath == "https_only_enabled" {
				foundSchemaTypo = true
			}
			if diag.ResourceType == "fixture:fail" && strings.Contains(diag.Message, "potential silent fail-open bug") {
				foundFixtureFail = true
			}
		}
		if !foundSchemaTypo {
			t.Errorf("expected schema typo diagnostic for https_only_enabled, got: %+v", res.Diagnostics)
		}
		if !foundFixtureFail {
			t.Errorf("expected fixture:fail diagnostic proving broken_fail_open.rego failed open, got: %+v", res.Diagnostics)
		}
	})
}

func TestVerifyPoliciesWithFixtures_ErrorCases(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	validPolicy := filepath.Join("..", "..", "testdata", "policies", "storage_encryption.rego")
	v := verifier.NewVerifier()

	t.Run("NonexistentPassFixture", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "nonexistent_pass.json")
		_, err := v.VerifyPoliciesWithFixtures(ctx, []string{validPolicy}, model.ProviderSchemaMap{}, []string{missing}, nil)
		if err == nil {
			t.Fatal("expected error for nonexistent pass fixture file, got nil")
		}
	})

	t.Run("NonexistentFailFixture", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "nonexistent_fail.json")
		_, err := v.VerifyPoliciesWithFixtures(ctx, []string{validPolicy}, model.ProviderSchemaMap{}, nil, []string{missing})
		if err == nil {
			t.Fatal("expected error for nonexistent fail fixture file, got nil")
		}
	})

	t.Run("EmptyFixtureDirectory", func(t *testing.T) {
		emptyDir := t.TempDir()
		_, err := v.VerifyPoliciesWithFixtures(ctx, []string{validPolicy}, model.ProviderSchemaMap{}, []string{emptyDir}, nil)
		if err == nil || !strings.Contains(err.Error(), "contains no .json plan files") {
			t.Fatalf("expected error containing 'contains no .json plan files', got: %v", err)
		}
	})

	t.Run("MalformedJSONFixture", func(t *testing.T) {
		tmpDir := t.TempDir()
		badJSON := filepath.Join(tmpDir, "bad.json")
		if err := os.WriteFile(badJSON, []byte("{not valid json"), 0o600); err != nil {
			t.Fatalf("failed to write bad.json: %v", err)
		}
		_, err := v.VerifyPoliciesWithFixtures(ctx, []string{validPolicy}, model.ProviderSchemaMap{}, []string{badJSON}, nil)
		if err == nil {
			t.Fatal("expected error for malformed JSON fixture, got nil")
		}
	})

	t.Run("PolicyWithSyntaxOrEntrypointError_ReturnsInvalidResultNotRuntimeError", func(t *testing.T) {
		tmpDir := t.TempDir()
		passPlan := filepath.Join(tmpDir, "compliant.json")
		if err := os.WriteFile(passPlan, []byte(compliantFixturePlanJSON), 0o600); err != nil {
			t.Fatalf("failed to write compliant.json: %v", err)
		}

		noEntrypointPolicy := filepath.Join(tmpDir, "no_entrypoint.rego")
		content := "package tfsim\nimport rego.v1\nhelper if { true }\n"
		if err := os.WriteFile(noEntrypointPolicy, []byte(content), 0o600); err != nil {
			t.Fatalf("failed to write no_entrypoint.rego: %v", err)
		}

		res, err := v.VerifyPoliciesWithFixtures(ctx, []string{noEntrypointPolicy}, model.ProviderSchemaMap{}, []string{passPlan}, nil)
		if err != nil {
			t.Fatalf("expected nil operational error when policy lacks deny entrypoint, got: %v", err)
		}
		if res == nil || res.Valid {
			t.Fatalf("expected res.Valid == false for policy missing deny entrypoint, got: %+v", res)
		}
	})
}

func TestVerifyPolicy_AfterUnknown_ValidSchemaPaths(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.after_unknown.bucket == true
	some ssec in rc.change.after_unknown.server_side_encryption_configuration
	some r in ssec.rule
	r.bucket_key_enabled == true
	rc.change.after_unknown.tags.Environment == true
	au := rc.change.after_unknown
	au.bucket_prefix == true
	violation := {
		"rule_id": "AU-VALID-AWS",
		"severity": "LOW",
		"message": "valid aws after_unknown refs",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after_unknown.https_traffic_only_enabled == true
	violation := {
		"rule_id": "AU-VALID-AZURE",
		"severity": "LOW",
		"message": "valid azure after_unknown attr",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after_unknown == true
	violation := {
		"rule_id": "AU-VALID-ROOT",
		"severity": "LOW",
		"message": "valid root after_unknown bool",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	policyPath := filepath.Join(t.TempDir(), "valid_after_unknown.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Errorf("expected Valid == true with 0 diagnostics, got Valid=%v diagnostics=%+v", res.Valid, res.Diagnostics)
	}
}

func TestVerifyPolicy_AfterUnknown_CatchesFailOpenTypos(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	content := `package tfsim

import rego.v1

check_unknown(rc) if {
	rc.change.after_unknown.helper_typo == true
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after_unknown.https_only_enabled == true
	violation := {
		"rule_id": "AU-TYPO-AZURE",
		"severity": "HIGH",
		"message": "typo on azure",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.after_unknown.invalid_attr == true
	some ssec in rc.change.after_unknown.server_side_encryption_configuration
	ssec.invalid_rule
	au := rc.change.after_unknown
	au.typo == true
	rc.change.after_unknown.bucket.sub == true
	check_unknown(rc)
	violation := {
		"rule_id": "AU-TYPO-AWS",
		"severity": "HIGH",
		"message": "typos on aws",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
	policyPath := filepath.Join(t.TempDir(), "typo_after_unknown.rego")
	if err := os.WriteFile(policyPath, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write temp policy: %v", err)
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicy(ctx, policyPath, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicy returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false for typos under after_unknown, got true")
	}

	expectedTypos := []struct {
		resourceType string
		invalidPath  string
		line         int
	}{
		{resourceType: "azurerm_storage_account", invalidPath: "https_only_enabled", line: 12},
		{resourceType: "aws_s3_bucket", invalidPath: "invalid_attr", line: 26},
		{resourceType: "aws_s3_bucket", invalidPath: "invalid_rule", line: 28},
		{resourceType: "aws_s3_bucket", invalidPath: "typo", line: 30},
		{resourceType: "aws_s3_bucket", invalidPath: "bucket", line: 31},
		{resourceType: "aws_s3_bucket", invalidPath: "helper_typo", line: 6},
	}

	for _, exp := range expectedTypos {
		var matched bool
		for _, diag := range res.Diagnostics {
			if diag.ResourceType == exp.resourceType && diag.InvalidPath == exp.invalidPath {
				matched = true
				if diag.Severity != "ERROR" {
					t.Errorf("expected Severity == ERROR for %s.%s, got %q", exp.resourceType, exp.invalidPath, diag.Severity)
				}
				if diag.Line != exp.line {
					t.Errorf("expected Line == %d for %s.%s, got %d", exp.line, exp.resourceType, exp.invalidPath, diag.Line)
				}
			}
		}
		if !matched {
			t.Errorf("missing expected diagnostic for %s invalidPath=%q (line %d); diagnostics: %+v", exp.resourceType, exp.invalidPath, exp.line, res.Diagnostics)
		}
	}
}

func TestVerifyPolicy_RemediationAttributePath_DualAttributeAndNestedBlockLeaf(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	schemas := model.ProviderSchemaMap{
		"custom_resource": model.ResourceSchema{
			ResourceType: "custom_resource",
			Attributes: map[string]model.AttributeDef{
				"dual_field": {Name: "dual_field", Type: "string"},
			},
			NestedBlocks: map[string]model.ResourceSchema{
				"dual_field": {
					ResourceType: "dual_field",
					Attributes: map[string]model.AttributeDef{
						"inner": {Name: "inner", Type: "string"},
					},
				},
				"block_only": {
					ResourceType: "block_only",
					Attributes: map[string]model.AttributeDef{
						"inner": {Name: "inner", Type: "string"},
					},
				},
			},
		},
	}

	validPolicy := model.PolicyContent{
		Path: "dual_valid.rego",
		Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "custom_resource"
	violation := {
		"rule_id": "DUAL-001",
		"severity": "HIGH",
		"message": "dual leaf is allowed because Attributes is checked before NestedBlocks",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["dual_field"],
			"value": "fixed",
		},
	}
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, validPolicy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Fatalf("expected Valid == true with 0 diagnostics for dual attribute/block leaf, got Valid=%v diagnostics=%+v", res.Valid, res.Diagnostics)
	}

	invalidPolicy := model.PolicyContent{
		Path: "block_only_invalid.rego",
		Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "custom_resource"
	violation := {
		"rule_id": "BLOCK-001",
		"severity": "HIGH",
		"message": "block-only leaf must be rejected",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["block_only"],
			"value": "fixed",
		},
	}
}
`),
	}

	res, err = v.VerifyPolicyContents(ctx, invalidPolicy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false for nested-block-only remediation target, got true")
	}
	if len(res.Diagnostics) != 1 {
		t.Fatalf("expected 1 diagnostic, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
	wantMsg := `Remediation target "block_only" is a nested block, not an attribute on resource "custom_resource"`
	if res.Diagnostics[0].Message != wantMsg {
		t.Errorf("expected diagnostic message %q, got %q", wantMsg, res.Diagnostics[0].Message)
	}
}

func TestVerifyPoliciesContents_ImportHelperResolution_QualifiedAndUnqualified(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	schemas := model.ProviderSchemaMap{
		"custom_resource": model.ResourceSchema{
			ResourceType: "custom_resource",
			Attributes: map[string]model.AttributeDef{
				"valid_attr": {Name: "valid_attr", Type: "bool"},
			},
		},
	}

	policies := []model.PolicyContent{
		{
			Path: "helpers.rego",
			Content: []byte(`package lib.helpers

import rego.v1

check_qualified(rc) if {
	rc.change.after.bad_qualified == true
}

check_unqualified(rc) if {
	rc.change.after.bad_unqualified == true
}
`),
		},
		{
			Path: "main.rego",
			Content: []byte(`package tfsim

import rego.v1
import data.lib.helpers as h
import data.lib.helpers.check_unqualified

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "custom_resource"
	h.check_qualified(rc)
	check_unqualified(rc)
	violation := {
		"rule_id": "IMP-001",
		"severity": "HIGH",
		"message": "import resolution test",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
		},
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPoliciesContents(ctx, policies, schemas)
	if err != nil {
		t.Fatalf("VerifyPoliciesContents returned unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false when imported helpers reference invalid attributes")
	}

	foundQualified := false
	foundUnqualified := false
	for _, d := range res.Diagnostics {
		if d.PolicyFile == "helpers.rego" && d.ResourceType == "custom_resource" && d.InvalidPath == "bad_qualified" {
			foundQualified = true
		}
		if d.PolicyFile == "helpers.rego" && d.ResourceType == "custom_resource" && d.InvalidPath == "bad_unqualified" {
			foundUnqualified = true
		}
	}
	if !foundQualified || !foundUnqualified {
		t.Fatalf("expected diagnostics for both bad_qualified and bad_unqualified, got: %+v", res.Diagnostics)
	}
}

func TestVerifyPolicy_WarnOnlyEntrypointAndSchemaValidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	v := verifier.NewVerifier()

	// 1. Valid warn-only policy passes verification.
	validWarnPolicy := model.PolicyContent{
		Path: "warn_only.rego",
		Content: []byte(`package tfsim

import rego.v1

warn contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	not rc.change.after.tags
	msg := {
		"rule_id": "AWS-S3-TAG-WARN-001",
		"severity": "LOW",
		"message": "S3 bucket should define tags",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}
	resValid, err := v.VerifyPolicyContents(ctx, validWarnPolicy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents(validWarnPolicy) failed: %v", err)
	}
	if !resValid.Valid || len(resValid.Diagnostics) != 0 {
		t.Errorf("expected Valid=true and 0 diagnostics for valid warn-only policy, got Valid=%v, diags=%+v", resValid.Valid, resValid.Diagnostics)
	}

	// 2. Invalid schema paths inside warn rule body and helper called by warn are detected.
	invalidWarnPolicy := model.PolicyContent{
		Path: "warn_invalid_schema.rego",
		Content: []byte(`package tfsim

import rego.v1

bad_helper(rc) if {
	rc.change.after.nonexistent_helper_attr == true
}

warn contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after.nonexistent_warn_attr == true
	bad_helper(rc)
	msg := {
		"rule_id": "AWS-S3-BAD-WARN-001",
		"severity": "MEDIUM",
		"message": "Invalid schema test",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}
	resInvalid, err := v.VerifyPolicyContents(ctx, invalidWarnPolicy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents(invalidWarnPolicy) failed: %v", err)
	}
	if resInvalid.Valid {
		t.Fatal("expected Valid=false for invalid schema paths inside warn rule and helper")
	}
	var foundBody, foundHelper bool
	for _, d := range resInvalid.Diagnostics {
		if d.ResourceType == "aws_s3_bucket" && d.InvalidPath == "nonexistent_warn_attr" {
			foundBody = true
		}
		if d.ResourceType == "aws_s3_bucket" && d.InvalidPath == "nonexistent_helper_attr" {
			foundHelper = true
		}
	}
	if !foundBody || !foundHelper {
		t.Errorf("expected diagnostics for nonexistent_warn_attr and nonexistent_helper_attr, got: %+v", resInvalid.Diagnostics)
	}
}

func TestVerifyPoliciesContentsWithFixtures_WarnOnlyPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	tmpDir := t.TempDir()
	passPlan := filepath.Join(tmpDir, "pass.json")
	failPlan := filepath.Join(tmpDir, "fail.json")
	if err := os.WriteFile(passPlan, []byte(`{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "resource_changes": [{
    "address": "aws_s3_bucket.tagged",
    "mode": "managed",
    "type": "aws_s3_bucket",
    "name": "tagged",
    "provider_name": "registry.terraform.io/hashicorp/aws",
    "change": {"actions": ["create"], "before": null, "after": {"bucket": "tagged", "tags": {"env": "prod"}}}
  }]
}`), 0o600); err != nil {
		t.Fatalf("write pass.json: %v", err)
	}
	if err := os.WriteFile(failPlan, []byte(`{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "resource_changes": [{
    "address": "aws_s3_bucket.untagged",
    "mode": "managed",
    "type": "aws_s3_bucket",
    "name": "untagged",
    "provider_name": "registry.terraform.io/hashicorp/aws",
    "change": {"actions": ["create"], "before": null, "after": {"bucket": "untagged"}}
  }]
}`), 0o600); err != nil {
		t.Fatalf("write fail.json: %v", err)
	}

	warnPolicy := []model.PolicyContent{{
		Path: "warn_tags.rego",
		Content: []byte(`package tfsim

import rego.v1

warn contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	not rc.change.after.tags
	msg := {
		"rule_id": "AWS-S3-TAG-WARN-001",
		"severity": "LOW",
		"message": "S3 bucket should define tags",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}}

	v := verifier.NewVerifier()

	// 1. Matching pass and fail fixtures succeed for warn-only policy.
	resOK, err := v.VerifyPoliciesContentsWithFixtures(ctx, warnPolicy, schemas, []string{passPlan}, []string{failPlan})
	if err != nil {
		t.Fatalf("VerifyPoliciesContentsWithFixtures(valid) failed: %v", err)
	}
	if !resOK.Valid || len(resOK.Diagnostics) != 0 {
		t.Errorf("expected Valid=true for warn-only policy with matching fixtures, got Valid=%v, diags=%+v", resOK.Valid, resOK.Diagnostics)
	}

	// 2. Swapped fixtures fail both pass-fixture and fail-fixture assertions.
	resSwap, err := v.VerifyPoliciesContentsWithFixtures(ctx, warnPolicy, schemas, []string{failPlan}, []string{passPlan})
	if err != nil {
		t.Fatalf("VerifyPoliciesContentsWithFixtures(swapped) failed: %v", err)
	}
	if resSwap.Valid {
		t.Fatal("expected Valid=false when warn-only policy fixtures are swapped")
	}
	var foundPassErr, foundFailErr bool
	for _, d := range resSwap.Diagnostics {
		if d.ResourceType == "fixture:pass" && strings.Contains(d.Message, "AWS-S3-TAG-WARN-001") {
			foundPassErr = true
		}
		if d.ResourceType == "fixture:fail" {
			foundFailErr = true
		}
	}
	if !foundPassErr || !foundFailErr {
		t.Errorf("expected both fixture:pass and fixture:fail diagnostics, got: %+v", resSwap.Diagnostics)
	}
}

func TestVerifyPolicyContents_DataSourceSchemas(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaJSON := `{
		"format_version": "1.0",
		"provider_schemas": {
			"registry.terraform.io/hashicorp/aws": {
				"data_source_schemas": {
					"aws_iam_policy_document": {
						"version": 0,
						"block": {
							"attributes": {
								"json": {"type": "string", "computed": true},
								"policy_id": {"type": "string", "optional": true}
							},
							"block_types": {
								"statement": {
									"nesting_mode": "list",
									"block": {
										"attributes": {
											"effect": {"type": "string", "optional": true},
											"actions": {"type": ["set", "string"], "optional": true},
											"resources": {"type": ["set", "string"], "optional": true}
										}
									}
								}
							}
						}
					},
					"aws_ami": {
						"version": 0,
						"block": {
							"attributes": {
								"most_recent": {"type": "bool", "optional": true},
								"owners": {"type": ["list", "string"], "required": true},
								"image_id": {"type": "string", "computed": true}
							},
							"block_types": {
								"filter": {
									"nesting_mode": "set",
									"block": {
										"attributes": {
											"name": {"type": "string", "required": true},
											"values": {"type": ["set", "string"], "required": true}
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}`

	schemas, err := p.LoadProviderSchemasReader(ctx, strings.NewReader(schemaJSON))
	if err != nil {
		t.Fatalf("LoadProviderSchemasReader failed: %v", err)
	}

	v := verifier.NewVerifier()

	t.Run("ValidAwsIamPolicyDocument", func(t *testing.T) {
		policy := model.PolicyContent{
			Path: "iam_policy_doc.rego",
			Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_iam_policy_document"
	some stmt in rc.change.after.statement
	stmt.effect == "Allow"
	"*" in stmt.actions
	"*" in stmt.resources
	violation := {
		"rule_id": "AWS-IAM-DOC-001",
		"severity": "HIGH",
		"message": "IAM policy document grants wildcard actions on wildcard resources",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
		}

		res, err := v.VerifyPolicyContents(ctx, policy, schemas)
		if err != nil {
			t.Fatalf("VerifyPolicyContents failed: %v", err)
		}
		if !res.Valid {
			t.Errorf("expected Valid == true for aws_iam_policy_document policy, got false with diagnostics: %+v", res.Diagnostics)
		}
		if len(res.Diagnostics) != 0 {
			t.Errorf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
		}
	})

	t.Run("ValidAwsAmi", func(t *testing.T) {
		policy := model.PolicyContent{
			Path: "aws_ami_check.rego",
			Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_ami"
	rc.change.after.most_recent == true
	"amazon" in rc.change.after.owners
	some f in rc.change.after.filter
	f.name == "name"
	violation := {
		"rule_id": "AWS-AMI-001",
		"severity": "MEDIUM",
		"message": "AMI lookup must pin an approved owner and filter",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
		}

		res, err := v.VerifyPolicyContents(ctx, policy, schemas)
		if err != nil {
			t.Fatalf("VerifyPolicyContents failed: %v", err)
		}
		if !res.Valid {
			t.Errorf("expected Valid == true for aws_ami policy, got false with diagnostics: %+v", res.Diagnostics)
		}
		if len(res.Diagnostics) != 0 {
			t.Errorf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
		}
	})

	t.Run("InvalidAttributeOnDataSource", func(t *testing.T) {
		policy := model.PolicyContent{
			Path: "aws_ami_invalid_attr.rego",
			Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_ami"
	rc.change.after.nonexistent_ami_attr == true
	violation := {
		"rule_id": "AWS-AMI-002",
		"severity": "HIGH",
		"message": "invalid attribute on aws_ami data source",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
		}

		res, err := v.VerifyPolicyContents(ctx, policy, schemas)
		if err != nil {
			t.Fatalf("VerifyPolicyContents failed: %v", err)
		}
		if res.Valid {
			t.Fatal("expected Valid == false for invalid attribute on aws_ami data source, got true")
		}

		var foundAttrErr bool
		for _, diag := range res.Diagnostics {
			if diag.ResourceType == "aws_ami" && diag.InvalidPath == "nonexistent_ami_attr" && diag.Severity == "ERROR" {
				foundAttrErr = true
			}
		}
		if !foundAttrErr {
			t.Errorf("expected ERROR diagnostic for aws_ami.nonexistent_ami_attr, got: %+v", res.Diagnostics)
		}
	})
}

func TestVerifyPolicy_ObjectGetValidationAndBindings(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	// Add a synthetic resource with map, object, and dynamic attributes for free-form key tests.
	schemas["custom_flexible_resource"] = model.ResourceSchema{
		ResourceType: "custom_flexible_resource",
		Attributes: map[string]model.AttributeDef{
			"name":        {Name: "name", Type: "string"},
			"labels":      {Name: "labels", Type: "map"},
			"metadata":    {Name: "metadata", Type: "object"},
			"raw_payload": {Name: "raw_payload", Type: "dynamic"},
		},
	}

	type expectedDiag struct {
		resourceType string
		invalidPath  string
		line         int
	}

	tests := []struct {
		name      string
		policy    string
		wantValid bool
		wantDiags []expectedDiag
	}{
		{
			name: "valid_string_key_and_array_path_with_numeric_indices",
			policy: `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	object.get(rc.change.after, "bucket", "") != ""
	object.get(rc.change.after, ["server_side_encryption_configuration", 0, "rule", 0, "apply_server_side_encryption_by_default", 0, "sse_algorithm"], "") != "AES256"
	violation := {
		"rule_id": "OG-VALID-001",
		"severity": "HIGH",
		"message": "valid object.get calls",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: true,
		},
		{
			name: "typo_string_key_comparison_and_top_level_and_negated",
			policy: `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	object.get(rc.change.after, "https_only_enabled", false) == false
	object.get(rc.change.after, "bad_top_level", false)
	not object.get(rc.change.after, "bad_negated", false)
	violation := {
		"rule_id": "OG-TYPO-1A",
		"severity": "HIGH",
		"message": "string key typos",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{resourceType: "azurerm_storage_account", invalidPath: "https_only_enabled", line: 8},
				{resourceType: "azurerm_storage_account", invalidPath: "bad_top_level", line: 9},
				{resourceType: "azurerm_storage_account", invalidPath: "bad_negated", line: 10},
			},
		},
		{
			name: "typo_array_path_with_numeric_indices_multiline",
			policy: `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	algo := object.get(rc.change.after, [
		"server_side_encryption_configuration",
		0,
		"rule",
		0,
		"apply_server_side_encryption_by_default",
		0,
		"sse_algo_typo",
	], "")
	algo != "aws:kms"
	violation := {
		"rule_id": "OG-TYPO-1B",
		"severity": "HIGH",
		"message": "array path typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{resourceType: "aws_s3_bucket", invalidPath: "sse_algo_typo", line: 15},
			},
		},
		{
			name: "local_constant_aliases_for_key_and_array_path",
			policy: `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	bad_key := "bad_alias_attr"
	bad_path := ["server_side_encryption_configuration", 0, "bad_alias_rule"]
	object.get(rc.change.after, bad_key, false)
	object.get(rc.change.after, bad_path, [])
	violation := {
		"rule_id": "OG-ALIAS-001",
		"severity": "HIGH",
		"message": "local constant aliases",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{resourceType: "aws_s3_bucket", invalidPath: "bad_alias_attr", line: 8},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_alias_rule", line: 9},
			},
		},
		{
			name: "nested_object_get_and_pre_state_bases",
			policy: `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	object.get(object.get(rc.change.after, "server_side_encryption_configuration", {}), "rule", [])
	object.get(object.get(rc.change.after, "server_side_encryption_configuration", {}), "bad_nested_rule", [])
	object.get(rc.change, ["after", "bad_from_change"], false)
	object.get(rc, ["change", "after", "bad_from_rc"], false)
	after := object.get(rc.change, "after", {})
	object.get(after, "bad_from_after_var", false)
	object.get(object.get(rc.change, "after", {}), "bad_nested_after", false)
	violation := {
		"rule_id": "OG-NESTED-001",
		"severity": "HIGH",
		"message": "nested and pre-state bases",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{resourceType: "aws_s3_bucket", invalidPath: "bad_nested_rule", line: 9},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_from_change", line: 10},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_from_rc", line: 11},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_from_after_var", line: 13},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_nested_after", line: 14},
			},
		},
		{
			name: "bound_var_propagation_with_some_in_and_numeric_index",
			policy: `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	ssec := object.get(rc.change.after, "server_side_encryption_configuration", [])
	some entry in ssec
	entry.bad_member2_field == true
	some _, item in ssec
	object.get(item, "bad_member3_field", false)
	some inline_entry in object.get(rc.change.after, "server_side_encryption_configuration", [])
	inline_entry.bad_inline_some == true
	alias = ssec
	alias.bad_eq_alias == true
	first := object.get(ssec, 0, {})
	first.rule
	first.bad_after_num_idx == true
	violation := {
		"rule_id": "OG-BIND-1C",
		"severity": "HIGH",
		"message": "bound var propagation",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{resourceType: "aws_s3_bucket", invalidPath: "bad_member2_field", line: 10},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_member3_field", line: 12},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_inline_some", line: 14},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_eq_alias", line: 16},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_after_num_idx", line: 19},
			},
		},
		{
			name: "before_and_after_unknown_bases",
			policy: `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	object.get(rc.change.before, "bucket", "") != ""
	object.get(rc.change.before, "bad_before_attr", false)
	object.get(rc.change.after_unknown, "bucket", false) == false
	object.get(rc.change.after_unknown, "bad_au_attr", false)
	violation := {
		"rule_id": "OG-STATE-001",
		"severity": "HIGH",
		"message": "before and after_unknown bases",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{resourceType: "aws_s3_bucket", invalidPath: "bad_before_attr", line: 9},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_au_attr", line: 11},
			},
		},
		{
			name: "object_get_in_rule_head_and_helper_head",
			policy: `package tfsim

import rego.v1

helper_head(rc) := object.get(rc.change.after, "bad_helper_head", "")

deny contains {
	"rule_id": "OG-HEAD-001",
	"severity": "HIGH",
	"message": object.get(rc.change.after, "bad_deny_head", ""),
	"resource_address": rc.address,
	"resource_type": rc.type,
	"resource_name": rc.name,
} if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	helper_head(rc) != ""
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{resourceType: "aws_s3_bucket", invalidPath: "bad_helper_head", line: 5},
				{resourceType: "aws_s3_bucket", invalidPath: "bad_deny_head", line: 10},
			},
		},
		{
			name: "edge_cases_dynamic_keys_non_resource_objects_and_freeform_attributes",
			policy: `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "custom_flexible_resource"

	# Dynamic non-literal keys should be skipped without false positives
	keys := ["a", "b"]
	some dyn_key in keys
	object.get(rc.change.after, dyn_key, false)
	object.get(object.get(rc.change.after, dyn_key, {}), "anything", false)

	# Non-resource objects and pre-state envelope keys should be skipped
	object.get(data.config, "nonexistent_config_key", false)
	local_obj := {"foo": "bar"}
	object.get(local_obj, "missing_local_key", "")
	object.get(rc, "type", "") != ""
	object.get(rc.change, "actions", []) != []
	object.get(input, "variables", {}) != {}

	# Arbitrary keys beneath map, object, and dynamic attributes must be allowed
	object.get(rc.change.after, ["labels", "env"], "") != ""
	object.get(rc.change.after.labels, "custom_tag", "") != ""
	lbls := object.get(rc.change.after, "labels", {})
	object.get(lbls, "nested_key", "") != ""
	object.get(rc.change.after, ["metadata", "arbitrary_field"], "") != ""
	object.get(rc.change.after, ["raw_payload", "deep", "arbitrary"], "") != ""

	violation := {
		"rule_id": "OG-EDGE-VALID",
		"severity": "LOW",
		"message": "edge cases valid",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: true,
		},
	}

	v := verifier.NewVerifier()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{
				Path:    tc.name + ".rego",
				Content: []byte(tc.policy),
			}, schemas)
			if err != nil {
				t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
			}
			if res.Valid != tc.wantValid {
				t.Fatalf("expected Valid=%v, got Valid=%v (diagnostics=%+v)", tc.wantValid, res.Valid, res.Diagnostics)
			}
			if tc.wantValid {
				if len(res.Diagnostics) != 0 {
					t.Fatalf("expected 0 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
				}
				return
			}
			if len(res.Diagnostics) != len(tc.wantDiags) {
				t.Fatalf("expected %d diagnostics, got %d: %+v", len(tc.wantDiags), len(res.Diagnostics), res.Diagnostics)
			}
			for _, want := range tc.wantDiags {
				var matched bool
				for _, got := range res.Diagnostics {
					if got.ResourceType == want.resourceType && got.InvalidPath == want.invalidPath {
						matched = true
						if got.Severity != "ERROR" {
							t.Errorf("expected Severity=ERROR for %s.%s, got %q", want.resourceType, want.invalidPath, got.Severity)
						}
						if got.Line != want.line {
							t.Errorf("expected Line=%d for %s.%s, got %d", want.line, want.resourceType, want.invalidPath, got.Line)
						}
					}
				}
				if !matched {
					t.Errorf("missing expected diagnostic %+v; got diagnostics: %+v", want, res.Diagnostics)
				}
			}
		})
	}
}

func TestVerifyPolicy_ObjectGetOutOfOrderAndNegatedBinding(t *testing.T) {
	t.Parallel()

	schemas := model.ProviderSchemaMap{
		"aws_s3_bucket": {
			ResourceType: "aws_s3_bucket",
			NestedBlocks: map[string]model.ResourceSchema{
				"server_side_encryption_configuration": {
					ResourceType: "server_side_encryption_configuration",
					NestedBlocks: map[string]model.ResourceSchema{
						"rule": {
							ResourceType: "rule",
							NestedBlocks: map[string]model.ResourceSchema{
								"apply_server_side_encryption_by_default": {
									ResourceType: "apply_server_side_encryption_by_default",
									Attributes: map[string]model.AttributeDef{
										"sse_algorithm": {Name: "sse_algorithm", Type: "string"},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	v := verifier.NewVerifier()

	t.Run("out-of-order object.get binding catches typo", func(t *testing.T) {
		t.Parallel()
		policy := `package terraform.s3_ooo
import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type == "aws_s3_bucket"
	alg = object.get(def, "sse_algorithmm", "")
	def = object.get(rule, "apply_server_side_encryption_by_default", {})
	rule = object.get(ssec, "rule", {})
	ssec = object.get(rc.change.after, "server_side_encryption_configuration", {})
	alg != "aws:kms"
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}
`
		res, err := v.VerifyPolicyContents(context.Background(), model.PolicyContent{
			Path: "ooo.rego", Content: []byte(policy),
		}, schemas)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Valid || len(res.Diagnostics) != 1 {
			t.Fatalf("expected 1 diagnostic for sse_algorithmm, got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
		}
		if res.Diagnostics[0].InvalidPath != "sse_algorithmm" {
			t.Errorf("unexpected InvalidPath: %+v", res.Diagnostics[0])
		}
	})

	t.Run("negated equality does not bind variable", func(t *testing.T) {
		t.Parallel()
		policy := `package terraform.s3_neg_bind
import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type == "aws_s3_bucket"
	other := {"custom_field": true}
	not other == object.get(rc.change.after, "server_side_encryption_configuration", {})
	other.custom_field == true
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}
`
		res, err := v.VerifyPolicyContents(context.Background(), model.PolicyContent{
			Path: "neg_bind.rego", Content: []byte(policy),
		}, schemas)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.Valid || len(res.Diagnostics) != 0 {
			t.Fatalf("expected Valid=true with 0 diagnostics, got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
		}
	})
}
