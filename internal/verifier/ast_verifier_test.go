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

func TestVerifyPoliciesContents_MultiHopTypeNarrowingHelpers_Probe4a(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policies := []model.PolicyContent{
		{
			Path: "helpers.rego",
			Content: []byte(`package tfsim.helpers

import rego.v1

check_s3(rc) if {
	rc.type == "aws_s3_bucket"
	has_bad_kms(rc)
}

has_bad_kms(rc) if {
	rc.change.after.kms_master_key_idd == "bad"
}
`),
		},
		{
			Path: "policy.rego",
			Content: []byte(`package tfsim

import rego.v1
import data.tfsim.helpers as h

deny contains msg if {
	some rc in input.resource_changes
	h.check_s3(rc)
	msg := {
		"rule_id": "AWS-S3-4A-001",
		"severity": "HIGH",
		"message": "S3 bucket bad kms",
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
		t.Fatalf("VerifyPoliciesContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false for multi-hop type-narrowing helper typo (probe 4a)")
	}

	found := false
	for _, d := range res.Diagnostics {
		if d.PolicyFile == "helpers.rego" &&
			d.Line == 11 &&
			d.Severity == "ERROR" &&
			d.ResourceType == "aws_s3_bucket" &&
			d.InvalidPath == "kms_master_key_idd" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected ERROR diagnostic at helpers.rego:11 for aws_s3_bucket.kms_master_key_idd, got: %+v", res.Diagnostics)
	}
}

func TestVerifyPoliciesContents_SubPathAndAfterHelperArgs_Probe4b(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policy := model.PolicyContent{
		Path: "subpath_helpers.rego",
		Content: []byte(`package tfsim

import rego.v1

has_bad_after(after) if {
	after.nonexistent_after_attr == true
}

has_bad_before(before) if {
	before.nonexistent_before_attr == true
}

has_bad_unknown(unk) if {
	unk.nonexistent_unknown_attr == true
}

has_bad_ssec(ssec) if {
	some r in ssec.rule
	r.bad_nested_rule_attr == true
}

has_bad_local_after(a) if {
	a.bad_local_after_attr == true
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	has_bad_after(rc.change.after)
	has_bad_before(rc.change.before)
	has_bad_unknown(rc.change.after_unknown)
	after := rc.change.after
	has_bad_local_after(after)
	some ssec in rc.change.after.server_side_encryption_configuration
	has_bad_ssec(ssec)
	msg := {
		"rule_id": "AWS-S3-4B-001",
		"severity": "HIGH",
		"message": "S3 bucket subpath helper typos",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, policy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false for sub-path helper typos (probe 4b)")
	}

	expected := map[string]int{
		"nonexistent_after_attr":   6,
		"nonexistent_before_attr":  10,
		"nonexistent_unknown_attr": 14,
		"bad_nested_rule_attr":     19,
		"bad_local_after_attr":     23,
	}
	seen := make(map[string]bool)
	for _, d := range res.Diagnostics {
		if wantLine, ok := expected[d.InvalidPath]; ok {
			if d.PolicyFile == "subpath_helpers.rego" &&
				d.Line == wantLine &&
				d.Severity == "ERROR" &&
				d.ResourceType == "aws_s3_bucket" {
				seen[d.InvalidPath] = true
			}
		}
	}
	for attr, line := range expected {
		if !seen[attr] {
			t.Errorf("expected ERROR diagnostic at subpath_helpers.rego:%d for aws_s3_bucket.%s; got: %+v", line, attr, res.Diagnostics)
		}
	}
}

func TestVerifyPoliciesContents_PartialSetSummaries_Probe4c(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policies := []model.PolicyContent{
		{
			Path: "filters.rego",
			Content: []byte(`package tfsim.filters

import rego.v1

s3_buckets contains rc if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
}

s3_afters contains rc.change.after if {
	some rc in s3_buckets
}
`),
		},
		{
			Path: "policy.rego",
			Content: []byte(`package tfsim

import rego.v1
import data.tfsim.filters as f

local_azure_storage contains rc if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
}

check_after(after) if {
	after.bad_chained_helper_attr == true
}

deny contains msg if {
	some rc in f.s3_buckets
	rc.change.after.bad_imported_set_attr == true
	check_after(rc.change.after)
	msg := {
		"rule_id": "AWS-S3-4C-001",
		"severity": "HIGH",
		"message": "Imported partial-set consumer typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains msg if {
	some rc in local_azure_storage
	rc.change.after.bad_local_set_attr == true
	msg := {
		"rule_id": "AZURE-4C-002",
		"severity": "HIGH",
		"message": "Local partial-set consumer typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains msg if {
	some after in f.s3_afters
	after.bad_after_set_attr == true
	msg := {
		"rule_id": "AWS-S3-4C-003",
		"severity": "HIGH",
		"message": "Sub-path partial-set consumer typo",
		"resource_address": "aws_s3_bucket.example",
		"resource_type": "aws_s3_bucket",
		"resource_name": "example",
	}
}
`),
		},
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPoliciesContents(ctx, policies, schemas)
	if err != nil {
		t.Fatalf("VerifyPoliciesContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false for partial-set consumer typos (probe 4c)")
	}

	type wantDiag struct {
		resType string
		line    int
	}
	expected := map[string]wantDiag{
		"bad_chained_helper_attr": {resType: "aws_s3_bucket", line: 12},
		"bad_imported_set_attr":   {resType: "aws_s3_bucket", line: 17},
		"bad_local_set_attr":      {resType: "azurerm_storage_account", line: 31},
		"bad_after_set_attr":      {resType: "aws_s3_bucket", line: 44},
	}
	seen := make(map[string]bool)
	for _, d := range res.Diagnostics {
		if want, ok := expected[d.InvalidPath]; ok {
			if d.PolicyFile == "policy.rego" &&
				d.Line == want.line &&
				d.Severity == "ERROR" &&
				d.ResourceType == want.resType {
				seen[d.InvalidPath] = true
			}
		}
	}
	for attr, want := range expected {
		if !seen[attr] {
			t.Errorf("expected ERROR diagnostic at policy.rego:%d for %s.%s; got: %+v", want.line, want.resType, attr, res.Diagnostics)
		}
	}
}

func TestVerifyPoliciesContents_CyclicAndMutuallyRecursiveHelpersTerminate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policy := model.PolicyContent{
		Path: "recursive_helpers.rego",
		Content: []byte(`package tfsim

import rego.v1

ping(rc) if {
	rc.type == "aws_s3_bucket"
	pong(rc)
}

pong(rc) if {
	rc.change.after.bad_recursive_attr == true
	ping(rc)
}

grow(x) if {
	grow(x.rule)
}

deny contains msg if {
	some rc in input.resource_changes
	ping(rc)
	rc.type == "aws_s3_bucket"
	some ssec in rc.change.after.server_side_encryption_configuration
	grow(ssec)
	msg := {
		"rule_id": "AWS-REC-001",
		"severity": "HIGH",
		"message": "recursive helper test",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, policy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false for cyclic/mutually recursive helpers")
	}

	foundRecursion := false
	for _, d := range res.Diagnostics {
		if d.PolicyFile == "recursive_helpers.rego" &&
			d.Severity == "ERROR" &&
			strings.Contains(strings.ToLower(d.Message), "recursive") {
			foundRecursion = true
		}
	}
	if !foundRecursion {
		t.Fatalf("expected ERROR recursion diagnostic, got: %+v", res.Diagnostics)
	}
}

func TestVerifyPoliciesContents_DiamondHelperAndMultiClausePartialSetConvergence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policy := model.PolicyContent{
		Path: "diamond.rego",
		Content: []byte(`package tfsim

import rego.v1

storage_resources contains rc if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
}

storage_resources contains rc if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
}

branch_a(rc) if {
	leaf_check(rc.change.after)
}

branch_b(rc) if {
	leaf_check(rc.change.after)
}

leaf_check(after) if {
	after.shared_typo_attr == true
}

deny contains msg if {
	some rc in storage_resources
	branch_a(rc)
	branch_b(rc)
	msg := {
		"rule_id": "MULTI-DIAMOND-001",
		"severity": "HIGH",
		"message": "diamond helper check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, policy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false for diamond helper typo")
	}

	// Expect exactly 2 deduplicated diagnostics in deterministic ResourceType order:
	// aws_s3_bucket then azurerm_storage_account, both at line 24.
	if len(res.Diagnostics) != 2 {
		t.Fatalf("expected 2 deduplicated diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
	if res.Diagnostics[0].ResourceType != "aws_s3_bucket" || res.Diagnostics[0].InvalidPath != "shared_typo_attr" || res.Diagnostics[0].Line != 24 {
		t.Errorf("unexpected first diagnostic: %+v", res.Diagnostics[0])
	}
	if res.Diagnostics[1].ResourceType != "azurerm_storage_account" || res.Diagnostics[1].InvalidPath != "shared_typo_attr" || res.Diagnostics[1].Line != 24 {
		t.Errorf("unexpected second diagnostic: %+v", res.Diagnostics[1])
	}
}

func TestVerifyPoliciesContents_ValidModularPatternsAndUntypedArgs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policies := []model.PolicyContent{
		{
			Path: "helpers.rego",
			Content: []byte(`package tfsim.helpers

import rego.v1

s3_buckets contains rc if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
}

check_s3_narrowed(rc) if {
	rc.type == "aws_s3_bucket"
	has_valid_sse(rc.change.after)
}

has_valid_sse(after) if {
	some ssec in after.server_side_encryption_configuration
	has_valid_rule(ssec)
}

has_valid_rule(ssec) if {
	some r in ssec.rule
	some d in r.apply_server_side_encryption_by_default
	d.sse_algorithm in ["aws:kms", "AES256"]
}

# Helper called with non-resource / untyped values must not produce false positives.
is_prod_label(val) if {
	val.env == "prod"
}
`),
		},
		{
			Path: "policy.rego",
			Content: []byte(`package tfsim

import rego.v1
import data.tfsim.helpers as h

deny contains msg if {
	some rc in h.s3_buckets
	not h.check_s3_narrowed(rc)
	meta := {"env": "prod"}
	h.is_prod_label(meta)
	rc.change.after.bucket != ""
	msg := {
		"rule_id": "AWS-S3-VALID-MODULAR-001",
		"severity": "HIGH",
		"message": "S3 bucket missing SSE",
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
		t.Fatalf("VerifyPoliciesContents failed: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Fatalf("expected Valid == true and 0 diagnostics for valid modular policy, got Valid=%v, diags=%+v", res.Valid, res.Diagnostics)
	}
}

func TestVerifyPoliciesContents_NegatedBindingNotPropagated(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policy := model.PolicyContent{
		Path: "neg_binding.rego",
		Content: []byte(`package tfsim

import rego.v1

check_custom(x) if {
	x.custom_field == true
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	other := {"custom_field": true}
	not other == rc.change.after
	check_custom(other)
	msg := {
		"rule_id": "AWS-NEG-001",
		"severity": "HIGH",
		"message": "negated equality must not bind",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, policy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Fatalf("expected Valid == true and 0 diagnostics, got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
	}
}

func TestVerifyPolicy_VariableAliases(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policy := model.PolicyContent{
		Path: "var_aliases.rego",
		Content: []byte(`package tfsim

import rego.v1

check_aliased_helper(res) if {
	res.change.after.bad_helper_alias_attr == true
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	r := rc
	r2 := r
	r.change.after.https_only_enabled == false
	check_aliased_helper(r2)
	violation := {
		"rule_id": "AZ-ALIAS-001",
		"severity": "HIGH",
		"message": "HTTPS only required",
		"resource_address": r.address,
		"resource_type": r.type,
		"resource_name": r.name,
	}
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, policy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false for aliased resource typos, got true")
	}

	type wantDiag struct {
		line         int
		resourceType string
		invalidPath  string
	}
	want := []wantDiag{
		{line: 6, resourceType: "azurerm_storage_account", invalidPath: "bad_helper_alias_attr"},
		{line: 14, resourceType: "azurerm_storage_account", invalidPath: "https_only_enabled"},
	}

	if len(res.Diagnostics) != len(want) {
		t.Fatalf("expected %d diagnostics, got %d: %+v", len(want), len(res.Diagnostics), res.Diagnostics)
	}
	for i, w := range want {
		d := res.Diagnostics[i]
		if d.Line != w.line || d.ResourceType != w.resourceType || d.InvalidPath != w.invalidPath {
			t.Errorf("diag[%d] = {Line:%d ResourceType:%q InvalidPath:%q}, want {Line:%d ResourceType:%q InvalidPath:%q}",
				i, d.Line, d.ResourceType, d.InvalidPath, w.line, w.resourceType, w.invalidPath)
		}
	}
}

func TestVerifyPolicy_PreStatePathBindings(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	v := verifier.NewVerifier()

	// 1. Valid pre-state binding with plan metadata (ch.actions) and valid schema attribute produces zero diagnostics.
	validPolicy := model.PolicyContent{
		Path: "pre_state_valid.rego",
		Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	ch := rc.change
	"create" in ch.actions
	ch.actions[0] == "create"
	ch.after.https_traffic_only_enabled == false
	violation := {
		"rule_id": "AZ-PRESTATE-OK",
		"severity": "HIGH",
		"message": "HTTPS only required",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}
	resValid, err := v.VerifyPolicyContents(ctx, validPolicy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents(validPolicy) failed: %v", err)
	}
	if !resValid.Valid || len(resValid.Diagnostics) != 0 {
		t.Fatalf("expected Valid == true and 0 diagnostics for valid ch.actions and ch.after usage, got Valid=%v, diags=%+v", resValid.Valid, resValid.Diagnostics)
	}

	// 2. Typos accessed via ch := rc.change across after, before, after_unknown, aliased ch2, and a := ch.after are caught with exact lines.
	invalidPolicy := model.PolicyContent{
		Path: "pre_state_invalid.rego",
		Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	ch := rc.change
	ch2 := ch
	"create" in ch.actions
	ch.after.https_only_enabled == false
	ch.before.bad_before_attr == true
	ch.after_unknown.bad_unknown_attr == true
	ch2.after.bad_ch2_attr == true
	a := ch.after
	a.bad_after_alias_attr == true
	violation := {
		"rule_id": "AZ-PRESTATE-BAD",
		"severity": "HIGH",
		"message": "HTTPS only required",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}
	resInvalid, err := v.VerifyPolicyContents(ctx, invalidPolicy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents(invalidPolicy) failed: %v", err)
	}
	if resInvalid.Valid {
		t.Fatal("expected Valid == false for pre-state binding typos, got true")
	}

	type wantDiag struct {
		line         int
		resourceType string
		invalidPath  string
	}
	want := []wantDiag{
		{line: 11, resourceType: "azurerm_storage_account", invalidPath: "https_only_enabled"},
		{line: 12, resourceType: "azurerm_storage_account", invalidPath: "bad_before_attr"},
		{line: 13, resourceType: "azurerm_storage_account", invalidPath: "bad_unknown_attr"},
		{line: 14, resourceType: "azurerm_storage_account", invalidPath: "bad_ch2_attr"},
		{line: 16, resourceType: "azurerm_storage_account", invalidPath: "bad_after_alias_attr"},
	}

	if len(resInvalid.Diagnostics) != len(want) {
		t.Fatalf("expected %d diagnostics, got %d: %+v", len(want), len(resInvalid.Diagnostics), resInvalid.Diagnostics)
	}
	for i, w := range want {
		d := resInvalid.Diagnostics[i]
		if d.Line != w.line || d.ResourceType != w.resourceType || d.InvalidPath != w.invalidPath {
			t.Errorf("diag[%d] = {Line:%d ResourceType:%q InvalidPath:%q}, want {Line:%d ResourceType:%q InvalidPath:%q}",
				i, d.Line, d.ResourceType, d.InvalidPath, w.line, w.resourceType, w.invalidPath)
		}
	}
}

func TestVerifyPolicy_RuleHeadKeyAndValueValidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policy := model.PolicyContent{
		Path: "rule_heads.rego",
		Content: []byte(`package tfsim

import rego.v1

get_https(rc) := rc.change.after.https_only_enabled

attr_map[rc.change.after.bad_map_key] := rc.change.after.bad_map_val if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
}

deny contains {
	"rule_id": "AZ-HEAD-001",
	"severity": "HIGH",
	"message": a.bad_head_key_attr,
	"resource_address": rc.address,
	"resource_type": rc.type,
	"resource_name": rc.name,
} if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	a := rc.change.after
	get_https(rc) == false
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, policy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false for typos in rule head key and value, got true")
	}

	type wantDiag struct {
		line         int
		resourceType string
		invalidPath  string
	}
	want := []wantDiag{
		{line: 5, resourceType: "azurerm_storage_account", invalidPath: "https_only_enabled"},
		{line: 7, resourceType: "aws_s3_bucket", invalidPath: "bad_map_key"},
		{line: 7, resourceType: "aws_s3_bucket", invalidPath: "bad_map_val"},
		{line: 15, resourceType: "azurerm_storage_account", invalidPath: "bad_head_key_attr"},
	}

	if len(res.Diagnostics) != len(want) {
		t.Fatalf("expected %d diagnostics, got %d: %+v", len(want), len(res.Diagnostics), res.Diagnostics)
	}
	for i, w := range want {
		d := res.Diagnostics[i]
		if d.Line != w.line || d.ResourceType != w.resourceType || d.InvalidPath != w.invalidPath {
			t.Errorf("diag[%d] = {Line:%d ResourceType:%q InvalidPath:%q}, want {Line:%d ResourceType:%q InvalidPath:%q}",
				i, d.Line, d.ResourceType, d.InvalidPath, w.line, w.resourceType, w.invalidPath)
		}
	}
}

func TestVerifyPolicy_ElseIfChainsAndBranchIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policy := model.PolicyContent{
		Path: "else_chains.rego",
		Content: []byte(`package tfsim

import rego.v1

else_branch_helper(res) if {
	res.change.after.bad_else_helper_attr == true
}

classify(rc) := "aws" if {
	rc.type == "aws_s3_bucket"
	a := rc.change.after
	a.bucket == "my-bucket"
} else := "azure" if {
	rc.type == "azurerm_storage_account"
	rc.change.after.https_only_enabled == false
	else_branch_helper(rc)
} else := "fallback" if {
	a := {"custom_key": "ok"}
	a.custom_key == "ok"
	rc.change.after.bad_fallback_s3_attr == true
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	classify(rc) == "fallback"
	violation := {
		"rule_id": "ELSE-001",
		"severity": "HIGH",
		"message": "else chain test",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, policy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid == false for typos in else-if chain and helper, got true")
	}

	type wantDiag struct {
		line         int
		resourceType string
		invalidPath  string
	}
	want := []wantDiag{
		{line: 6, resourceType: "azurerm_storage_account", invalidPath: "bad_else_helper_attr"},
		{line: 15, resourceType: "azurerm_storage_account", invalidPath: "https_only_enabled"},
		{line: 20, resourceType: "aws_s3_bucket", invalidPath: "bad_fallback_s3_attr"},
	}

	if len(res.Diagnostics) != len(want) {
		t.Fatalf("expected %d diagnostics (and no false positive for branch-local custom_key), got %d: %+v", len(want), len(res.Diagnostics), res.Diagnostics)
	}
	for i, w := range want {
		d := res.Diagnostics[i]
		if d.Line != w.line || d.ResourceType != w.resourceType || d.InvalidPath != w.invalidPath {
			t.Errorf("diag[%d] = {Line:%d ResourceType:%q InvalidPath:%q}, want {Line:%d ResourceType:%q InvalidPath:%q}",
				i, d.Line, d.ResourceType, d.InvalidPath, w.line, w.resourceType, w.invalidPath)
		}
	}
}

func TestVerifyPolicy_NegatedAliasAndBindingSkipped(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policy := model.PolicyContent{
		Path: "negated_alias.rego",
		Content: []byte(`package tfsim

import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type == "aws_s3_bucket"
	other := {"change": {"after": {"custom_field": true}}}
	not other == rc
	other.change.after.custom_field == true
	sub := {"custom_sub": true}
	not sub == rc.change.after
	sub.custom_sub == true
	msg := {
		"rule_id": "AWS-NEG-ALIAS-001",
		"severity": "HIGH",
		"message": "negated equality must not alias or bind",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, policy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Fatalf("expected Valid == true with 0 diagnostics, got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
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

func TestVerifyPolicy_TypoSuggestions_AttributesBlocksRemediationAndResourceTypes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	v := verifier.NewVerifier()

	t.Run("unknown_attribute_https_only_enabled_suggests_https_traffic_only_enabled", func(t *testing.T) {
		t.Parallel()

		p := parser.NewParser()
		schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
		schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
		if err != nil {
			t.Fatalf("LoadProviderSchemas failed: %v", err)
		}

		policy := model.PolicyContent{
			Path: "azure_typo.rego",
			Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after.https_only_enabled == false
	violation := {
		"rule_id": "AZ-TYPO-001",
		"severity": "HIGH",
		"message": "https required",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
		}

		res, err := v.VerifyPolicyContents(ctx, policy, schemas)
		if err != nil {
			t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
		}
		if res.Valid {
			t.Fatal("expected Valid == false for unknown attribute")
		}
		if len(res.Diagnostics) != 1 {
			t.Fatalf("expected 1 diagnostic, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
		}
		want := `Attribute or block "https_only_enabled" does not exist on resource "azurerm_storage_account" — potential silent fail-open bug (did you mean "https_traffic_only_enabled"?)`
		if res.Diagnostics[0].Message != want {
			t.Errorf("got message %q, want %q", res.Diagnostics[0].Message, want)
		}
	})

	t.Run("unknown_nested_block_and_nested_attribute", func(t *testing.T) {
		t.Parallel()

		schemas := model.ProviderSchemaMap{
			"azurerm_storage_account": {
				ResourceType: "azurerm_storage_account",
				Attributes: map[string]model.AttributeDef{
					"https_traffic_only_enabled": {Name: "https_traffic_only_enabled", Type: "bool"},
				},
				NestedBlocks: map[string]model.ResourceSchema{
					"network_rules": {
						ResourceType: "network_rules",
						Attributes: map[string]model.AttributeDef{
							"default_action": {Name: "default_action", Type: "string"},
						},
					},
				},
			},
		}

		policy := model.PolicyContent{
			Path: "nested_block_typo.rego",
			Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "azurerm_storage_account"
	rc.change.after.network_rule[0].default_action == "Allow"
	rc.change.after.network_rules[0].default_acton == "Allow"
	violation := {
		"rule_id": "AZ-BLOCK-001",
		"severity": "HIGH",
		"message": "nested block typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
		}

		res, err := v.VerifyPolicyContents(ctx, policy, schemas)
		if err != nil {
			t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
		}
		if res.Valid {
			t.Fatal("expected Valid == false for unknown nested block and nested attribute")
		}

		var foundBlockSuggestion, foundNestedAttrSuggestion bool
		for _, d := range res.Diagnostics {
			if d.InvalidPath == "network_rule" {
				foundBlockSuggestion = true
				want := `(did you mean "network_rules"?)`
				if !strings.Contains(d.Message, want) {
					t.Errorf("expected block diagnostic to contain %q, got %q", want, d.Message)
				}
			}
			if d.InvalidPath == "default_acton" {
				foundNestedAttrSuggestion = true
				want := `(did you mean "default_action"?)`
				if !strings.Contains(d.Message, want) {
					t.Errorf("expected nested attribute diagnostic to contain %q, got %q", want, d.Message)
				}
			}
		}
		if !foundBlockSuggestion || !foundNestedAttrSuggestion {
			t.Errorf("expected both block and nested attribute suggestions, got: %+v", res.Diagnostics)
		}
	})

	t.Run("unknown_remediation_leaf_suggests_attributes_only", func(t *testing.T) {
		t.Parallel()

		schemas := model.ProviderSchemaMap{
			"custom_storage": {
				ResourceType: "custom_storage",
				Attributes: map[string]model.AttributeDef{
					"https_traffic_only_enabled": {Name: "https_traffic_only_enabled", Type: "bool"},
				},
				NestedBlocks: map[string]model.ResourceSchema{
					"network_rules": {
						ResourceType: "network_rules",
						Attributes: map[string]model.AttributeDef{
							"default_action": {Name: "default_action", Type: "string"},
						},
					},
				},
			},
		}

		policy := model.PolicyContent{
			Path: "remediation_leaf_typo.rego",
			Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "custom_storage"
	violation := {
		"rule_id": "REM-TYPO-001",
		"severity": "HIGH",
		"message": "remediation attr typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["https_only_enabled"],
			"suggested_value": true,
		},
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "custom_storage"
	violation := {
		"rule_id": "REM-TYPO-002",
		"severity": "HIGH",
		"message": "remediation leaf close to nested block only",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["network_rule"],
			"suggested_value": "Deny",
		},
	}
}
`),
		}

		res, err := v.VerifyPolicyContents(ctx, policy, schemas)
		if err != nil {
			t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
		}
		if res.Valid {
			t.Fatal("expected Valid == false for unknown remediation leaves")
		}

		var foundAttrLeaf, foundBlockNearLeaf bool
		for _, d := range res.Diagnostics {
			if d.InvalidPath == "https_only_enabled" {
				foundAttrLeaf = true
				want := `(did you mean "https_traffic_only_enabled"?)`
				if !strings.Contains(d.Message, want) {
					t.Errorf("expected remediation leaf diagnostic to contain %q, got %q", want, d.Message)
				}
			}
			if d.InvalidPath == "network_rule" {
				foundBlockNearLeaf = true
				if strings.Contains(d.Message, "did you mean") {
					t.Errorf("expected remediation leaf not to suggest nested block, got %q", d.Message)
				}
			}
		}
		if !foundAttrLeaf || !foundBlockNearLeaf {
			t.Errorf("expected diagnostics for both remediation leaves, got: %+v", res.Diagnostics)
		}
	})

	t.Run("unknown_resource_type_equality_and_membership", func(t *testing.T) {
		t.Parallel()

		schemas := model.ProviderSchemaMap{
			"aws_s3_bucket": {
				ResourceType: "aws_s3_bucket",
				Attributes:   map[string]model.AttributeDef{"acl": {Name: "acl", Type: "string"}},
			},
			"azurerm_storage_account": {
				ResourceType: "azurerm_storage_account",
				Attributes:   map[string]model.AttributeDef{"name": {Name: "name", Type: "string"}},
			},
		}

		policy := model.PolicyContent{
			Path: "resource_type_typo.rego",
			Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_buckt"
	violation := {
		"rule_id": "RT-EQ-001",
		"severity": "HIGH",
		"message": "eq typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type in ["azurerm_storage_accnt", "totally_unrelated_xyz"]
	violation := {
		"rule_id": "RT-IN-001",
		"severity": "HIGH",
		"message": "in typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
		}

		res, err := v.VerifyPolicyContents(ctx, policy, schemas)
		if err != nil {
			t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
		}
		if res.Valid {
			t.Fatal("expected Valid == false for unknown resource types")
		}

		wantByType := map[string]string{
			"aws_s3_buckt":          `Unknown resource type "aws_s3_buckt" in provider schema (did you mean "aws_s3_bucket"?)`,
			"azurerm_storage_accnt": `Unknown resource type "azurerm_storage_accnt" in provider schema (did you mean "azurerm_storage_account"?)`,
			"totally_unrelated_xyz": `Unknown resource type "totally_unrelated_xyz" in provider schema`,
		}
		seen := make(map[string]bool)
		for _, d := range res.Diagnostics {
			if want, ok := wantByType[d.ResourceType]; ok {
				seen[d.ResourceType] = true
				if d.Message != want {
					t.Errorf("resource type %q: got message %q, want %q", d.ResourceType, d.Message, want)
				}
			}
		}
		if len(seen) != len(wantByType) {
			t.Errorf("expected diagnostics for %d resource types, saw %d: %+v", len(wantByType), len(seen), res.Diagnostics)
		}
	})

	t.Run("deterministic_tie_breaking_and_no_suggestion_for_distant_names", func(t *testing.T) {
		t.Parallel()

		schemas := model.ProviderSchemaMap{
			"custom_resource": {
				ResourceType: "custom_resource",
				Attributes: map[string]model.AttributeDef{
					"mode_c": {Name: "mode_c", Type: "string"},
					"mode_a": {Name: "mode_a", Type: "string"},
					"mode_b": {Name: "mode_b", Type: "string"},
				},
			},
		}

		policy := model.PolicyContent{
			Path: "tie_break.rego",
			Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "custom_resource"
	rc.change.after.mode_x == "on"
	rc.change.after.completely_unrelated_field == true
	violation := {
		"rule_id": "TIE-001",
		"severity": "HIGH",
		"message": "tie break",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
		}

		// Run multiple iterations to ensure map iteration order cannot affect tie-breaking.
		for range 20 {
			res, err := v.VerifyPolicyContents(ctx, policy, schemas)
			if err != nil {
				t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
			}
			if res.Valid {
				t.Fatal("expected Valid == false")
			}

			var foundTie, foundDistant bool
			for _, d := range res.Diagnostics {
				if d.InvalidPath == "mode_x" {
					foundTie = true
					want := `Attribute or block "mode_x" does not exist on resource "custom_resource" — potential silent fail-open bug (did you mean "mode_a"?)`
					if d.Message != want {
						t.Fatalf("tie-breaking nondeterministic: got %q, want %q", d.Message, want)
					}
				}
				if d.InvalidPath == "completely_unrelated_field" {
					foundDistant = true
					if strings.Contains(d.Message, "did you mean") {
						t.Fatalf("expected no suggestion for distant name, got %q", d.Message)
					}
				}
			}
			if !foundTie || !foundDistant {
				t.Fatalf("expected both tie-break and distant diagnostics, got: %+v", res.Diagnostics)
			}
		}
	})

	t.Run("empty_schema_map_and_empty_resource_schema_emit_no_suggestion", func(t *testing.T) {
		t.Parallel()

		policy := model.PolicyContent{
			Path: "empty_schema.rego",
			Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "empty_resource"
	rc.change.after.missing_attr == true
	violation := {
		"rule_id": "EMPTY-001",
		"severity": "HIGH",
		"message": "empty schema",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["missing_leaf"],
			"suggested_value": true,
		},
	}
}
`),
		}

		// Empty ProviderSchemaMap skips schema checks without panicking.
		resEmptyMap, err := v.VerifyPolicyContents(ctx, policy, model.ProviderSchemaMap{})
		if err != nil {
			t.Fatalf("VerifyPolicyContents with empty schema map returned unexpected error: %v", err)
		}
		if !resEmptyMap.Valid || len(resEmptyMap.Diagnostics) != 0 {
			t.Errorf("expected Valid == true with 0 diagnostics for empty schema map, got Valid=%v diags=%+v", resEmptyMap.Valid, resEmptyMap.Diagnostics)
		}

		// Resource schema with empty Attributes and NestedBlocks emits base messages without suggestions.
		schemas := model.ProviderSchemaMap{
			"empty_resource": {
				ResourceType: "empty_resource",
			},
		}
		res, err := v.VerifyPolicyContents(ctx, policy, schemas)
		if err != nil {
			t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
		}
		if res.Valid {
			t.Fatal("expected Valid == false for unknown attributes on empty resource schema")
		}
		if len(res.Diagnostics) != 2 {
			t.Fatalf("expected 2 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
		}
		for _, d := range res.Diagnostics {
			if strings.Contains(d.Message, "did you mean") {
				t.Errorf("expected no suggestion for empty resource schema, got %q", d.Message)
			}
		}
	})
}

func TestVerifyPolicy_NegatedAndInequalityResourceTypeFilters(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	v := verifier.NewVerifier()

	validCases := []struct {
		name   string
		filter string
	}{
		{
			name:   "not_rc_type_eq",
			filter: `not rc.type == "aws_s3_bucket"`,
		},
		{
			name:   "not_literal_eq_rc_type",
			filter: `not "aws_s3_bucket" == rc.type`,
		},
		{
			name:   "not_rc_type_in_array",
			filter: `not rc.type in ["aws_s3_bucket"]`,
		},
		{
			name:   "not_rc_type_in_set",
			filter: `not rc.type in {"aws_s3_bucket"}`,
		},
		{
			name:   "rc_type_neq",
			filter: `rc.type != "aws_s3_bucket"`,
		},
		{
			name:   "literal_neq_rc_type",
			filter: `"aws_s3_bucket" != rc.type`,
		},
		{
			name:   "double_negation_neq",
			filter: `not rc.type != "aws_s3_bucket"`,
		},
		{
			name:   "rc_type_neq_empty_string",
			filter: `rc.type != ""`,
		},
		{
			name:   "positive_and_negated_filter",
			filter: "rc.type == \"azurerm_storage_account\"\n\tnot rc.type == \"aws_s3_bucket\"",
		},
	}

	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			t.Parallel()
			policy := model.PolicyContent{
				Path: tc.name + ".rego",
				Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	` + tc.filter + `
	rc.change.after.https_traffic_only_enabled == false
	violation := {
		"rule_id": "NEG-VALID-001",
		"severity": "HIGH",
		"message": "negated filter should not bind excluded resource type",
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
			if !res.Valid || len(res.Diagnostics) != 0 {
				t.Errorf("expected Valid=true and 0 diagnostics for %s, got Valid=%v, diags=%+v", tc.name, res.Valid, res.Diagnostics)
			}
		})
	}

	unknownTypeCases := []struct {
		name        string
		filter      string
		unknownType string
	}{
		{
			name:        "not_rc_type_eq_typo",
			filter:      `not rc.type == "aws_s3_buckett"`,
			unknownType: "aws_s3_buckett",
		},
		{
			name:        "not_literal_eq_rc_type_typo",
			filter:      `not "aws_s3_buckett" == rc.type`,
			unknownType: "aws_s3_buckett",
		},
		{
			name:        "not_rc_type_in_array_typo",
			filter:      `not rc.type in ["aws_s3_bucket", "aws_s3_buckett"]`,
			unknownType: "aws_s3_buckett",
		},
		{
			name:        "not_rc_type_in_set_typo",
			filter:      `not rc.type in {"aws_s3_bucket", "aws_s3_buckett"}`,
			unknownType: "aws_s3_buckett",
		},
		{
			name:        "rc_type_neq_typo",
			filter:      `rc.type != "aws_s3_buckett"`,
			unknownType: "aws_s3_buckett",
		},
		{
			name:        "literal_neq_rc_type_typo",
			filter:      `"aws_s3_buckett" != rc.type`,
			unknownType: "aws_s3_buckett",
		},
	}

	for _, tc := range unknownTypeCases {
		t.Run("unknown_"+tc.name, func(t *testing.T) {
			t.Parallel()
			policy := model.PolicyContent{
				Path: tc.name + ".rego",
				Content: []byte(`package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	` + tc.filter + `
	rc.change.after.https_traffic_only_enabled == false
	violation := {
		"rule_id": "NEG-TYPO-001",
		"severity": "HIGH",
		"message": "negated filter typo should report unknown resource type",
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
				t.Fatalf("expected Valid=false for %s, got true", tc.name)
			}
			if len(res.Diagnostics) != 1 {
				t.Fatalf("expected exactly 1 diagnostic (Unknown resource type only, no false attribute error), got %d: %+v", len(res.Diagnostics), res.Diagnostics)
			}
			diag := res.Diagnostics[0]
			if diag.ResourceType != tc.unknownType || !strings.Contains(diag.Message, "Unknown resource type") || diag.Severity != "ERROR" {
				t.Errorf("unexpected diagnostic for %s: %+v", tc.name, diag)
			}
		})
	}
}

func TestVerifyPolicy_TypeAttributeDoesNotTriggerUnknownResourceType(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	schemas := model.ProviderSchemaMap{
		"aws_security_group_rule": {
			ResourceType: "aws_security_group_rule",
			Attributes: map[string]model.AttributeDef{
				"type":        {Name: "type", Type: "string", Required: true},
				"cidr_blocks": {Name: "cidr_blocks", Type: "list", Optional: true},
			},
		},
		"kubernetes_service": {
			ResourceType: "kubernetes_service",
			NestedBlocks: map[string]model.ResourceSchema{
				"spec": {
					Attributes: map[string]model.AttributeDef{
						"type": {Name: "type", Type: "string", Optional: true},
					},
					NestedBlocks: map[string]model.ResourceSchema{
						"port": {
							Attributes: map[string]model.AttributeDef{
								"type": {Name: "type", Type: "string", Optional: true},
							},
						},
					},
				},
			},
		},
	}

	content := `package tfsim

import rego.v1

# 1. Direct rc.change.after.type equality
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_security_group_rule"
	rc.change.after.type == "ingress"
	violation := {
		"rule_id": "AWS-SG-TYPE-EQ",
		"severity": "HIGH",
		"message": "ingress rule check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

# 2. Direct rc.change.after.type membership (array and set)
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_security_group_rule"
	rc.change.after.type in ["ingress", "egress"]
	rc.change.after.type in {"ingress", "egress"}
	violation := {
		"rule_id": "AWS-SG-TYPE-IN",
		"severity": "HIGH",
		"message": "ingress/egress rule check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

# 3. Nested block alias spec.type equality and membership
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "kubernetes_service"
	some spec in rc.change.after.spec
	spec.type == "LoadBalancer"
	spec.type in ["LoadBalancer", "NodePort"]
	violation := {
		"rule_id": "K8S-SVC-LB",
		"severity": "HIGH",
		"message": "LoadBalancer service check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

# 4. Out-of-order Rego unification and multi-hop aliases
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "kubernetes_service"
	alias.type == "LoadBalancer"
	p.type == "TCP"
	p = s.port[_]
	alias = s
	s = rc.change.after.spec[_]
	violation := {
		"rule_id": "K8S-SVC-OUT-OF-ORDER",
		"severity": "MEDIUM",
		"message": "out-of-order unification check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

# 4b. Multi-hop some...in aliases
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "kubernetes_service"
	some s in rc.change.after.spec
	some p in s.port
	alias := s
	alias.type == "LoadBalancer"
	p.type == "TCP"
	violation := {
		"rule_id": "K8S-SVC-MULTIHOP",
		"severity": "MEDIUM",
		"message": "multi-hop alias check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

# 5. Non-resource bindings: data ref, non-resource_changes input field, literal object, object.get
deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_security_group_rule"
	cfg := data.sg_config
	cfg.type == "strict"
	v := input.variables.rule_mode
	v.type == "enforced"
	obj := {"type": "ingress"}
	obj.type == "ingress"
	extracted := object.get(rc.change.after, "type", "ingress")
	extracted == "ingress"
	violation := {
		"rule_id": "AWS-SG-NON-RESOURCE-VARS",
		"severity": "LOW",
		"message": "non-resource var bindings check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

# 6. Four-segment input.resource_changes[_].type and parameterized helper rule
is_ingress_sg_rule(rc) if {
	rc.type == "aws_security_group_rule"
	rc.change.after.type == "ingress"
}

deny contains violation if {
	input.resource_changes[_].type == "aws_security_group_rule"
	some rc in input.resource_changes
	is_ingress_sg_rule(rc)
	violation := {
		"rule_id": "AWS-SG-HELPER",
		"severity": "MEDIUM",
		"message": "helper and 4-segment ref check",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{
		Path:    "type_attributes_valid.rego",
		Content: []byte(content),
	}, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Errorf("expected Valid == true and 0 diagnostics for valid .type attribute checks, got Valid=%v, diags=%+v", res.Valid, res.Diagnostics)
	}
}

func TestVerifyPolicy_TypeAttributeRegressions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	schemas := model.ProviderSchemaMap{
		"aws_s3_bucket": {
			ResourceType: "aws_s3_bucket",
			Attributes: map[string]model.AttributeDef{
				"bucket": {Name: "bucket", Type: "string", Optional: true},
			},
		},
		"aws_security_group_rule": {
			ResourceType: "aws_security_group_rule",
			Attributes: map[string]model.AttributeDef{
				"type": {Name: "type", Type: "string", Required: true},
			},
		},
		"kubernetes_service": {
			ResourceType: "kubernetes_service",
			NestedBlocks: map[string]model.ResourceSchema{
				"metadata": {
					Attributes: map[string]model.AttributeDef{
						"name": {Name: "name", Type: "string", Optional: true},
					},
				},
			},
		},
	}

	v := verifier.NewVerifier()

	t.Run("UnknownResourceTypeOnInvalidRcTypeAndMembershipAndFourSegment", func(t *testing.T) {
		t.Parallel()

		content := `package tfsim

import rego.v1

helper_unknown(rc) if {
	rc.type == "aws_helper_unknown"
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_unknown_eq"
	rc.type in ["aws_s3_bucket", "aws_unknown_in"]
	input.resource_changes[_].type == "aws_unknown_four_seg"
	violation := {
		"rule_id": "UNKNOWN-TYPE-REGRESSION",
		"severity": "HIGH",
		"message": "unknown resource types",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	helper_unknown(rc)
	violation := {
		"rule_id": "UNKNOWN-HELPER-TYPE-REGRESSION",
		"severity": "HIGH",
		"message": "unknown helper resource type",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
		res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{
			Path:    "unknown_types.rego",
			Content: []byte(content),
		}, schemas)
		if err != nil {
			t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
		}
		if res.Valid {
			t.Fatal("expected Valid == false for unknown resource types, got true")
		}

		expected := map[string]int{
			"aws_helper_unknown":   6,
			"aws_unknown_eq":       11,
			"aws_unknown_in":       12,
			"aws_unknown_four_seg": 13,
		}
		found := make(map[string]int)
		for _, d := range res.Diagnostics {
			if strings.Contains(d.Message, "Unknown resource type") && d.Severity == "ERROR" {
				found[d.ResourceType] = d.Line
			}
		}
		for rt, wantLine := range expected {
			gotLine, ok := found[rt]
			if !ok {
				t.Errorf("expected Unknown resource type diagnostic for %q, got diagnostics: %+v", rt, res.Diagnostics)
				continue
			}
			if gotLine != wantLine {
				t.Errorf("expected line %d for %q, got line %d", wantLine, rt, gotLine)
			}
		}
	})

	t.Run("InvalidTypeAttributeFlagsSchemaErrorNotUnknownResourceType", func(t *testing.T) {
		t.Parallel()

		content := `package tfsim

import rego.v1

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	rc.change.after.type == "standard"
	violation := {
		"rule_id": "INVALID-TYPE-ATTR-001",
		"severity": "HIGH",
		"message": "aws_s3_bucket has no type attribute",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}

deny contains violation if {
	some rc in input.resource_changes
	rc.type == "kubernetes_service"
	some meta in rc.change.after.metadata
	meta.type == "ClusterIP"
	violation := {
		"rule_id": "INVALID-NESTED-TYPE-ATTR-001",
		"severity": "HIGH",
		"message": "kubernetes_service.metadata has no type attribute",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`
		res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{
			Path:    "invalid_type_attr.rego",
			Content: []byte(content),
		}, schemas)
		if err != nil {
			t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
		}
		if res.Valid {
			t.Fatal("expected Valid == false for invalid .type schema attributes, got true")
		}

		var foundS3TypeAttr, foundK8sMetaTypeAttr bool
		for _, d := range res.Diagnostics {
			if strings.Contains(d.Message, "Unknown resource type") {
				t.Errorf("unexpected Unknown resource type diagnostic: %+v", d)
			}
			if d.ResourceType == "aws_s3_bucket" && d.InvalidPath == "type" && d.Severity == "ERROR" {
				foundS3TypeAttr = true
			}
			if d.ResourceType == "kubernetes_service" && d.InvalidPath == "type" && d.Severity == "ERROR" {
				foundK8sMetaTypeAttr = true
			}
		}
		if !foundS3TypeAttr {
			t.Errorf("expected schema ERROR diagnostic for aws_s3_bucket.type, got: %+v", res.Diagnostics)
		}
		if !foundK8sMetaTypeAttr {
			t.Errorf("expected schema ERROR diagnostic for kubernetes_service.metadata.type, got: %+v", res.Diagnostics)
		}
	})
}

func TestVerifyPolicy_NestedCallArgTypeCheckNotResource(t *testing.T) {
	t.Parallel()

	schemas := model.ProviderSchemaMap{
		"aws_security_group_rule": {
			ResourceType: "aws_security_group_rule",
			Attributes: map[string]model.AttributeDef{
				"type": {Name: "type", Type: "string"},
			},
		},
	}

	policy := model.PolicyContent{
		Path: "nested_call_type.rego",
		Content: []byte(`package tfsim

import rego.v1

pick_first(items) := items[0]

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type == "aws_security_group_rule"
	entry := pick_first([rc.change.after])
	entry.type == "ingress"
	msg := {
		"rule_id": "AWS-NESTED-CALL-001",
		"severity": "HIGH",
		"message": "nested call arg must not be treated as resource type",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(context.Background(), policy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Fatalf("expected Valid == true with 0 diagnostics, got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
	}
}

func TestVerifyPolicy_ScopedComprehensionsAndEvery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	type expectedDiag struct {
		line         int
		resourceType string
		invalidPath  string
	}

	tests := []struct {
		name      string
		policy    string
		wantValid bool
		wantDiags []expectedDiag
	}{
		{
			name: "array_comprehension_term_and_body_typos",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	bad := [r.bad_term_attr |
		some r in rc.change.after.logging
		r.bad_body_attr == "x"
	]
	count(bad) > 0
	msg := {
		"rule_id": "TEST-ARR-001",
		"severity": "HIGH",
		"message": "array comp typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{line: 8, resourceType: "aws_s3_bucket", invalidPath: "bad_term_attr"},
				{line: 10, resourceType: "aws_s3_bucket", invalidPath: "bad_body_attr"},
			},
		},
		{
			name: "array_comprehension_valid_chained_out_of_order",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	algs := [d.sse_algorithm |
		d = rule.apply_server_side_encryption_by_default[0]
		rule = ssec.rule[0]
		ssec = rc.change.after.server_side_encryption_configuration[0]
	]
	count(algs) == 0
	msg := {
		"rule_id": "TEST-ARR-002",
		"severity": "HIGH",
		"message": "valid chained array comp",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: true,
		},
		{
			name: "set_comprehension_term_and_body_typos",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	bad := {v.bad_set_term |
		some v in rc.change.after.versioning
		v.bad_set_body == true
	}
	count(bad) > 0
	msg := {
		"rule_id": "TEST-SET-001",
		"severity": "HIGH",
		"message": "set comp typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{line: 8, resourceType: "aws_s3_bucket", invalidPath: "bad_set_term"},
				{line: 10, resourceType: "aws_s3_bucket", invalidPath: "bad_set_body"},
			},
		},
		{
			name: "set_comprehension_valid",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	enabled_vals := {v.enabled |
		some v in rc.change.after.versioning
		v.mfa_delete == false
	}
	count(enabled_vals) > 0
	msg := {
		"rule_id": "TEST-SET-002",
		"severity": "HIGH",
		"message": "valid set comp",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: true,
		},
		{
			name: "object_comprehension_key_value_and_body_typos",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	bad := {l.bad_obj_key: l.bad_obj_val |
		some l in rc.change.after.logging
		l.bad_obj_body == "logs/"
	}
	count(bad) > 0
	msg := {
		"rule_id": "TEST-OBJ-001",
		"severity": "HIGH",
		"message": "obj comp typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{line: 8, resourceType: "aws_s3_bucket", invalidPath: "bad_obj_key"},
				{line: 8, resourceType: "aws_s3_bucket", invalidPath: "bad_obj_val"},
				{line: 10, resourceType: "aws_s3_bucket", invalidPath: "bad_obj_body"},
			},
		},
		{
			name: "object_comprehension_valid",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	mapping := {l.target_bucket: l.target_prefix |
		some l in rc.change.after.logging
		l.target_bucket != ""
	}
	count(mapping) == 0
	msg := {
		"rule_id": "TEST-OBJ-002",
		"severity": "HIGH",
		"message": "valid obj comp",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: true,
		},
		{
			name: "rule_head_comprehension_typo",
			policy: `package tfsim

import rego.v1

bad_targets(rc) := [l.bad_head_attr | some l in rc.change.after.logging]

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	targets := bad_targets(rc)
	count(targets) > 0
	msg := {
		"rule_id": "TEST-HEAD-001",
		"severity": "HIGH",
		"message": "head comp typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{line: 5, resourceType: "aws_s3_bucket", invalidPath: "bad_head_attr"},
			},
		},
		{
			name: "every_single_var_kv_wildcard_and_var_domain_typos",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	every l in rc.change.after.logging {
		l.bad_single_every == "x"
	}
	every idx, v in rc.change.after.versioning {
		idx >= 0
		v.bad_kv_every == true
	}
	every _, v2 in rc.change.after.versioning {
		v2.bad_wild_every == true
	}
	logs := rc.change.after.logging
	every l2 in logs {
		l2.bad_var_domain == "y"
	}
	msg := {
		"rule_id": "TEST-EVERY-001",
		"severity": "HIGH",
		"message": "every typos",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{line: 9, resourceType: "aws_s3_bucket", invalidPath: "bad_single_every"},
				{line: 13, resourceType: "aws_s3_bucket", invalidPath: "bad_kv_every"},
				{line: 16, resourceType: "aws_s3_bucket", invalidPath: "bad_wild_every"},
				{line: 20, resourceType: "aws_s3_bucket", invalidPath: "bad_var_domain"},
			},
		},
		{
			name: "every_domain_typo",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	every r in rc.change.after.bad_domain_block {
		r != null
	}
	msg := {
		"rule_id": "TEST-EVERY-002",
		"severity": "HIGH",
		"message": "every domain typo",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{line: 8, resourceType: "aws_s3_bucket", invalidPath: "bad_domain_block"},
			},
		},
		{
			name: "every_valid_nested",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	every ssec in rc.change.after.server_side_encryption_configuration {
		every rule in ssec.rule {
			rule.bucket_key_enabled == true
			every def in rule.apply_server_side_encryption_by_default {
				def.sse_algorithm == "aws:kms"
			}
		}
	}
	msg := {
		"rule_id": "TEST-EVERY-003",
		"severity": "HIGH",
		"message": "valid nested every",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: true,
		},
		{
			name: "nested_comprehension_in_every_and_every_in_comprehension",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	every ssec in rc.change.after.server_side_encryption_configuration {
		bad_algs := [d.bad_nested_comp |
			some r in ssec.rule
			some d in r.apply_server_side_encryption_by_default
		]
		count(bad_algs) > 0
	}
	bad_ssecs := [ssec |
		some ssec in rc.change.after.server_side_encryption_configuration
		every r in ssec.rule {
			r.bad_nested_every == true
		}
	]
	count(bad_ssecs) > 0
	msg := {
		"rule_id": "TEST-NESTED-001",
		"severity": "HIGH",
		"message": "nested comp and every",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{line: 9, resourceType: "aws_s3_bucket", invalidPath: "bad_nested_comp"},
				{line: 18, resourceType: "aws_s3_bucket", invalidPath: "bad_nested_every"},
			},
		},
		{
			name: "shadowing_no_leak_and_no_false_positives",
			policy: `package tfsim

import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	some r in rc.change.after.logging
	r.target_bucket != ""
	every r in [{"non_schema_every_val": "x"}] {
		r.non_schema_every_val == "x"
	}
	every r, v in rc.change.after.versioning {
		r.non_schema_every_key == "y"
		v.enabled == true
	}
	non_schema := [r.non_schema_comp_val |
		some r in [{"non_schema_comp_val": "c"}]
	]
	count(non_schema) >= 0
	leaked := [x.target_bucket | some x in rc.change.after.logging]
	count(leaked) >= 0
	x := {"custom_key": "ok"}
	x.custom_key == "ok"
	r.bad_after_shadow == "z"
	msg := {
		"rule_id": "TEST-SHADOW-001",
		"severity": "HIGH",
		"message": "shadowing test",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`,
			wantValid: false,
			wantDiags: []expectedDiag{
				{line: 25, resourceType: "aws_s3_bucket", invalidPath: "bad_after_shadow"},
			},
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
				t.Fatalf("VerifyPolicyContents failed: %v", err)
			}
			if res.Valid != tc.wantValid {
				t.Fatalf("Valid = %v, want %v; diagnostics: %+v", res.Valid, tc.wantValid, res.Diagnostics)
			}
			if len(res.Diagnostics) != len(tc.wantDiags) {
				t.Fatalf("got %d diagnostics, want %d: %+v", len(res.Diagnostics), len(tc.wantDiags), res.Diagnostics)
			}
			for i, want := range tc.wantDiags {
				got := res.Diagnostics[i]
				if got.Line != want.line || got.ResourceType != want.resourceType || got.InvalidPath != want.invalidPath {
					t.Errorf("diag[%d] = {Line:%d, ResourceType:%q, InvalidPath:%q}, want {Line:%d, ResourceType:%q, InvalidPath:%q} (msg: %q)",
						i, got.Line, got.ResourceType, got.InvalidPath, want.line, want.resourceType, want.invalidPath, got.Message)
				}
				if got.Severity != "ERROR" {
					t.Errorf("diag[%d].Severity = %q, want ERROR", i, got.Severity)
				}
			}
		})
	}
}

func TestVerifyPolicy_ChildScopeShadowsOuterResourceVarAndSkipsNegatedBinding(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	p := parser.NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")
	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("LoadProviderSchemas failed: %v", err)
	}

	policy := model.PolicyContent{
		Path: "shadow_resource_var.rego",
		Content: []byte(`package tfsim

import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type == "aws_s3_bucket"
	rc.change.after.bucket != ""

	items := [{"change": {"after": {"custom_field": true}}}]
	xs := [rc.change.after.custom_field | some rc in items]
	count(xs) > 0

	every rc in items {
		rc.change.after.custom_field == true
	}

	other := {"custom_sub": true}
	not other == rc.change.after
	other.custom_sub == true

	msg := {
		"rule_id": "AWS-SHADOW-001",
		"severity": "HIGH",
		"message": "shadowed resource var must not leak outer type",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
	}
}
`),
	}

	v := verifier.NewVerifier()
	res, err := v.VerifyPolicyContents(ctx, policy, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Fatalf("expected Valid == true with 0 diagnostics, got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
	}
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

const complexProbeSchemaJSON = `{
	"format_version": "1.0",
	"provider_schemas": {
		"registry.terraform.io/example/test": {
			"resource_schemas": {
				"example_complex": {
					"block": {
						"attributes": {
							"name": {
								"type": "string",
								"required": true
							},
							"tags": {
								"type": ["map", "string"],
								"optional": true
							},
							"dynamic_blob": {
								"type": "dynamic",
								"optional": true
							},
							"ingress_list": {
								"type": ["list", ["object", {
									"from_port": "number",
									"to_port": "number",
									"protocol": "string"
								}]],
								"optional": true
							},
							"ingress_set": {
								"type": ["set", ["object", {
									"from_port": "number",
									"protocol": "string"
								}]],
								"optional": true
							},
							"config": {
								"type": ["object", {
									"enabled": "bool",
									"tls": ["object", {
										"min_version": "string"
									}]
								}],
								"optional": true
							},
							"targets": {
								"type": ["map", ["object", {
									"port": "number",
									"enabled": "bool"
								}]],
								"optional": true
							},
							"tag_maps": {
								"type": ["list", ["map", "string"]],
								"optional": true
							},
							"obj_maps": {
								"type": ["list", ["map", ["object", {
									"enabled": "bool"
								}]]],
								"optional": true
							},
							"nested_map_attr": {
								"nested_type": {
									"nesting_mode": "map",
									"attributes": {
										"enabled": {
											"type": "bool",
											"required": true
										},
										"priority": {
											"type": "number",
											"optional": true
										}
									}
								},
								"optional": true
							}
						},
						"block_types": {
							"map_block": {
								"nesting_mode": "map",
								"block": {
									"attributes": {
										"enabled": {
											"type": "bool",
											"required": true
										},
										"mode": {
											"type": "string",
											"optional": true
										}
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

func loadComplexProbeSchemas(t *testing.T) model.ProviderSchemaMap {
	t.Helper()
	p := parser.NewParser()
	schemas, err := p.LoadProviderSchemasReader(context.Background(), strings.NewReader(complexProbeSchemaJSON))
	if err != nil {
		t.Fatalf("LoadProviderSchemasReader failed: %v", err)
	}
	return schemas
}

func TestVerifyPolicy_RecursiveTypesAndNestingModes_ValidProbes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	schemas := loadComplexProbeSchemas(t)
	v := verifier.NewVerifier()

	cases := []struct {
		name   string
		policy string
	}{
		{
			name: "6a_list_of_object_iterated_indexed_and_assigned",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	some rule in rc.change.after.ingress_list
	rule.from_port == 80
	rc.change.after.ingress_list[0].to_port == 443
	rc.change.after.ingress_list[_].protocol == "tcp"
	rules := rc.change.after.ingress_list
	rules[0].from_port == 80
	some r in rules
	r.protocol == "tcp"
	v := {"rule_id": "P6A", "severity": "HIGH", "message": "ok", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
		},
		{
			name: "6b_set_of_object_iterated_and_wildcard",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	some rule in rc.change.after.ingress_set
	rule.from_port == 22
	rc.change.after.ingress_set[_].protocol == "tcp"
	v := {"rule_id": "P6B", "severity": "HIGH", "message": "ok", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
		},
		{
			name: "6c_typed_object_direct_nested_and_assigned",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rc.change.after.config.enabled == true
	rc.change.after.config.tls.min_version == "1.2"
	cfg := rc.change.after.config
	cfg.enabled == true
	v := {"rule_id": "P6C", "severity": "HIGH", "message": "ok", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
		},
		{
			name: "6d_map_of_object_keyed_iterated_and_assigned",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rc.change.after.targets["primary"].port == 443
	rc.change.after.targets[_].enabled == true
	some target in rc.change.after.targets
	target.port == 443
	some name, tgt in rc.change.after.targets
	name != ""
	tgt.enabled == true
	targets := rc.change.after.targets
	targets["secondary"].port == 8443
	some t2 in targets
	t2.enabled == true
	v := {"rule_id": "P6D", "severity": "HIGH", "message": "ok", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
		},
		{
			name: "6e_list_of_map_string_and_list_of_map_object",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	some m in rc.change.after.tag_maps
	m["env"] == "prod"
	rc.change.after.tag_maps[0].owner == "sec"
	some om in rc.change.after.obj_maps
	om["primary"].enabled == true
	v := {"rule_id": "P6E", "severity": "HIGH", "message": "ok", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
		},
		{
			name: "6f_nested_block_map_nesting_mode",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rc.change.after.map_block["primary"].enabled == true
	rc.change.after.map_block[_].mode == "strict"
	some blk in rc.change.after.map_block
	blk.enabled == true
	some k, b in rc.change.after.map_block
	k != ""
	b.mode == "strict"
	mb := rc.change.after.map_block
	mb["secondary"].enabled == false
	some b2 in mb
	b2.enabled == true
	v := {"rule_id": "P6F", "severity": "HIGH", "message": "ok", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
		},
		{
			name: "6g_attribute_nested_type_map_nesting_mode",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rc.change.after.nested_map_attr["primary"].enabled == true
	rc.change.after.nested_map_attr[_].priority == 10
	some item in rc.change.after.nested_map_attr
	item.enabled == true
	nma := rc.change.after.nested_map_attr
	nma["backup"].priority == 20
	v := {"rule_id": "P6G", "severity": "HIGH", "message": "ok", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
		},
		{
			name: "freeform_map_string_and_dynamic",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rc.change.after.tags["env"] == "prod"
	rc.change.after.tags.cost_center == "eng"
	rc.change.after.dynamic_blob.arbitrary.deep.path == "ok"
	v := {"rule_id": "FREEFORM", "severity": "HIGH", "message": "ok", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{
				Path:    tc.name + ".rego",
				Content: []byte(tc.policy),
			}, schemas)
			if err != nil {
				t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
			}
			if !res.Valid || len(res.Diagnostics) != 0 {
				t.Errorf("expected Valid=true and 0 diagnostics for %s, got Valid=%v diagnostics=%+v", tc.name, res.Valid, res.Diagnostics)
			}
		})
	}
}

func TestVerifyPolicy_RecursiveTypesAndNestingModes_TypoAndInvalidProbes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	schemas := loadComplexProbeSchemas(t)
	v := verifier.NewVerifier()

	cases := []struct {
		name           string
		policy         string
		wantLine       int
		wantPath       string
		wantSuggestion string
	}{
		{
			name: "6a_typo_in_list_of_object",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	some rule in rc.change.after.ingress_list
	rule.from_prt == 80
	v := {"rule_id": "E6A", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine:       8,
			wantPath:       "from_prt",
			wantSuggestion: "from_port",
		},
		{
			name: "6a_direct_field_on_assigned_list_without_indexing",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rules := rc.change.after.ingress_list
	rules.from_port == 80
	v := {"rule_id": "E6A-NOIDX", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine: 8,
			wantPath: "ingress_list",
		},
		{
			name: "6b_typo_in_set_of_object",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	some rule in rc.change.after.ingress_set
	rule.protoclo == "tcp"
	v := {"rule_id": "E6B", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine:       8,
			wantPath:       "protoclo",
			wantSuggestion: "protocol",
		},
		{
			name: "6c_typo_in_typed_object",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rc.change.after.config.enabeld == true
	v := {"rule_id": "E6C", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine:       7,
			wantPath:       "enabeld",
			wantSuggestion: "enabled",
		},
		{
			name: "6c_typo_in_nested_typed_object",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rc.change.after.config.tls.min_vers == "1.2"
	v := {"rule_id": "E6C-NEST", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine:       7,
			wantPath:       "min_vers",
			wantSuggestion: "min_version",
		},
		{
			name: "6d_typo_in_map_of_object_keyed",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rc.change.after.targets["primary"].prt == 443
	v := {"rule_id": "E6D-KEY", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine:       7,
			wantPath:       "prt",
			wantSuggestion: "port",
		},
		{
			name: "6d_typo_in_map_of_object_iterated",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	some target in rc.change.after.targets
	target.enabeld == true
	v := {"rule_id": "E6D-ITER", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine:       8,
			wantPath:       "enabeld",
			wantSuggestion: "enabled",
		},
		{
			name: "6e_typo_in_list_of_map_of_object",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	some om in rc.change.after.obj_maps
	om["primary"].enabeld == true
	v := {"rule_id": "E6E", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine:       8,
			wantPath:       "enabeld",
			wantSuggestion: "enabled",
		},
		{
			name: "6f_typo_in_map_nested_block_keyed",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rc.change.after.map_block["primary"].enabeld == true
	v := {"rule_id": "E6F-KEY", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine:       7,
			wantPath:       "enabeld",
			wantSuggestion: "enabled",
		},
		{
			name: "6f_typo_in_map_nested_block_wildcard",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	rc.change.after.map_block[_].enabeld == true
	v := {"rule_id": "E6F-WILD", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine:       7,
			wantPath:       "enabeld",
			wantSuggestion: "enabled",
		},
		{
			name: "6g_typo_in_nested_attr_map",
			policy: `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	some item in rc.change.after.nested_map_attr
	item.enabeld == true
	v := {"rule_id": "E6G", "severity": "HIGH", "message": "bad", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`,
			wantLine:       8,
			wantPath:       "enabeld",
			wantSuggestion: "enabled",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{
				Path:    tc.name + ".rego",
				Content: []byte(tc.policy),
			}, schemas)
			if err != nil {
				t.Fatalf("VerifyPolicyContents returned unexpected error: %v", err)
			}
			if res.Valid {
				t.Fatalf("expected Valid=false for %s, got Valid=true", tc.name)
			}
			var matched bool
			for _, d := range res.Diagnostics {
				if d.Severity == "ERROR" && d.ResourceType == "example_complex" && d.InvalidPath == tc.wantPath {
					matched = true
					if d.Line != tc.wantLine {
						t.Errorf("expected Line == %d, got %d (diag: %+v)", tc.wantLine, d.Line, d)
					}
					if tc.wantSuggestion != "" && !strings.Contains(d.Message, tc.wantSuggestion) {
						t.Errorf("expected diagnostic message to suggest %q, got %q", tc.wantSuggestion, d.Message)
					}
				}
			}
			if !matched {
				t.Errorf("expected ERROR diagnostic for InvalidPath=%q, got: %+v", tc.wantPath, res.Diagnostics)
			}
		})
	}
}

func TestVerifyPolicy_RemediationPath_TypedObjectsMapsAndMapBlocks(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	schemas := loadComplexProbeSchemas(t)
	v := verifier.NewVerifier()

	validRem := `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	v := {
		"rule_id": "REM-OK-1",
		"severity": "HIGH",
		"message": "valid typed object leaf",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["config", "enabled"],
			"suggested_value": true,
			"description": "enable config",
		},
	}
}

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	v := {
		"rule_id": "REM-OK-2",
		"severity": "HIGH",
		"message": "valid map(object) leaf",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["targets", "primary", "port"],
			"suggested_value": 443,
			"description": "set port",
		},
	}
}

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	v := {
		"rule_id": "REM-OK-3",
		"severity": "HIGH",
		"message": "valid map-nested block leaf attribute",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["map_block", "primary", "enabled"],
			"suggested_value": true,
			"description": "enable map block",
		},
	}
}
`
	res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{Path: "rem_valid.rego", Content: []byte(validRem)}, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Errorf("expected Valid=true for valid remediation paths, got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
	}

	invalidRem := `package tfsim
import rego.v1

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	v := {
		"rule_id": "REM-BAD-BLOCK",
		"severity": "HIGH",
		"message": "map_block leaf must be rejected",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["map_block"],
			"suggested_value": true,
			"description": "bad block target",
		},
	}
}

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	v := {
		"rule_id": "REM-BAD-BLOCK-KEY",
		"severity": "HIGH",
		"message": "map_block key leaf must be rejected",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["map_block", "primary"],
			"suggested_value": true,
			"description": "bad block key target",
		},
	}
}

deny contains v if {
	some rc in input.resource_changes
	rc.type == "example_complex"
	v := {
		"rule_id": "REM-BAD-OBJ-TYPO",
		"severity": "HIGH",
		"message": "typed object typo must be rejected",
		"resource_address": rc.address,
		"resource_type": rc.type,
		"resource_name": rc.name,
		"remediation": {
			"attribute_path": ["config", "enabeld"],
			"suggested_value": true,
			"description": "typo",
		},
	}
}
`
	res, err = v.VerifyPolicyContents(ctx, model.PolicyContent{Path: "rem_invalid.rego", Content: []byte(invalidRem)}, schemas)
	if err != nil {
		t.Fatalf("VerifyPolicyContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid=false for invalid remediation paths")
	}
	if len(res.Diagnostics) != 3 {
		t.Fatalf("expected 3 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
	var foundBlock, foundBlockKey, foundObjTypo bool
	for _, d := range res.Diagnostics {
		switch d.InvalidPath {
		case "map_block":
			if strings.Contains(d.Message, "is a nested block") {
				foundBlock = true
			}
		case "primary":
			if strings.Contains(d.Message, "is a nested block") {
				foundBlockKey = true
			}
		case "enabeld":
			if strings.Contains(d.Message, "enabled") {
				foundObjTypo = true
			}
		}
	}
	if !foundBlock || !foundBlockKey || !foundObjTypo {
		t.Errorf("missing expected remediation diagnostics (block=%v blockKey=%v objTypo=%v): %+v", foundBlock, foundBlockKey, foundObjTypo, res.Diagnostics)
	}
}

func TestVerifyPolicy_RootIterationShortSuggestionAndNegatedBinding(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	schemas := model.ProviderSchemaMap{
		"example_short": {
			ResourceType: "example_short",
			Attributes: map[string]model.AttributeDef{
				"bc": {Name: "bc", Type: "string"},
			},
		},
	}
	v := verifier.NewVerifier()

	t.Run("iterating rc.change.after does not bind element to root resource schema", func(t *testing.T) {
		t.Parallel()
		policy := `package tfsim
import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "example_short"
	some val in rc.change.after
	val.nested_dynamic_key == true
	msg := {"rule_id": "R1", "severity": "HIGH", "message": "x", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`
		res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{Path: "root_iter.rego", Content: []byte(policy)}, schemas)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.Valid || len(res.Diagnostics) != 0 {
			t.Fatalf("expected Valid=true with 0 diagnostics, got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
		}
	})

	t.Run("short unrelated attribute does not suggest distant candidate", func(t *testing.T) {
		t.Parallel()
		policy := `package tfsim
import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "example_short"
	rc.change.after.a == "x"
	msg := {"rule_id": "R2", "severity": "HIGH", "message": "x", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`
		res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{Path: "short_suggest.rego", Content: []byte(policy)}, schemas)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Valid || len(res.Diagnostics) != 1 {
			t.Fatalf("expected 1 diagnostic for 'a', got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
		}
		if strings.Contains(res.Diagnostics[0].Message, "did you mean") {
			t.Errorf("expected no suggestion for short unrelated name 'a' vs 'bc', got %q", res.Diagnostics[0].Message)
		}
	})

	t.Run("negated equality does not bind variable", func(t *testing.T) {
		t.Parallel()
		policy := `package tfsim
import rego.v1

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "example_short"
	other := {"custom_field": true}
	not other == rc.change.after
	other.custom_field == true
	msg := {"rule_id": "R3", "severity": "HIGH", "message": "x", "resource_address": rc.address, "resource_type": rc.type, "resource_name": rc.name}
}
`
		res, err := v.VerifyPolicyContents(ctx, model.PolicyContent{Path: "neg_bind.rego", Content: []byte(policy)}, schemas)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.Valid || len(res.Diagnostics) != 0 {
			t.Fatalf("expected Valid=true with 0 diagnostics, got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
		}
	})
}
