package verifier_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/verifier"
)

func TestVerifier_WithData_EvaluatesPassAndFailFixtures(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	policyContent := `package terraform.regions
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
		"message": sprintf("Region %s is not approved", [region]),
	}
}
`
	passPlan := `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"resource_changes": [{
			"address": "aws_s3_bucket.ok",
			"type": "aws_s3_bucket",
			"name": "ok",
			"provider_name": "registry.terraform.io/hashicorp/aws",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {"bucket": "ok", "region": "us-east-1"},
				"after_unknown": {}
			}
		}]
	}`
	failPlan := `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"resource_changes": [{
			"address": "aws_s3_bucket.bad",
			"type": "aws_s3_bucket",
			"name": "bad",
			"provider_name": "registry.terraform.io/hashicorp/aws",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {"bucket": "bad", "region": "eu-north-1"},
				"after_unknown": {}
			}
		}]
	}`

	passPath := filepath.Join(tmp, "pass.json")
	failPath := filepath.Join(tmp, "fail.json")
	if err := os.WriteFile(passPath, []byte(passPlan), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(failPath, []byte(failPlan), 0o600); err != nil {
		t.Fatal(err)
	}

	policies := []model.PolicyContent{{Path: "regions.rego", Content: []byte(policyContent)}}

	// With matching external data, both pass and fail fixtures succeed.
	v := verifier.NewVerifier(verifier.WithData(map[string]any{
		"approved_regions": []any{"us-east-1"},
	}))
	res, err := v.VerifyPoliciesContentsWithFixtures(context.Background(), policies, nil, []string{passPath}, []string{failPath})
	if err != nil {
		t.Fatalf("VerifyPoliciesContentsWithFixtures failed: %v", err)
	}
	if !res.Valid {
		t.Fatalf("expected Valid=true with external data, got diagnostics: %+v", res.Diagnostics)
	}

	// Without external data, pass fixture fails because data.approved_regions is undefined.
	vNoData := verifier.NewVerifier()
	resNoData, err := vNoData.VerifyPoliciesContentsWithFixtures(context.Background(), policies, nil, []string{passPath}, []string{failPath})
	if err != nil {
		t.Fatalf("VerifyPoliciesContentsWithFixtures(no data) failed: %v", err)
	}
	if resNoData.Valid {
		t.Fatal("expected Valid=false when external data is omitted and pass fixture references data.approved_regions")
	}
}

func TestVerifier_WithData_MisspelledTopLevelAndNestedKeys(t *testing.T) {
	t.Parallel()

	policyContent := `package terraform.buckets
import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type == "aws_s3_bucket"
	rc.change.after.bucket in data.blocked_bukcets
	not rc.change.after.region in data.org.allowed_regins
	not rc.change.after.env in data.totally_unrelated_xyz
	msg := {
		"rule_id": "ORG-S3-001",
		"severity": "HIGH",
		"resource_address": rc.address,
		"message": "blocked",
	}
}
`
	v := verifier.NewVerifier(verifier.WithData(map[string]any{
		"blocked_buckets": []any{"legacy-public"},
		"org": map[string]any{
			"allowed_regions": []any{"us-east-1"},
		},
	}))

	res, err := v.VerifyPoliciesContents(context.Background(), []model.PolicyContent{
		{Path: "buckets.rego", Content: []byte(policyContent)},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyPoliciesContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid=false for misspelled external data references")
	}
	if len(res.Diagnostics) != 3 {
		t.Fatalf("expected 3 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}

	// Diagnostics should be deterministically sorted by Line ASC.
	d0 := res.Diagnostics[0]
	if d0.Line != 7 || d0.ResourceType != "data" || d0.InvalidPath != "blocked_bukcets" || d0.Severity != "ERROR" {
		t.Errorf("unexpected diagnostic[0]: %+v", d0)
	}
	if !strings.Contains(d0.Message, `did you mean "blocked_buckets"?`) {
		t.Errorf("expected typo suggestion for blocked_buckets, got %q", d0.Message)
	}

	d1 := res.Diagnostics[1]
	if d1.Line != 8 || d1.ResourceType != "data" || d1.InvalidPath != "org.allowed_regins" || d1.Severity != "ERROR" {
		t.Errorf("unexpected diagnostic[1]: %+v", d1)
	}
	if !strings.Contains(d1.Message, `did you mean "allowed_regions"?`) {
		t.Errorf("expected typo suggestion for allowed_regions, got %q", d1.Message)
	}

	d2 := res.Diagnostics[2]
	if d2.Line != 9 || d2.ResourceType != "data" || d2.InvalidPath != "totally_unrelated_xyz" || d2.Severity != "ERROR" {
		t.Errorf("unexpected diagnostic[2]: %+v", d2)
	}
	if strings.Contains(d2.Message, "did you mean") {
		t.Errorf("expected no typo suggestion for unrelated key, got %q", d2.Message)
	}
}

func TestVerifier_WithData_ImportAliases(t *testing.T) {
	t.Parallel()

	extData := map[string]any{
		"org": map[string]any{
			"blocked_buckets": []any{"bad-bucket"},
			"allowed_regions": []any{"us-east-1"},
		},
	}

	t.Run("ValidImportAliasesPass", func(t *testing.T) {
		t.Parallel()
		policyContent := `package terraform.aliases_ok
import rego.v1
import data.org as cfg
import data.org.allowed_regions

deny contains msg if {
	rc := input.resource_changes[_]
	rc.change.after.bucket in cfg.blocked_buckets
	not rc.change.after.region in allowed_regions
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}
`
		v := verifier.NewVerifier(verifier.WithData(extData))
		res, err := v.VerifyPoliciesContents(context.Background(), []model.PolicyContent{
			{Path: "aliases_ok.rego", Content: []byte(policyContent)},
		}, nil)
		if err != nil {
			t.Fatalf("VerifyPoliciesContents failed: %v", err)
		}
		if !res.Valid {
			t.Fatalf("expected Valid=true for valid import aliases, got diagnostics: %+v", res.Diagnostics)
		}
	})

	t.Run("InvalidAliasedFieldAndInvalidImportPath", func(t *testing.T) {
		t.Parallel()
		policyContent := `package terraform.aliases_bad
import rego.v1
import data.org as cfg
import data.org.allowed_regins

deny contains msg if {
	rc := input.resource_changes[_]
	rc.change.after.bucket in cfg.blocked_bukcets
	not rc.change.after.region in allowed_regins
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}
`
		v := verifier.NewVerifier(verifier.WithData(extData))
		res, err := v.VerifyPoliciesContents(context.Background(), []model.PolicyContent{
			{Path: "aliases_bad.rego", Content: []byte(policyContent)},
		}, nil)
		if err != nil {
			t.Fatalf("VerifyPoliciesContents failed: %v", err)
		}
		if res.Valid {
			t.Fatal("expected Valid=false for invalid import path and aliased field")
		}
		if len(res.Diagnostics) != 2 {
			t.Fatalf("expected 2 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
		}

		// Line 4: import data.org.allowed_regins
		if res.Diagnostics[0].Line != 4 || res.Diagnostics[0].InvalidPath != "org.allowed_regins" || res.Diagnostics[0].ResourceType != "data" {
			t.Errorf("unexpected diagnostic[0]: %+v", res.Diagnostics[0])
		}
		if !strings.Contains(res.Diagnostics[0].Message, `did you mean "allowed_regions"?`) {
			t.Errorf("expected suggestion for allowed_regions, got %q", res.Diagnostics[0].Message)
		}

		// Line 8: cfg.blocked_bukcets
		if res.Diagnostics[1].Line != 8 || res.Diagnostics[1].InvalidPath != "org.blocked_bukcets" || res.Diagnostics[1].ResourceType != "data" {
			t.Errorf("unexpected diagnostic[1]: %+v", res.Diagnostics[1])
		}
		if !strings.Contains(res.Diagnostics[1].Message, `did you mean "blocked_buckets"?`) {
			t.Errorf("expected suggestion for blocked_buckets, got %q", res.Diagnostics[1].Message)
		}
	})
}

func TestVerifier_WithData_SkipsLoadedRegoPackages(t *testing.T) {
	t.Parallel()

	helperPolicy := `package helpers.common
import rego.v1

is_blocked(name) if {
	name in data.blocked_buckets
}
`
	mainPolicy := `package terraform.main
import rego.v1
import data.helpers
import data.helpers.common as h

deny contains msg if {
	rc := input.resource_changes[_]
	data.helpers.common.is_blocked(rc.change.after.bucket)
	h.is_blocked(rc.change.after.bucket)
	helpers.common.is_blocked(rc.change.after.bucket)
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}
`
	v := verifier.NewVerifier(verifier.WithData(map[string]any{
		"blocked_buckets": []any{"bad"},
	}))
	res, err := v.VerifyPoliciesContents(context.Background(), []model.PolicyContent{
		{Path: "helpers.rego", Content: []byte(helperPolicy)},
		{Path: "main.rego", Content: []byte(mainPolicy)},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyPoliciesContents failed: %v", err)
	}
	if !res.Valid {
		t.Fatalf("expected Valid=true when referencing loaded Rego packages, got diagnostics: %+v", res.Diagnostics)
	}
}

func TestVerifier_WithData_DynamicPrefixesAndEdgeCases(t *testing.T) {
	t.Parallel()

	extData := map[string]any{
		"org": map[string]any{
			"blocked_buckets": []any{"bad"},
		},
	}

	t.Run("SkipsDynamicRootAndObjectGetArgs", func(t *testing.T) {
		t.Parallel()
		policyContent := `package terraform.dynamic_ok
import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	k := rc.change.after.key
	_ := data.org[k]
	_ := data.org.blocked_buckets[_]
	_ := object.get(data.org, "missing", [])
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}
`
		v := verifier.NewVerifier(verifier.WithData(extData))
		res, err := v.VerifyPoliciesContents(context.Background(), []model.PolicyContent{
			{Path: "dynamic_ok.rego", Content: []byte(policyContent)},
		}, nil)
		if err != nil {
			t.Fatalf("VerifyPoliciesContents failed: %v", err)
		}
		if !res.Valid {
			t.Fatalf("expected Valid=true for valid dynamic refs, got diagnostics: %+v", res.Diagnostics)
		}
	})

	t.Run("ValidatesStaticPrefixBeforeDynamicSegment", func(t *testing.T) {
		t.Parallel()
		policyContent := `package terraform.dynamic_bad
import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	_ := data.org.blocked_bukcets[_]
	_ := object.get(data.orgg, "missing", [])
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}
`
		v := verifier.NewVerifier(verifier.WithData(extData))
		res, err := v.VerifyPoliciesContents(context.Background(), []model.PolicyContent{
			{Path: "dynamic_bad.rego", Content: []byte(policyContent)},
		}, nil)
		if err != nil {
			t.Fatalf("VerifyPoliciesContents failed: %v", err)
		}
		if res.Valid {
			t.Fatal("expected Valid=false for misspelled static prefix before dynamic segment")
		}
		if len(res.Diagnostics) != 2 {
			t.Fatalf("expected 2 diagnostics, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
		}
		if res.Diagnostics[0].Line != 6 || res.Diagnostics[0].InvalidPath != "org.blocked_bukcets" {
			t.Errorf("unexpected diagnostic[0]: %+v", res.Diagnostics[0])
		}
		if res.Diagnostics[1].Line != 7 || res.Diagnostics[1].InvalidPath != "orgg" {
			t.Errorf("unexpected diagnostic[1]: %+v", res.Diagnostics[1])
		}
	})
}

func TestVerifier_WithData_NonObjectTraversal(t *testing.T) {
	t.Parallel()

	policyContent := `package terraform.non_object
import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	rc.change.after.region == data.approved_regions.us_east_1
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}
`
	v := verifier.NewVerifier(verifier.WithData(map[string]any{
		"approved_regions": []any{"us-east-1"},
	}))
	res, err := v.VerifyPoliciesContents(context.Background(), []model.PolicyContent{
		{Path: "non_object.rego", Content: []byte(policyContent)},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyPoliciesContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid=false when traversing non-object external data value")
	}
	if len(res.Diagnostics) != 1 {
		t.Fatalf("expected 1 diagnostic, got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
	d := res.Diagnostics[0]
	if d.Line != 6 || d.ResourceType != "data" || d.InvalidPath != "approved_regions.us_east_1" || d.Severity != "ERROR" {
		t.Errorf("unexpected diagnostic: %+v", d)
	}
	if !strings.Contains(d.Message, "non-object") {
		t.Errorf("expected non-object traversal message, got %q", d.Message)
	}
}

func TestVerifier_WithoutData_SkipsStaticDataValidation(t *testing.T) {
	t.Parallel()

	policyContent := `package terraform.no_data
import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	rc.change.after.bucket in data.blocked_bukcets
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}
`
	v := verifier.NewVerifier()
	res, err := v.VerifyPoliciesContents(context.Background(), []model.PolicyContent{
		{Path: "no_data.rego", Content: []byte(policyContent)},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyPoliciesContents failed: %v", err)
	}
	if !res.Valid || len(res.Diagnostics) != 0 {
		t.Fatalf("expected Valid=true with 0 diagnostics when v.data is nil, got Valid=%v diags=%+v", res.Valid, res.Diagnostics)
	}
}

func TestVerifier_WithData_FixturesStillRunWithDataDiagnostic(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	policyContent := `package terraform.typo_fixture
import rego.v1

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type == "aws_s3_bucket"
	rc.change.after.bucket in data.blocked_bukcets
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "blocked"}
}
`
	failPlan := `{
		"format_version": "1.2",
		"terraform_version": "1.9.0",
		"resource_changes": [{
			"address": "aws_s3_bucket.bad",
			"type": "aws_s3_bucket",
			"name": "bad",
			"provider_name": "registry.terraform.io/hashicorp/aws",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {"bucket": "bad-bucket"},
				"after_unknown": {}
			}
		}]
	}`
	failPath := filepath.Join(tmp, "fail.json")
	if err := os.WriteFile(failPath, []byte(failPlan), 0o600); err != nil {
		t.Fatal(err)
	}

	v := verifier.NewVerifier(verifier.WithData(map[string]any{
		"blocked_buckets": []any{"bad-bucket"},
	}))
	res, err := v.VerifyPoliciesContentsWithFixtures(
		context.Background(),
		[]model.PolicyContent{{Path: "typo_fixture.rego", Content: []byte(policyContent)}},
		nil,
		nil,
		[]string{failPath},
	)
	if err != nil {
		t.Fatalf("VerifyPoliciesContentsWithFixtures failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid=false")
	}

	hasDataDiag := false
	hasFixtureDiag := false
	for _, d := range res.Diagnostics {
		if d.ResourceType == "data" && d.InvalidPath == "blocked_bukcets" {
			hasDataDiag = true
		}
		if d.ResourceType == "fixture:fail" {
			hasFixtureDiag = true
		}
	}
	if !hasDataDiag || !hasFixtureDiag {
		t.Fatalf("expected both data diagnostic and fixture:fail diagnostic, got %+v", res.Diagnostics)
	}
}

func TestVerifier_WithData_LocalVarShadowsImportAlias(t *testing.T) {
	t.Parallel()

	policyContent := `package terraform.alias_shadow
import rego.v1
import data.org

deny contains msg if {
	rc := input.resource_changes[_]
	org.enforce == true
	matched := [x | some org in rc.change.after.orgs; x := org.custom_field]
	every org in rc.change.after.items {
		org.nested_key != ""
	}
	count(matched) > 0
	msg := {"rule_id": "R1", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}

deny contains msg if {
	rc := input.resource_changes[_]
	org.typo_key == true
	msg := {"rule_id": "R2", "severity": "HIGH", "resource_address": rc.address, "message": "x"}
}
`
	v := verifier.NewVerifier(verifier.WithData(map[string]any{
		"org": map[string]any{
			"enforce": true,
		},
	}))
	res, err := v.VerifyPoliciesContents(context.Background(), []model.PolicyContent{
		{Path: "alias_shadow.rego", Content: []byte(policyContent)},
	}, nil)
	if err != nil {
		t.Fatalf("VerifyPoliciesContents failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected Valid=false for org.typo_key")
	}
	if len(res.Diagnostics) != 1 {
		t.Fatalf("expected exactly 1 diagnostic (only org.typo_key), got %d: %+v", len(res.Diagnostics), res.Diagnostics)
	}
	if res.Diagnostics[0].InvalidPath != "org.typo_key" {
		t.Errorf("unexpected diagnostic: %+v", res.Diagnostics[0])
	}
}
