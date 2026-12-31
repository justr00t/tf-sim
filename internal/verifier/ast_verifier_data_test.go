package verifier_test

import (
	"context"
	"os"
	"path/filepath"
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
