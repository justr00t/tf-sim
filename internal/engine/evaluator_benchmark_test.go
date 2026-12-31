package engine

import (
	"context"
	"fmt"
	"testing"

	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/policy"
)

func buildBenchmarkSnapshot(snapshotID, repoName string, resourceCount int) *model.PlanSnapshot {
	changes := make([]model.ResourceChange, 0, resourceCount)
	for i := 0; i < resourceCount; i++ {
		switch i % 40 {
		case 0:
			// Violates aws-ebs-encrypt (1)
			changes = append(changes, model.ResourceChange{
				Address:      fmt.Sprintf("aws_ebs_volume.unencrypted_%03d", i),
				Type:         "aws_ebs_volume",
				Name:         fmt.Sprintf("unencrypted_%03d", i),
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After: map[string]any{
					"availability_zone": "us-east-1a",
					"size":              100,
					"encrypted":         false,
					"tags": map[string]any{
						"env":   "prod",
						"owner": "platform",
					},
				},
			})
		case 1:
			// Violates aws-rds-encrypt, aws-rds-public, aws-rds-iam-auth (3)
			changes = append(changes, model.ResourceChange{
				Address:      fmt.Sprintf("aws_db_instance.insecure_%03d", i),
				Type:         "aws_db_instance",
				Name:         fmt.Sprintf("insecure_%03d", i),
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After: map[string]any{
					"engine":                              "postgres",
					"instance_class":                      "db.t3.medium",
					"storage_encrypted":                   false,
					"publicly_accessible":                 true,
					"iam_database_authentication_enabled": false,
				},
			})
		case 2:
			// Violates azure-storage-https, azure-storage-tls (2)
			changes = append(changes, model.ResourceChange{
				Address:      fmt.Sprintf("azurerm_storage_account.insecure_%03d", i),
				Type:         "azurerm_storage_account",
				Name:         fmt.Sprintf("insecure_%03d", i),
				ProviderName: "registry.terraform.io/hashicorp/azurerm",
				Actions:      []string{"create"},
				After: map[string]any{
					"name":                       fmt.Sprintf("stinsecure%03d", i),
					"https_traffic_only_enabled": false,
					"min_tls_version":            "TLS1_0",
				},
			})
		case 3:
			// Violates gcp-storage-ubla (1)
			changes = append(changes, model.ResourceChange{
				Address:      fmt.Sprintf("google_storage_bucket.open_%03d", i),
				Type:         "google_storage_bucket",
				Name:         fmt.Sprintf("open_%03d", i),
				ProviderName: "registry.terraform.io/hashicorp/google",
				Actions:      []string{"create"},
				After: map[string]any{
					"name":                        fmt.Sprintf("gcp-open-%03d", i),
					"location":                    "US",
					"uniform_bucket_level_access": false,
					"public_access_prevention":    "enforced",
				},
			})
		default:
			// Compliant resource with realistic attributes
			changes = append(changes, model.ResourceChange{
				Address:      fmt.Sprintf("aws_ebs_volume.compliant_%03d", i),
				Type:         "aws_ebs_volume",
				Name:         fmt.Sprintf("compliant_%03d", i),
				ProviderName: "registry.terraform.io/hashicorp/aws",
				Actions:      []string{"create"},
				After: map[string]any{
					"availability_zone": "us-east-1a",
					"size":              200,
					"type":              "gp3",
					"encrypted":         true,
					"kms_key_id":        "arn:aws:kms:us-east-1:111122223333:key/abcd-1234",
					"tags": map[string]any{
						"env":        "prod",
						"service":    "payments",
						"costcenter": "cc-1042",
					},
				},
			})
		}
	}
	return &model.PlanSnapshot{
		SnapshotID:      snapshotID,
		RepoName:        repoName,
		TerraformVer:    "1.9.0",
		ResourceChanges: changes,
	}
}

func BenchmarkGetOrPrepareQueries_Cold13Policies(b *testing.B) {
	ctx := context.Background()
	policies, err := policy.LoadPolicies(nil, []string{"all"})
	if err != nil {
		b.Fatalf("LoadPolicies(all) failed: %v", err)
	}
	if len(policies) != 13 {
		b.Fatalf("expected 13 starter policies, got %d", len(policies))
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		eval := NewEvaluator()
		prepared, err := eval.getOrPrepareQueries(ctx, policies)
		if err != nil {
			b.Fatalf("getOrPrepareQueries failed: %v", err)
		}
		if len(prepared) == 0 {
			b.Fatal("expected non-empty prepared queries")
		}
	}
}

func BenchmarkEvaluatePlanContents_Warm13Policies_200Resources(b *testing.B) {
	ctx := context.Background()
	policies, err := policy.LoadPolicies(nil, []string{"all"})
	if err != nil {
		b.Fatalf("LoadPolicies(all) failed: %v", err)
	}
	snapshot := buildBenchmarkSnapshot("bench-snap-200", "bench-repo", 200)
	eval := NewEvaluator()

	// Warm the query cache before timing.
	warmRes, err := eval.EvaluatePlanContents(ctx, policies, snapshot)
	if err != nil {
		b.Fatalf("warm EvaluatePlanContents failed: %v", err)
	}
	if len(warmRes.Violations) != 35 {
		b.Fatalf("expected 35 violations on 200-resource benchmark snapshot, got %d", len(warmRes.Violations))
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := eval.EvaluatePlanContents(ctx, policies, snapshot)
		if err != nil {
			b.Fatalf("EvaluatePlanContents failed: %v", err)
		}
		if len(res.Violations) != 35 {
			b.Fatalf("expected 35 violations, got %d", len(res.Violations))
		}
	}
}
