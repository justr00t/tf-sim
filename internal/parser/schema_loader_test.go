package parser

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadProviderSchemas_MultiCloud(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")

	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("unexpected error loading multicloud schemas: %v", err)
	}

	if len(schemas) != 3 {
		t.Fatalf("expected 3 resource schemas across AWS, Azure, GCP, got %d", len(schemas))
	}

	expectedResources := []string{
		"aws_s3_bucket",
		"azurerm_storage_account",
		"google_storage_bucket",
	}
	for _, resType := range expectedResources {
		if _, exists := schemas[resType]; !exists {
			t.Errorf("expected resource type %q to exist in schemas", resType)
		}
	}
}

func TestLoadProviderSchemas_AWS_Details(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")

	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("unexpected error loading provider schemas: %v", err)
	}

	awsSchema, ok := schemas["aws_s3_bucket"]
	if !ok {
		t.Fatal("expected 'aws_s3_bucket' schema to be present")
	}

	// Verify bucket attribute
	bucketAttr, ok := awsSchema.Attributes["bucket"]
	if !ok {
		t.Fatal("expected 'bucket' attribute in aws_s3_bucket")
	}
	if bucketAttr.Type != "string" {
		t.Errorf("expected bucket type 'string', got %q", bucketAttr.Type)
	}
	if !bucketAttr.Optional {
		t.Error("expected bucket.Optional == true")
	}
	if !bucketAttr.Computed {
		t.Error("expected bucket.Computed == true")
	}

	// Verify arn attribute
	arnAttr, ok := awsSchema.Attributes["arn"]
	if !ok {
		t.Fatal("expected 'arn' attribute in aws_s3_bucket")
	}
	if !arnAttr.Computed {
		t.Error("expected arn.Computed == true")
	}

	// Verify nested blocks: server_side_encryption_configuration -> rule -> apply_server_side_encryption_by_default
	ssecBlock, ok := awsSchema.NestedBlocks["server_side_encryption_configuration"]
	if !ok {
		t.Fatal("expected NestedBlocks['server_side_encryption_configuration']")
	}

	ruleBlock, ok := ssecBlock.NestedBlocks["rule"]
	if !ok {
		t.Fatal("expected NestedBlocks['rule'] under server_side_encryption_configuration")
	}

	applyBlock, ok := ruleBlock.NestedBlocks["apply_server_side_encryption_by_default"]
	if !ok {
		t.Fatal("expected NestedBlocks['apply_server_side_encryption_by_default'] under rule")
	}

	sseAlgorithmAttr, ok := applyBlock.Attributes["sse_algorithm"]
	if !ok {
		t.Fatal("expected 'sse_algorithm' attribute under apply_server_side_encryption_by_default")
	}
	if sseAlgorithmAttr.Type != "string" {
		t.Errorf("expected sse_algorithm type 'string', got %q", sseAlgorithmAttr.Type)
	}
	if !sseAlgorithmAttr.Required {
		t.Error("expected sse_algorithm.Required == true")
	}
}

func TestLoadProviderSchemas_Azure_Details(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")

	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("unexpected error loading provider schemas: %v", err)
	}

	azureSchema, ok := schemas["azurerm_storage_account"]
	if !ok {
		t.Fatal("expected 'azurerm_storage_account' schema to be present")
	}

	// Verify name attribute
	nameAttr, ok := azureSchema.Attributes["name"]
	if !ok {
		t.Fatal("expected 'name' attribute in azurerm_storage_account")
	}
	if !nameAttr.Required {
		t.Error("expected name.Required == true")
	}

	// Verify https_traffic_only_enabled attribute
	httpsAttr, ok := azureSchema.Attributes["https_traffic_only_enabled"]
	if !ok {
		t.Fatal("expected 'https_traffic_only_enabled' attribute")
	}
	if httpsAttr.Type != "bool" {
		t.Errorf("expected https_traffic_only_enabled type 'bool', got %q", httpsAttr.Type)
	}
	if !httpsAttr.Optional {
		t.Error("expected https_traffic_only_enabled.Optional == true")
	}

	// Verify min_tls_version attribute
	tlsAttr, ok := azureSchema.Attributes["min_tls_version"]
	if !ok {
		t.Fatal("expected 'min_tls_version' attribute")
	}
	if tlsAttr.Type != "string" {
		t.Errorf("expected min_tls_version type 'string', got %q", tlsAttr.Type)
	}

	// Verify network_rules nested block
	netBlock, ok := azureSchema.NestedBlocks["network_rules"]
	if !ok {
		t.Fatal("expected 'network_rules' nested block")
	}
	defaultActionAttr, ok := netBlock.Attributes["default_action"]
	if !ok {
		t.Fatal("expected 'default_action' attribute in network_rules")
	}
	if !defaultActionAttr.Required {
		t.Error("expected network_rules.default_action.Required == true")
	}
}

func TestLoadProviderSchemas_GCP_Details(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")

	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("unexpected error loading provider schemas: %v", err)
	}

	gcpSchema, ok := schemas["google_storage_bucket"]
	if !ok {
		t.Fatal("expected 'google_storage_bucket' schema to be present")
	}

	// Verify name attribute
	nameAttr, ok := gcpSchema.Attributes["name"]
	if !ok {
		t.Fatal("expected 'name' attribute in google_storage_bucket")
	}
	if !nameAttr.Required {
		t.Error("expected name.Required == true")
	}

	// Verify uniform_bucket_level_access attribute
	ublaAttr, ok := gcpSchema.Attributes["uniform_bucket_level_access"]
	if !ok {
		t.Fatal("expected 'uniform_bucket_level_access' attribute")
	}
	if ublaAttr.Type != "bool" {
		t.Errorf("expected uniform_bucket_level_access type 'bool', got %q", ublaAttr.Type)
	}

	// Verify encryption nested block
	encBlock, ok := gcpSchema.NestedBlocks["encryption"]
	if !ok {
		t.Fatal("expected 'encryption' nested block in google_storage_bucket")
	}
	kmsAttr, ok := encBlock.Attributes["default_kms_key_name"]
	if !ok {
		t.Fatal("expected 'default_kms_key_name' attribute under encryption")
	}
	if !kmsAttr.Required {
		t.Error("expected default_kms_key_name.Required == true")
	}
}

func TestLoadProviderSchemasReader_EmptySchemas(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	input := `{"format_version":"1.0","provider_schemas":{}}`

	schemas, err := p.LoadProviderSchemasReader(ctx, strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error loading empty provider schemas: %v", err)
	}

	if schemas == nil {
		t.Fatal("expected non-nil schemas map")
	}
	if len(schemas) != 0 {
		t.Errorf("expected 0 schemas, got %d", len(schemas))
	}
}

func TestLoadProviderSchemasReader_DeepNesting(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")

	schemas, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err != nil {
		t.Fatalf("unexpected error loading schema for deep nesting test: %v", err)
	}

	// Test 3+ levels of nested blocks: aws_s3_bucket -> server_side_encryption_configuration -> rule -> apply_server_side_encryption_by_default
	res, ok := schemas["aws_s3_bucket"]
	if !ok {
		t.Fatal("expected 'aws_s3_bucket' schema")
	}

	level1, ok := res.NestedBlocks["server_side_encryption_configuration"]
	if !ok {
		t.Fatal("level 1 block 'server_side_encryption_configuration' missing")
	}

	level2, ok := level1.NestedBlocks["rule"]
	if !ok {
		t.Fatal("level 2 block 'rule' missing")
	}

	level3, ok := level2.NestedBlocks["apply_server_side_encryption_by_default"]
	if !ok {
		t.Fatal("level 3 block 'apply_server_side_encryption_by_default' missing")
	}

	attr, ok := level3.Attributes["sse_algorithm"]
	if !ok {
		t.Fatal("attribute 'sse_algorithm' in level 3 block missing")
	}
	if attr.Type != "string" || !attr.Required {
		t.Errorf("unexpected attribute definition for sse_algorithm: %+v", attr)
	}
}

func TestLoadProviderSchemas_ContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel context immediately

	p := NewParser()
	schemaPath := filepath.Join("..", "..", "testdata", "schemas", "multicloud_schema.json")

	_, err := p.LoadProviderSchemas(ctx, schemaPath)
	if err == nil {
		t.Fatal("expected error with canceled context, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected errors.Is(err, context.Canceled), got: %v", err)
	}
}

func TestLoadProviderSchemas_FileNotFound(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	nonExistentPath := filepath.Join("..", "..", "testdata", "schemas", "missing.json")

	_, err := p.LoadProviderSchemas(ctx, nonExistentPath)
	if err == nil {
		t.Fatal("expected error for missing schema file, got nil")
	}
	if !errors.Is(err, os.ErrNotExist) && !strings.Contains(err.Error(), "stat schema file") {
		t.Errorf("expected ErrNotExist or wrapped stat error, got: %v", err)
	}
}

func TestLoadProviderSchemas_DirectoryPath(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	dirPath := filepath.Join("..", "..", "testdata", "schemas")

	_, err := p.LoadProviderSchemas(ctx, dirPath)
	if err == nil {
		t.Fatal("expected error when passing directory path, got nil")
	}
	if !strings.Contains(err.Error(), "is a directory, not a file") {
		t.Errorf("expected error message to contain 'is a directory, not a file', got: %v", err)
	}
}

func TestLoadProviderSchemas_MalformedJSON(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	malformed := `{"provider_schemas": "corrupted"`

	_, err := p.LoadProviderSchemasReader(ctx, strings.NewReader(malformed))
	if err == nil {
		t.Fatal("expected error for malformed schema JSON, got nil")
	}
}

func TestLoadProviderSchemasReader_DataSourceOnlyProviderAndNestedBlocks(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	input := `{
		"format_version": "1.0",
		"provider_schemas": {
			"registry.terraform.io/hashicorp/aws": {
				"data_source_schemas": {
					"aws_iam_policy_document": {
						"version": 0,
						"block": {
							"attributes": {
								"json": {
									"type": "string",
									"computed": true
								},
								"policy_id": {
									"type": "string",
									"optional": true
								}
							},
							"block_types": {
								"statement": {
									"nesting_mode": "list",
									"block": {
										"attributes": {
											"effect": {
												"type": "string",
												"optional": true
											},
											"actions": {
												"type": ["set", "string"],
												"optional": true
											}
										},
										"block_types": {
											"condition": {
												"nesting_mode": "set",
												"block": {
													"attributes": {
														"test": {
															"type": "string",
															"required": true
														},
														"variable": {
															"type": "string",
															"required": true
														}
													}
												}
											}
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
								"most_recent": {
									"type": "bool",
									"optional": true
								},
								"owners": {
									"type": ["list", "string"],
									"required": true
								}
							},
							"block_types": {
								"filter": {
									"nesting_mode": "set",
									"block": {
										"attributes": {
											"name": {
												"type": "string",
												"required": true
											},
											"values": {
												"type": ["set", "string"],
												"required": true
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

	schemas, err := p.LoadProviderSchemasReader(ctx, strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error loading data-source-only provider schema: %v", err)
	}

	if len(schemas) != 2 {
		t.Fatalf("expected 2 data source schemas, got %d", len(schemas))
	}

	policyDoc, ok := schemas["aws_iam_policy_document"]
	if !ok {
		t.Fatal("expected 'aws_iam_policy_document' schema to be present")
	}
	jsonAttr, ok := policyDoc.Attributes["json"]
	if !ok || jsonAttr.Type != "string" || !jsonAttr.Computed {
		t.Errorf("unexpected 'json' attribute on aws_iam_policy_document: %+v (present=%v)", jsonAttr, ok)
	}
	stmtBlock, ok := policyDoc.NestedBlocks["statement"]
	if !ok {
		t.Fatal("expected 'statement' nested block in aws_iam_policy_document")
	}
	effectAttr, ok := stmtBlock.Attributes["effect"]
	if !ok || effectAttr.Type != "string" || !effectAttr.Optional {
		t.Errorf("unexpected 'effect' attribute in statement block: %+v (present=%v)", effectAttr, ok)
	}
	condBlock, ok := stmtBlock.NestedBlocks["condition"]
	if !ok {
		t.Fatal("expected 'condition' nested block under statement")
	}
	testAttr, ok := condBlock.Attributes["test"]
	if !ok || testAttr.Type != "string" || !testAttr.Required {
		t.Errorf("unexpected 'test' attribute in condition block: %+v (present=%v)", testAttr, ok)
	}

	amiSchema, ok := schemas["aws_ami"]
	if !ok {
		t.Fatal("expected 'aws_ami' schema to be present")
	}
	mostRecent, ok := amiSchema.Attributes["most_recent"]
	if !ok || mostRecent.Type != "bool" {
		t.Errorf("unexpected 'most_recent' attribute on aws_ami: %+v (present=%v)", mostRecent, ok)
	}
	filterBlock, ok := amiSchema.NestedBlocks["filter"]
	if !ok {
		t.Fatal("expected 'filter' nested block in aws_ami")
	}
	if _, ok := filterBlock.Attributes["name"]; !ok {
		t.Error("expected 'name' attribute in filter nested block")
	}
}

func TestLoadProviderSchemasReader_NilDataSourceSchemasAndBlocks(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	input := `{
		"format_version": "1.0",
		"provider_schemas": {
			"registry.terraform.io/hashicorp/null_provider": null,
			"registry.terraform.io/hashicorp/nil_ds": {
				"resource_schemas": {
					"example_resource": {
						"version": 0,
						"block": {
							"attributes": {
								"id": {"type": "string", "computed": true}
							}
						}
					}
				},
				"data_source_schemas": null
			},
			"registry.terraform.io/hashicorp/nil_entries": {
				"data_source_schemas": {
					"nil_schema_entry": null,
					"nil_block_entry": {
						"version": 0,
						"block": null
					},
					"valid_ds": {
						"version": 0,
						"block": {
							"attributes": {
								"value": {"type": "string", "computed": true}
							}
						}
					}
				}
			}
		}
	}`

	schemas, err := p.LoadProviderSchemasReader(ctx, strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error loading schemas with nil data source entries: %v", err)
	}

	if len(schemas) != 2 {
		t.Fatalf("expected 2 valid schemas, got %d: %+v", len(schemas), schemas)
	}
	if _, ok := schemas["example_resource"]; !ok {
		t.Error("expected 'example_resource' to be loaded")
	}
	if _, ok := schemas["valid_ds"]; !ok {
		t.Error("expected 'valid_ds' to be loaded")
	}
	if _, ok := schemas["nil_schema_entry"]; ok {
		t.Error("expected 'nil_schema_entry' to be skipped")
	}
	if _, ok := schemas["nil_block_entry"]; ok {
		t.Error("expected 'nil_block_entry' to be skipped")
	}
}

func TestLoadProviderSchemasReader_ManagedResourceTakesPrecedenceOverDataSource(t *testing.T) {
	ctx := context.Background()
	p := NewParser()
	input := `{
		"format_version": "1.0",
		"provider_schemas": {
			"registry.terraform.io/hashicorp/aws_ds_only": {
				"data_source_schemas": {
					"aws_s3_bucket": {
						"version": 0,
						"block": {
							"attributes": {
								"data_source_only_attr": {"type": "string", "computed": true}
							}
						}
					}
				}
			},
			"registry.terraform.io/hashicorp/aws": {
				"resource_schemas": {
					"aws_s3_bucket": {
						"version": 0,
						"block": {
							"attributes": {
								"bucket": {"type": "string", "optional": true},
								"force_destroy": {"type": "bool", "optional": true}
							}
						}
					}
				},
				"data_source_schemas": {
					"aws_s3_bucket": {
						"version": 0,
						"block": {
							"attributes": {
								"hosted_zone_id": {"type": "string", "computed": true}
							}
						}
					},
					"aws_ami": {
						"version": 0,
						"block": {
							"attributes": {
								"most_recent": {"type": "bool", "optional": true}
							}
						}
					}
				}
			}
		}
	}`

	// Run multiple iterations to verify determinism regardless of Go map iteration order.
	for i := 0; i < 20; i++ {
		schemas, err := p.LoadProviderSchemasReader(ctx, strings.NewReader(input))
		if err != nil {
			t.Fatalf("iteration %d: unexpected error: %v", i, err)
		}

		bucketSchema, ok := schemas["aws_s3_bucket"]
		if !ok {
			t.Fatalf("iteration %d: expected 'aws_s3_bucket' schema", i)
		}
		if _, ok := bucketSchema.Attributes["force_destroy"]; !ok {
			t.Fatalf("iteration %d: expected managed resource attribute 'force_destroy' on aws_s3_bucket, got attrs: %+v", i, bucketSchema.Attributes)
		}
		if _, ok := bucketSchema.Attributes["hosted_zone_id"]; ok {
			t.Fatalf("iteration %d: data source schema overwrote managed resource schema for aws_s3_bucket", i)
		}
		if _, ok := bucketSchema.Attributes["data_source_only_attr"]; ok {
			t.Fatalf("iteration %d: cross-provider data source schema overwrote managed resource schema for aws_s3_bucket", i)
		}
		if _, ok := schemas["aws_ami"]; !ok {
			t.Fatalf("iteration %d: expected non-colliding data source 'aws_ami' to be loaded", i)
		}
	}
}
