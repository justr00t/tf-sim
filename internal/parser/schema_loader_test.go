package parser

import (
	"context"
	"encoding/json"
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

func TestLoadProviderSchemasReader_RecursiveTypesAndNestingModes(t *testing.T) {
	ctx := context.Background()
	p := NewParser()

	schemaJSON := `{
		"format_version": "1.0",
		"provider_schemas": {
			"registry.terraform.io/example/test": {
				"resource_schemas": {
					"example_complex_resource": {
						"block": {
							"attributes": {
								"name": {
									"type": "string",
									"required": true
								},
								"ingress_list": {
									"type": ["list", ["object", {
										"from_port": "number",
										"to_port": "number",
										"cidr_blocks": ["list", "string"]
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
								"config": {
									"type": ["object", {
										"enabled": "bool",
										"tls": ["object", {
											"min_version": "string"
										}]
									}],
									"optional": true
								},
								"homogeneous_tuple": {
									"type": ["tuple", [
										["object", {"id": "string"}],
										["object", {"id": "string"}]
									]],
									"optional": true
								},
								"heterogeneous_obj_tuple": {
									"type": ["tuple", [
										["object", {"a": "string"}],
										["object", {"b": "number"}]
									]],
									"optional": true
								},
								"mixed_tuple": {
									"type": ["tuple", ["string", "number"]],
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
											"labels": {
												"type": ["map", "string"],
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
											}
										}
									}
								},
								"list_block": {
									"nesting_mode": "list",
									"block": {
										"attributes": {
											"value": {
												"type": "string",
												"optional": true
											}
										}
									}
								},
								"single_block": {
									"nesting_mode": "single",
									"block": {
										"attributes": {
											"flag": {
												"type": "bool",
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

	schemas, err := p.LoadProviderSchemasReader(ctx, strings.NewReader(schemaJSON))
	if err != nil {
		t.Fatalf("LoadProviderSchemasReader failed: %v", err)
	}

	res, ok := schemas["example_complex_resource"]
	if !ok {
		t.Fatal("expected example_complex_resource schema")
	}

	// 1. cty.List(cty.Object)
	ingressList, ok := res.Attributes["ingress_list"]
	if !ok || ingressList.Type != "list" || ingressList.ElementType == nil {
		t.Fatalf("expected ingress_list to be list with ElementType, got %+v", ingressList)
	}
	if ingressList.ElementType.Type != "object" {
		t.Errorf("expected ingress_list ElementType.Type == 'object', got %q", ingressList.ElementType.Type)
	}
	if fp, ok := ingressList.ElementType.ObjectAttributes["from_port"]; !ok || fp.Type != "number" {
		t.Errorf("expected ingress_list.ElementType.ObjectAttributes['from_port'] type 'number', got %+v", fp)
	}
	if cb, ok := ingressList.ElementType.ObjectAttributes["cidr_blocks"]; !ok || cb.Type != "list" || cb.ElementType == nil || cb.ElementType.Type != "string" {
		t.Errorf("expected cidr_blocks to be list(string), got %+v", cb)
	}

	// 2. cty.Set(cty.Object)
	ingressSet, ok := res.Attributes["ingress_set"]
	if !ok || ingressSet.Type != "list" || ingressSet.ElementType == nil || ingressSet.ElementType.Type != "object" {
		t.Fatalf("expected ingress_set to be list with object ElementType, got %+v", ingressSet)
	}
	if proto, ok := ingressSet.ElementType.ObjectAttributes["protocol"]; !ok || proto.Type != "string" {
		t.Errorf("expected ingress_set.ElementType.ObjectAttributes['protocol'] type 'string', got %+v", proto)
	}

	// 3. cty.Map(cty.Object)
	targets, ok := res.Attributes["targets"]
	if !ok || targets.Type != "map" || targets.ElementType == nil || targets.ElementType.Type != "object" {
		t.Fatalf("expected targets to be map with object ElementType, got %+v", targets)
	}
	if port, ok := targets.ElementType.ObjectAttributes["port"]; !ok || port.Type != "number" {
		t.Errorf("expected targets.ElementType.ObjectAttributes['port'] type 'number', got %+v", port)
	}

	// 4. cty.List(cty.Map(cty.String))
	tagMaps, ok := res.Attributes["tag_maps"]
	if !ok || tagMaps.Type != "list" || tagMaps.ElementType == nil || tagMaps.ElementType.Type != "map" {
		t.Fatalf("expected tag_maps to be list(map), got %+v", tagMaps)
	}
	if tagMaps.ElementType.ElementType == nil || tagMaps.ElementType.ElementType.Type != "string" {
		t.Errorf("expected tag_maps ElementType.ElementType == string, got %+v", tagMaps.ElementType.ElementType)
	}

	// 5. Typed cty.Object (nested)
	cfg, ok := res.Attributes["config"]
	if !ok || cfg.Type != "object" || len(cfg.ObjectAttributes) != 2 {
		t.Fatalf("expected config to be typed object with 2 attributes, got %+v", cfg)
	}
	tlsAttr, ok := cfg.ObjectAttributes["tls"]
	if !ok || tlsAttr.Type != "object" || tlsAttr.ObjectAttributes["min_version"].Type != "string" {
		t.Errorf("expected config.tls.min_version type 'string', got %+v", tlsAttr)
	}

	// 6. cty.Tuple variants
	homTuple := res.Attributes["homogeneous_tuple"]
	if homTuple.Type != "list" || homTuple.ElementType == nil || homTuple.ElementType.ObjectAttributes["id"].Type != "string" {
		t.Errorf("expected homogeneous_tuple to preserve object ElementType, got %+v", homTuple)
	}
	hetObjTuple := res.Attributes["heterogeneous_obj_tuple"]
	if hetObjTuple.Type != "list" || hetObjTuple.ElementType == nil || hetObjTuple.ElementType.ObjectAttributes["a"].Type != "string" || hetObjTuple.ElementType.ObjectAttributes["b"].Type != "number" {
		t.Errorf("expected heterogeneous_obj_tuple to merge object attributes, got %+v", hetObjTuple)
	}
	mixedTuple := res.Attributes["mixed_tuple"]
	if mixedTuple.Type != "list" || mixedTuple.ElementType == nil || mixedTuple.ElementType.Type != "dynamic" {
		t.Errorf("expected mixed_tuple to fall back to dynamic ElementType, got %+v", mixedTuple)
	}

	// 7. AttributeNestedType with SchemaNestingModeMap
	nestedMapBlock, ok := res.NestedBlocks["nested_map_attr"]
	if !ok {
		t.Fatal("expected nested_map_attr in NestedBlocks")
	}
	if nestedMapBlock.NestingMode != "map" {
		t.Errorf("expected nested_map_attr NestingMode == 'map', got %q", nestedMapBlock.NestingMode)
	}
	if nestedMapBlock.Attributes["enabled"].Type != "bool" {
		t.Errorf("expected nested_map_attr.enabled type 'bool', got %+v", nestedMapBlock.Attributes["enabled"])
	}
	if nestedMapBlock.Attributes["labels"].ElementType == nil || nestedMapBlock.Attributes["labels"].ElementType.Type != "string" {
		t.Errorf("expected nested_map_attr.labels to have string ElementType, got %+v", nestedMapBlock.Attributes["labels"])
	}

	// 8. NestedBlocks with NestingMode map, list, single
	if mb, ok := res.NestedBlocks["map_block"]; !ok || mb.NestingMode != "map" {
		t.Errorf("expected map_block with NestingMode 'map', got %+v", mb)
	}
	if lb, ok := res.NestedBlocks["list_block"]; !ok || lb.NestingMode != "list" {
		t.Errorf("expected list_block with NestingMode 'list', got %+v", lb)
	}
	if sb, ok := res.NestedBlocks["single_block"]; !ok || sb.NestingMode != "single" {
		t.Errorf("expected single_block with NestingMode 'single', got %+v", sb)
	}

	// 9. Verify omitempty JSON serialization on simple attributes and top-level ResourceSchema
	rawJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal(res) failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if _, hasNestingMode := decoded["nesting_mode"]; hasNestingMode {
		t.Errorf("expected top-level ResourceSchema to omit empty nesting_mode, got %v", decoded["nesting_mode"])
	}
	attrsMap := decoded["attributes"].(map[string]any)
	nameAttrJSON := attrsMap["name"].(map[string]any)
	if _, hasElem := nameAttrJSON["element_type"]; hasElem {
		t.Errorf("expected primitive attribute 'name' to omit element_type")
	}
	if _, hasObj := nameAttrJSON["object_attributes"]; hasObj {
		t.Errorf("expected primitive attribute 'name' to omit object_attributes")
	}
}
