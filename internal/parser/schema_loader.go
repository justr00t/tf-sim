package parser

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/justr00t/tf-sim/internal/model"
	tfjson "github.com/hashicorp/terraform-json"
	"github.com/zclconf/go-cty/cty"
)

// LoadProviderSchemas reads and parses a terraform providers schema -json file.
func (p *Parser) LoadProviderSchemas(ctx context.Context, schemaPath string) (model.ProviderSchemaMap, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fi, err := os.Stat(schemaPath)
	if err != nil {
		return nil, fmt.Errorf("stat schema file %s: %w", schemaPath, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("path is a directory, not a file: %s", schemaPath)
	}
	f, err := os.Open(schemaPath)
	if err != nil {
		return nil, fmt.Errorf("open schema file %s: %w", schemaPath, err)
	}
	defer f.Close()

	return p.LoadProviderSchemasReader(ctx, f)
}

// LoadProviderSchemasReader parses provider schemas from an io.Reader.
func (p *Parser) LoadProviderSchemasReader(ctx context.Context, r io.Reader) (model.ProviderSchemaMap, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read schema data: %w", err)
	}

	var ps tfjson.ProviderSchemas
	if err := json.Unmarshal(data, &ps); err != nil {
		return nil, fmt.Errorf("unmarshal provider schemas: %w", err)
	}

	result := make(model.ProviderSchemaMap)
	if ps.Schemas == nil {
		return result, nil
	}

	// Pass 1: ingest managed resource schemas across all providers so they
	// always take precedence over identically named data source schemas.
	for _, provSchema := range ps.Schemas {
		if provSchema == nil || provSchema.ResourceSchemas == nil {
			continue
		}
		for resType, resSchema := range provSchema.ResourceSchemas {
			if resSchema == nil || resSchema.Block == nil {
				continue
			}
			result[resType] = convertBlockToResourceSchema(resType, resSchema.Block)
		}
	}

	// Pass 2: ingest data source schemas when no managed resource schema
	// with the same type name is already present.
	for _, provSchema := range ps.Schemas {
		if provSchema == nil || provSchema.DataSourceSchemas == nil {
			continue
		}
		for dsType, dsSchema := range provSchema.DataSourceSchemas {
			if dsSchema == nil || dsSchema.Block == nil {
				continue
			}
			if _, exists := result[dsType]; exists {
				continue
			}
			result[dsType] = convertBlockToResourceSchema(dsType, dsSchema.Block)
		}
	}

	return result, nil
}

func convertBlockToResourceSchema(resourceType string, block *tfjson.SchemaBlock) model.ResourceSchema {
	res := model.ResourceSchema{
		ResourceType: resourceType,
		Attributes:   make(map[string]model.AttributeDef),
		NestedBlocks: make(map[string]model.ResourceSchema),
	}
	if block == nil {
		return res
	}

	for name, attr := range block.Attributes {
		if attr == nil {
			continue
		}
		res.Attributes[name] = buildAttributeDef(name, attr)

		// If the attribute contains nested attributes (AttributeNestedType),
		// map them into res.NestedBlocks for hierarchical AST verification.
		if attr.AttributeNestedType != nil && len(attr.AttributeNestedType.Attributes) > 0 {
			res.NestedBlocks[name] = convertNestedAttrToResourceSchema(name, attr.AttributeNestedType)
		}
	}

	for blockName, blockType := range block.NestedBlocks {
		if blockType == nil || blockType.Block == nil {
			continue
		}
		nb := convertBlockToResourceSchema(blockName, blockType.Block)
		nb.NestingMode = string(blockType.NestingMode)
		res.NestedBlocks[blockName] = nb
	}

	return res
}

func convertNestedAttrToResourceSchema(name string, nat *tfjson.SchemaNestedAttributeType) model.ResourceSchema {
	nested := model.ResourceSchema{
		ResourceType: name,
		Attributes:   make(map[string]model.AttributeDef),
		NestedBlocks: make(map[string]model.ResourceSchema),
	}
	if nat == nil {
		return nested
	}
	nested.NestingMode = string(nat.NestingMode)
	for subName, subAttr := range nat.Attributes {
		if subAttr == nil {
			continue
		}
		nested.Attributes[subName] = buildAttributeDef(subName, subAttr)
		if subAttr.AttributeNestedType != nil && len(subAttr.AttributeNestedType.Attributes) > 0 {
			nested.NestedBlocks[subName] = convertNestedAttrToResourceSchema(subName, subAttr.AttributeNestedType)
		}
	}
	return nested
}

func buildAttributeDef(name string, attr *tfjson.SchemaAttribute) model.AttributeDef {
	if attr == nil {
		return model.AttributeDef{Name: name, Type: "unknown"}
	}
	if attr.AttributeNestedType != nil {
		return model.AttributeDef{
			Name:     name,
			Type:     resolveAttributeType(attr),
			Optional: attr.Optional,
			Required: attr.Required,
			Computed: attr.Computed,
		}
	}
	def := convertCtyType(name, attr.AttributeType)
	def.Optional = attr.Optional
	def.Required = attr.Required
	def.Computed = attr.Computed
	return def
}

func convertCtyType(name string, t cty.Type) model.AttributeDef {
	def := model.AttributeDef{
		Name: name,
		Type: resolveCtyTypeName(t),
	}
	if t == cty.NilType {
		return def
	}

	switch {
	case t.IsListType() || t.IsSetType() || t.IsMapType():
		elem := convertCtyType("", t.ElementType())
		def.ElementType = &elem
	case t.IsTupleType():
		elemTypes := t.TupleElementTypes()
		if len(elemTypes) > 0 {
			if allTupleTypesEqual(elemTypes) {
				elem := convertCtyType("", elemTypes[0])
				def.ElementType = &elem
			} else if merged, ok := mergeTupleObjectTypes(elemTypes); ok {
				def.ElementType = &merged
			} else {
				def.ElementType = &model.AttributeDef{Type: "dynamic"}
			}
		}
	case t.IsObjectType():
		attrTypes := t.AttributeTypes()
		if len(attrTypes) > 0 {
			def.ObjectAttributes = make(map[string]model.AttributeDef, len(attrTypes))
			for attrName, attrType := range attrTypes {
				def.ObjectAttributes[attrName] = convertCtyType(attrName, attrType)
			}
		}
	}

	return def
}

func allTupleTypesEqual(types []cty.Type) bool {
	for i := 1; i < len(types); i++ {
		if !types[i].Equals(types[0]) {
			return false
		}
	}
	return true
}

func mergeTupleObjectTypes(types []cty.Type) (model.AttributeDef, bool) {
	merged := make(map[string]model.AttributeDef)
	for _, t := range types {
		if !t.IsObjectType() {
			return model.AttributeDef{}, false
		}
		for attrName, attrType := range t.AttributeTypes() {
			if _, exists := merged[attrName]; !exists {
				merged[attrName] = convertCtyType(attrName, attrType)
			}
		}
	}
	if len(merged) == 0 {
		return model.AttributeDef{Type: "object"}, true
	}
	return model.AttributeDef{
		Type:             "object",
		ObjectAttributes: merged,
	}, true
}

func resolveAttributeType(attr *tfjson.SchemaAttribute) string {
	if attr == nil {
		return "unknown"
	}
	if attr.AttributeNestedType != nil {
		switch attr.AttributeNestedType.NestingMode {
		case tfjson.SchemaNestingModeSingle, tfjson.SchemaNestingModeGroup:
			return "object"
		case tfjson.SchemaNestingModeList, tfjson.SchemaNestingModeSet:
			return "list"
		case tfjson.SchemaNestingModeMap:
			return "map"
		default:
			return "object"
		}
	}
	return resolveCtyTypeName(attr.AttributeType)
}

func resolveCtyTypeName(t cty.Type) string {
	if t == cty.NilType {
		return "unknown"
	}
	switch {
	case t.Equals(cty.String):
		return "string"
	case t.Equals(cty.Bool):
		return "bool"
	case t.Equals(cty.Number):
		return "number"
	case t.IsListType() || t.IsSetType() || t.IsTupleType():
		return "list"
	case t.IsMapType():
		return "map"
	case t.IsObjectType():
		return "object"
	default:
		return t.FriendlyName()
	}
}
