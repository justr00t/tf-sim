package policy

import (
	"cmp"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/policies"
	"github.com/open-policy-agent/opa/v1/ast"
)

const maxPolicyFileBytes = 2 << 20 // 2 MiB maximum policy file size

// PackInfo describes metadata for a bundled starter policy pack.
type PackInfo struct {
	Name        string `json:"name"`
	Provider    string `json:"provider"`
	Description string `json:"description"`
	FileCount   int    `json:"file_count"`
	RuleCount   int    `json:"rule_count"`
}

// PackRuleInfo describes metadata for a single rule inside a bundled starter policy pack.
type PackRuleInfo struct {
	Pack         string `json:"pack"`
	RuleID       string `json:"rule_id"`
	Severity     string `json:"severity"`
	ResourceType string `json:"resource_type"`
	Description  string `json:"description"`
}

type packSpec struct {
	name        string
	provider    string
	description string
}

var bundledCloudPacks = []packSpec{
	{
		name:        "aws",
		provider:    "aws",
		description: "AWS v5 security guardrails (S3, RDS, EBS, EC2, KMS, VPC/Security Groups)",
	},
	{
		name:        "azure",
		provider:    "azurerm",
		description: "AzureRM v4 security guardrails (Storage, SQL, PostgreSQL, Key Vault)",
	},
	{
		name:        "gcp",
		provider:    "google",
		description: "Google Cloud v6 security guardrails (Storage, Cloud SQL, Compute, KMS, Firewall)",
	},
}

// ListPacks returns deterministic metadata for all bundled starter policy packs,
// including the composite "all" pack.
func ListPacks() []PackInfo {
	infos := make([]PackInfo, 0, len(bundledCloudPacks)+1)
	totalFiles := 0
	totalRules := 0

	for _, spec := range bundledCloudPacks {
		files, rules := inspectEmbeddedPack(spec.name)
		totalFiles += files
		totalRules += rules
		infos = append(infos, PackInfo{
			Name:        spec.name,
			Provider:    spec.provider,
			Description: spec.description,
			FileCount:   files,
			RuleCount:   rules,
		})
	}

	infos = append(infos, PackInfo{
		Name:        "all",
		Provider:    "multi-cloud",
		Description: "All bundled AWS, Azure, and GCP starter policy packs",
		FileCount:   totalFiles,
		RuleCount:   totalRules,
	})

	return infos
}

// ListPacksFiltered returns deterministic metadata for the requested bundled starter policy packs.
// If packs is empty, it returns the full ListPacks() result. Unknown or empty pack names return an error.
func ListPacksFiltered(packs []string) ([]PackInfo, error) {
	if len(packs) == 0 {
		return ListPacks(), nil
	}

	expanded, err := resolvePackNamesStrict(packs)
	if err != nil {
		return nil, err
	}

	wantSet := make(map[string]bool, len(expanded)+1)
	for _, name := range expanded {
		wantSet[name] = true
	}
	for _, entry := range packs {
		for part := range strings.SplitSeq(entry, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "all") {
				wantSet["all"] = true
			}
		}
	}

	allPacks := ListPacks()
	filtered := make([]PackInfo, 0, len(wantSet))
	for _, info := range allPacks {
		if wantSet[info.Name] {
			filtered = append(filtered, info)
		}
	}
	return filtered, nil
}

// ListPackRules returns deterministic rule metadata extracted from embedded starter policy pack ASTs.
// If packs is empty, rules from all bundled cloud packs (aws, azure, gcp) are returned.
// Results are sorted by Pack ASC, then RuleID ASC.
func ListPackRules(packs []string) ([]PackRuleInfo, error) {
	var targetPacks []string
	if len(packs) == 0 {
		targetPacks = make([]string, 0, len(bundledCloudPacks))
		for _, spec := range bundledCloudPacks {
			targetPacks = append(targetPacks, spec.name)
		}
		slices.Sort(targetPacks)
	} else {
		var err error
		targetPacks, err = resolvePackNamesStrict(packs)
		if err != nil {
			return nil, err
		}
	}

	rules := make([]PackRuleInfo, 0)
	for _, packName := range targetPacks {
		_, packRules := inspectEmbeddedPackRules(packName)
		rules = append(rules, packRules...)
	}

	slices.SortFunc(rules, func(a, b PackRuleInfo) int {
		return cmp.Or(
			cmp.Compare(a.Pack, b.Pack),
			cmp.Compare(a.RuleID, b.RuleID),
		)
	})

	return rules, nil
}

// LoadPolicies loads, deduplicates, and deterministically sorts Rego policies from
// filesystem paths (individual .rego files or directories searched recursively) and/or
// embedded starter packs (aws, azure, gcp, all).
func LoadPolicies(paths []string, packs []string) ([]model.PolicyContent, error) {
	cleanedPaths := make([]string, 0, len(paths))
	for _, p := range paths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			cleanedPaths = append(cleanedPaths, trimmed)
		}
	}

	expandedPacks, err := resolvePackNames(packs)
	if err != nil {
		return nil, err
	}

	if len(cleanedPaths) == 0 && len(expandedPacks) == 0 {
		return nil, fmt.Errorf("at least one --policy path or --pack name must be provided")
	}

	seen := make(map[string]bool)
	result := make([]model.PolicyContent, 0)

	// 1. Load embedded starter policy packs.
	for _, packName := range expandedPacks {
		embeddedPolicies, err := loadEmbeddedPack(packName)
		if err != nil {
			return nil, err
		}
		for _, ep := range embeddedPolicies {
			if seen[ep.Path] {
				continue
			}
			seen[ep.Path] = true
			result = append(result, ep)
		}
	}

	// 2. Load filesystem policy files and directories.
	for _, rawPath := range cleanedPaths {
		fsPolicies, err := loadFilesystemPath(rawPath)
		if err != nil {
			return nil, err
		}
		for _, fp := range fsPolicies {
			dedupKey := canonicalFileKey(fp.Path)
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true
			result = append(result, fp)
		}
	}

	if len(result) == 0 {
		return nil, fmt.Errorf("no .rego policy files loaded")
	}

	slices.SortFunc(result, func(a, b model.PolicyContent) int {
		return cmp.Compare(a.Path, b.Path)
	})

	return result, nil
}

func resolvePackNames(rawPacks []string) ([]string, error) {
	packSet := make(map[string]bool)
	for _, entry := range rawPacks {
		for part := range strings.SplitSeq(entry, ",") {
			name := strings.ToLower(strings.TrimSpace(part))
			if name == "" {
				continue
			}
			switch name {
			case "aws", "azure", "gcp":
				packSet[name] = true
			case "all":
				packSet["aws"] = true
				packSet["azure"] = true
				packSet["gcp"] = true
			default:
				return nil, fmt.Errorf("unknown policy pack %q: valid packs are aws, azure, gcp, all", strings.TrimSpace(part))
			}
		}
	}

	out := make([]string, 0, len(packSet))
	for name := range packSet {
		out = append(out, name)
	}
	slices.Sort(out)
	return out, nil
}

func resolvePackNamesStrict(rawPacks []string) ([]string, error) {
	for _, entry := range rawPacks {
		for part := range strings.SplitSeq(entry, ",") {
			if strings.TrimSpace(part) == "" {
				return nil, fmt.Errorf("pack name cannot be empty: valid packs are aws, azure, gcp, all")
			}
		}
	}
	resolved, err := resolvePackNames(rawPacks)
	if err != nil {
		return nil, err
	}
	if len(resolved) == 0 {
		return nil, fmt.Errorf("pack name cannot be empty: valid packs are aws, azure, gcp, all")
	}
	return resolved, nil
}

func loadEmbeddedPack(packName string) ([]model.PolicyContent, error) {
	entries, err := fs.ReadDir(policies.PackFS, packName)
	if err != nil {
		return nil, fmt.Errorf("reading embedded policy pack %q: %w", packName, err)
	}

	fileNames := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.EqualFold(path.Ext(e.Name()), ".rego") {
			fileNames = append(fileNames, e.Name())
		}
	}
	slices.Sort(fileNames)

	if len(fileNames) == 0 {
		return nil, fmt.Errorf("embedded policy pack %q contains no .rego files", packName)
	}

	loaded := make([]model.PolicyContent, 0, len(fileNames))
	for _, name := range fileNames {
		embedPath := path.Join(packName, name)
		content, err := fs.ReadFile(policies.PackFS, embedPath)
		if err != nil {
			return nil, fmt.Errorf("reading embedded policy %q: %w", embedPath, err)
		}
		loaded = append(loaded, model.PolicyContent{
			Path:    "pack://" + embedPath,
			Content: content,
		})
	}

	return loaded, nil
}

func readPolicyFileCapped(filePath string) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", filePath, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", filePath, err)
	}
	if len(data) > maxPolicyFileBytes {
		return nil, fmt.Errorf("policy file %q exceeds maximum allowed size of %d bytes", filePath, maxPolicyFileBytes)
	}
	return data, nil
}

func loadFilesystemPath(rawPath string) ([]model.PolicyContent, error) {
	lfi, err := os.Lstat(rawPath)
	if err != nil {
		return nil, fmt.Errorf("stat policy path %q: %w", rawPath, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("policy path %q is a symlink", rawPath)
	}

	if !lfi.IsDir() {
		content, err := readPolicyFileCapped(rawPath)
		if err != nil {
			return nil, err
		}
		return []model.PolicyContent{
			{
				Path:    rawPath,
				Content: content,
			},
		}, nil
	}

	var regoPaths []string
	err = filepath.WalkDir(rawPath, func(walkPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !d.IsDir() && strings.EqualFold(filepath.Ext(walkPath), ".rego") {
			regoPaths = append(regoPaths, walkPath)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking policy directory %q: %w", rawPath, err)
	}

	if len(regoPaths) == 0 {
		return nil, fmt.Errorf("policy directory %q contains no .rego files", rawPath)
	}

	slices.Sort(regoPaths)

	loaded := make([]model.PolicyContent, 0, len(regoPaths))
	for _, p := range regoPaths {
		content, err := readPolicyFileCapped(p)
		if err != nil {
			return nil, err
		}
		loaded = append(loaded, model.PolicyContent{
			Path:    p,
			Content: content,
		})
	}

	return loaded, nil
}

func canonicalFileKey(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "file://" + filepath.ToSlash(filepath.Clean(p))
	}
	return "file://" + filepath.ToSlash(filepath.Clean(abs))
}

func inspectEmbeddedPack(packName string) (fileCount int, ruleCount int) {
	files, rules := inspectEmbeddedPackRules(packName)
	return files, len(rules)
}

func inspectEmbeddedPackRules(packName string) (fileCount int, rules []PackRuleInfo) {
	entries, err := fs.ReadDir(policies.PackFS, packName)
	if err != nil {
		return 0, nil
	}
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(path.Ext(e.Name()), ".rego") {
			continue
		}
		embedPath := path.Join(packName, e.Name())
		content, err := fs.ReadFile(policies.PackFS, embedPath)
		if err != nil {
			continue
		}
		fileCount++
		mod, err := ast.ParseModuleWithOpts("pack://"+embedPath, string(content), ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			continue
		}
		for _, r := range mod.Rules {
			head := r.Head.Name.String()
			if head == "deny" || head == "violation" || head == "warn" {
				rules = append(rules, extractRuleMetadata(packName, r))
			}
		}
	}
	return fileCount, rules
}

func extractRuleMetadata(packName string, r *ast.Rule) PackRuleInfo {
	info := PackRuleInfo{
		Pack: packName,
	}

	obj := findViolationObject(r)
	if obj == nil {
		return info
	}

	info.RuleID = lookupObjectString(obj, "rule_id")
	info.Severity = lookupObjectString(obj, "severity")

	if rt := lookupObjectString(obj, "resource_type"); rt != "" {
		info.ResourceType = rt
	} else {
		var targetVar string
		if term := obj.Get(ast.StringTerm("resource_type")); term != nil {
			if ref, ok := term.Value.(ast.Ref); ok && len(ref) >= 2 {
				if v, ok := ref[0].Value.(ast.Var); ok {
					targetVar = string(v)
				}
			}
		}
		info.ResourceType = findResourceTypeInBody(r.Body, targetVar)
	}

	info.Description = extractRuleDescription(obj)
	return info
}

func findViolationObject(r *ast.Rule) ast.Object {
	if r == nil || r.Head == nil {
		return nil
	}

	// Inline object in rule head (e.g. `deny contains { ... }` or `violation := { ... }`).
	if r.Head.Key != nil {
		if obj, ok := r.Head.Key.Value.(ast.Object); ok {
			return obj
		}
	}
	if r.Head.Value != nil {
		if obj, ok := r.Head.Value.Value.(ast.Object); ok {
			return obj
		}
	}

	var targetVar ast.Var
	if r.Head.Key != nil {
		if v, ok := r.Head.Key.Value.(ast.Var); ok {
			targetVar = v
		}
	}
	if targetVar == "" && r.Head.Value != nil {
		if v, ok := r.Head.Value.Value.(ast.Var); ok {
			targetVar = v
		}
	}
	if targetVar == "" {
		return nil
	}

	for _, expr := range r.Body {
		if !expr.IsCall() {
			continue
		}
		op := expr.Operator()
		if !op.Equal(ast.Assign.Ref()) && !op.Equal(ast.Equal.Ref()) && !op.Equal(ast.Equality.Ref()) {
			continue
		}
		operands := expr.Operands()
		if len(operands) != 2 {
			continue
		}
		if v, ok := operands[0].Value.(ast.Var); ok && v == targetVar {
			if obj, ok := operands[1].Value.(ast.Object); ok {
				return obj
			}
		}
		if v, ok := operands[1].Value.(ast.Var); ok && v == targetVar {
			if obj, ok := operands[0].Value.(ast.Object); ok {
				return obj
			}
		}
	}

	return nil
}

func lookupObjectString(obj ast.Object, key string) string {
	if obj == nil {
		return ""
	}
	term := obj.Get(ast.StringTerm(key))
	if term == nil {
		return ""
	}
	if s, ok := term.Value.(ast.String); ok {
		return string(s)
	}
	return ""
}

func extractRuleDescription(obj ast.Object) string {
	if obj == nil {
		return ""
	}
	if remTerm := obj.Get(ast.StringTerm("remediation")); remTerm != nil {
		if remObj, ok := remTerm.Value.(ast.Object); ok {
			if desc := lookupObjectString(remObj, "description"); desc != "" {
				return desc
			}
		}
	}
	if desc := lookupObjectString(obj, "description"); desc != "" {
		return desc
	}
	if msgTerm := obj.Get(ast.StringTerm("message")); msgTerm != nil {
		if s, ok := msgTerm.Value.(ast.String); ok {
			return string(s)
		}
		if call, ok := msgTerm.Value.(ast.Call); ok && len(call) >= 2 {
			if ref, ok := call[0].Value.(ast.Ref); ok && ref.Equal(ast.Sprintf.Ref()) {
				if fmtStr, ok := call[1].Value.(ast.String); ok {
					cleaned := strings.ReplaceAll(string(fmtStr), " %s", "")
					return strings.TrimSpace(strings.ReplaceAll(cleaned, "%s", ""))
				}
			}
		}
	}
	return ""
}

func findResourceTypeInBody(body ast.Body, targetVar string) string {
	var fallback string
	for _, expr := range body {
		if !expr.IsCall() {
			continue
		}
		op := expr.Operator()
		operands := expr.Operands()
		if len(operands) != 2 {
			continue
		}

		if op.Equal(ast.Equality.Ref()) || op.Equal(ast.Equal.Ref()) {
			if varName, rt, ok := matchTypeEquality(operands[0], operands[1]); ok {
				if targetVar == "" || varName == targetVar {
					return rt
				}
				if fallback == "" {
					fallback = rt
				}
			} else if varName, rt, ok := matchTypeEquality(operands[1], operands[0]); ok {
				if targetVar == "" || varName == targetVar {
					return rt
				}
				if fallback == "" {
					fallback = rt
				}
			}
			continue
		}

		if op.Equal(ast.Member.Ref()) {
			if varName, rt, ok := matchTypeMembership(operands[0], operands[1]); ok {
				if targetVar == "" || varName == targetVar {
					return rt
				}
				if fallback == "" {
					fallback = rt
				}
			}
		}
	}
	return fallback
}

func matchTypeMembership(refTerm, colTerm *ast.Term) (varName string, resourceType string, ok bool) {
	ref, isRef := refTerm.Value.(ast.Ref)
	if !isRef || len(ref) < 2 {
		return "", "", false
	}
	last, isLastStr := ref[len(ref)-1].Value.(ast.String)
	if !isLastStr || string(last) != "type" {
		return "", "", false
	}

	var elems []*ast.Term
	switch col := colTerm.Value.(type) {
	case *ast.Array:
		elems = make([]*ast.Term, 0, col.Len())
		for i := 0; i < col.Len(); i++ {
			elems = append(elems, col.Elem(i))
		}
	case ast.Set:
		elems = col.Slice()
	default:
		return "", "", false
	}

	seen := make(map[string]bool, len(elems))
	types := make([]string, 0, len(elems))
	for _, elem := range elems {
		if str, isStr := elem.Value.(ast.String); isStr {
			rt := string(str)
			if rt != "" && !seen[rt] {
				seen[rt] = true
				types = append(types, rt)
			}
		}
	}
	if len(types) == 0 {
		return "", "", false
	}
	slices.Sort(types)

	if v, isVar := ref[0].Value.(ast.Var); isVar {
		return string(v), strings.Join(types, ", "), true
	}
	return "", strings.Join(types, ", "), true
}

func matchTypeEquality(refTerm, valTerm *ast.Term) (varName string, resourceType string, ok bool) {
	ref, isRef := refTerm.Value.(ast.Ref)
	val, isStr := valTerm.Value.(ast.String)
	if !isRef || !isStr || len(ref) < 2 {
		return "", "", false
	}
	last, isLastStr := ref[len(ref)-1].Value.(ast.String)
	if !isLastStr || string(last) != "type" {
		return "", "", false
	}
	if v, isVar := ref[0].Value.(ast.Var); isVar {
		return string(v), string(val), true
	}
	return "", string(val), true
}
