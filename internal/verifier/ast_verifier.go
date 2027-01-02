package verifier

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/justr00t/tf-sim/internal/engine"
	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/parser"
	"github.com/open-policy-agent/opa/v1/ast"
)

// Verifier implements static Rego AST schema verification.
type Verifier struct {
	data map[string]any
}

// Option configures Verifier instances.
type Option func(*Verifier)

// WithData configures an external OPA data document tree (data.*) used for static
// external data reference verification and when evaluating pass/fail fixtures.
func WithData(data map[string]any) Option {
	return func(v *Verifier) {
		v.data = data
	}
}

// NewVerifier creates a new ASTVerifier instance with optional configuration.
func NewVerifier(opts ...Option) *Verifier {
	v := &Verifier{}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	return v
}

var _ model.ASTVerifier = (*Verifier)(nil)
var _ model.ContentASTVerifier = (*Verifier)(nil)

const (
	maxBindingPathDepth   = 16
	maxBindingSetsPerRule = 64
)

type segmentKind int

const (
	segmentField   segmentKind = iota // literal string field/key (e.g., .foo or ["primary"])
	segmentIndex                      // numeric array/tuple index (e.g., [0])
	segmentDynamic                    // variable/wildcard index or some-in element unwrapping (e.g., [_], [k], some x in ...)
)

type intermediateBinding struct {
	resourceType string
	path         []segmentInfo
	preState     bool
	iterated     bool
}

type varBinding struct {
	resourceType string
	isSubPath    bool
	preState     bool
	path         []segmentInfo
}

type ruleKey struct {
	pkg  string
	name string
}

type partialSetConsumer struct {
	rule    *ast.Rule
	varName string
}

type consumedPartialSet struct {
	key     ruleKey
	varName string
}

type someInBinding struct {
	varName string
	target  *ast.Term
}

type worklistItem struct {
	rule     *ast.Rule
	bindings map[string]varBinding
}

type segmentInfo struct {
	name string
	row  int
	kind segmentKind
}

type parsedModule struct {
	path string
	mod  *ast.Module
}

func readPolicyFiles(ctx context.Context, policyPaths []string) ([]model.PolicyContent, error) {
	policies := make([]model.PolicyContent, 0, len(policyPaths))
	for _, p := range policyPaths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		fi, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("stat policy file %s: %w", p, err)
		}
		if fi.IsDir() {
			return nil, fmt.Errorf("stat policy file %s: is a directory", p)
		}

		content, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read policy file %s: %w", p, err)
		}

		policies = append(policies, model.PolicyContent{
			Path:    p,
			Content: content,
		})
	}
	return policies, nil
}

// VerifyPolicy performs static analysis on a single Rego policy against the provider schema.
func (v *Verifier) VerifyPolicy(ctx context.Context, policyPath string, schemas model.ProviderSchemaMap) (*model.VerificationResult, error) {
	return v.VerifyPolicies(ctx, []string{policyPath}, schemas)
}

// VerifyPolicies performs static analysis on one or more Rego policy files against the provider schema.
func (v *Verifier) VerifyPolicies(ctx context.Context, policyPaths []string, schemas model.ProviderSchemaMap) (*model.VerificationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(policyPaths) == 0 {
		return nil, fmt.Errorf("at least one policy path must be provided")
	}

	policies, err := readPolicyFiles(ctx, policyPaths)
	if err != nil {
		return nil, err
	}

	return v.VerifyPoliciesContents(ctx, policies, schemas)
}

// VerifyPolicyContents performs static analysis on a single in-memory Rego policy against the provider schema.
func (v *Verifier) VerifyPolicyContents(ctx context.Context, policy model.PolicyContent, schemas model.ProviderSchemaMap) (*model.VerificationResult, error) {
	return v.VerifyPoliciesContents(ctx, []model.PolicyContent{policy}, schemas)
}

// VerifyPoliciesContents performs static analysis on one or more in-memory Rego policies against the provider schema.
func (v *Verifier) VerifyPoliciesContents(ctx context.Context, policies []model.PolicyContent, schemas model.ProviderSchemaMap) (*model.VerificationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(policies) == 0 {
		return nil, fmt.Errorf("at least one policy must be provided")
	}

	policyNames := make([]string, len(policies))
	for i, p := range policies {
		if p.Path != "" {
			policyNames[i] = p.Path
		} else {
			policyNames[i] = fmt.Sprintf("policy_%d.rego", i)
		}
	}

	joinedPolicyPath := strings.Join(policyNames, ", ")
	orderedModules := make([]parsedModule, 0, len(policies))
	modulesMap := make(map[string]*ast.Module, len(policies))
	var parseDiags []model.SchemaDiagnostic

	for i, policy := range policies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		p := policyNames[i]
		mod, err := ast.ParseModuleWithOpts(p, string(policy.Content), ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			if astErrors, ok := err.(ast.Errors); ok {
				for _, e := range astErrors {
					row := 1
					if e.Location != nil && e.Location.Row > 0 {
						row = e.Location.Row
					}
					parseDiags = append(parseDiags, model.SchemaDiagnostic{
						PolicyFile: p,
						Line:       row,
						Message:    e.Message,
						Severity:   "ERROR",
					})
				}
			} else {
				parseDiags = append(parseDiags, model.SchemaDiagnostic{
					PolicyFile: p,
					Line:       1,
					Message:    err.Error(),
					Severity:   "ERROR",
				})
			}
			continue
		}

		orderedModules = append(orderedModules, parsedModule{path: p, mod: mod})
		modulesMap[p] = mod
	}

	if len(parseDiags) > 0 {
		return &model.VerificationResult{
			PolicyPath:  joinedPolicyPath,
			PackageName: "",
			Valid:       false,
			Diagnostics: parseDiags,
		}, nil
	}

	var uniquePkgs []string
	seenPkg := make(map[string]bool)
	for _, pm := range orderedModules {
		pkg := modulePackageName(pm.mod)
		if pkg != "" && !seenPkg[pkg] {
			seenPkg[pkg] = true
			uniquePkgs = append(uniquePkgs, pkg)
		}
	}
	pkgName := strings.Join(uniquePkgs, ", ")

	compiler := ast.NewCompiler().WithCapabilities(engine.SafeCapabilities())
	compiler.Compile(modulesMap)
	if compiler.Failed() {
		var diags []model.SchemaDiagnostic
		for _, e := range compiler.Errors {
			row := 1
			file := policyNames[0]
			if e.Location != nil {
				if e.Location.Row > 0 {
					row = e.Location.Row
				}
				if e.Location.File != "" {
					file = e.Location.File
				}
			}
			diags = append(diags, model.SchemaDiagnostic{
				PolicyFile: file,
				Line:       row,
				Message:    e.Message,
				Severity:   "ERROR",
			})
		}
		return &model.VerificationResult{
			PolicyPath:  joinedPolicyPath,
			PackageName: pkgName,
			Valid:       false,
			Diagnostics: diags,
		}, nil
	}

	var diagnostics []model.SchemaDiagnostic

	hasEntrypoint := false
	for _, pm := range orderedModules {
		for _, r := range pm.mod.Rules {
			headName := r.Head.Name.String()
			if isPolicyEntrypoint(headName) {
				hasEntrypoint = true
				break
			}
		}
		if hasEntrypoint {
			break
		}
	}
	if !hasEntrypoint {
		row := 1
		firstMod := orderedModules[0].mod
		if firstMod.Package != nil && firstMod.Package.Location != nil {
			row = firstMod.Package.Location.Row
		}
		diagnostics = append(diagnostics, model.SchemaDiagnostic{
			PolicyFile: orderedModules[0].path,
			Line:       row,
			Message:    "policy must define at least one 'deny', 'violation', or 'warn' rule",
			Severity:   "ERROR",
		})
	}

	if v.data != nil {
		dataDiags := validateExternalDataRefs(orderedModules, v.data)
		diagnostics = append(diagnostics, dataDiags...)
	}

	if len(schemas) == 0 {
		diagnostics = deduplicateDiagnostics(diagnostics)
		sortDiagnostics(diagnostics)
		return &model.VerificationResult{
			PolicyPath:  joinedPolicyPath,
			PackageName: pkgName,
			Valid:       len(diagnostics) == 0,
			Diagnostics: diagnostics,
		}, nil
	}

	// Index rules across all policy modules in deterministic order, scoped by package.
	var allRules []*ast.Rule
	ruleFile := make(map[*ast.Rule]string)
	ruleMod := make(map[*ast.Rule]*ast.Module)
	rulePkg := make(map[*ast.Rule]string)
	rulesByPkg := make(map[string]map[string][]*ast.Rule)
	for _, pm := range orderedModules {
		pkg := modulePackageName(pm.mod)
		if _, ok := rulesByPkg[pkg]; !ok {
			rulesByPkg[pkg] = make(map[string][]*ast.Rule)
		}
		for _, r := range pm.mod.Rules {
			allRules = append(allRules, r)
			for curr := r; curr != nil; curr = curr.Else {
				ruleFile[curr] = pm.path
				ruleMod[curr] = pm.mod
				rulePkg[curr] = pkg
			}
			name := r.Head.Name.String()
			rulesByPkg[pkg][name] = append(rulesByPkg[pkg][name], r)
		}
	}

	// Scan local resource types for every indexed rule once upfront so unknown-type
	// diagnostics are emitted once and parameterized helpers can seed downstream propagation.
	localRuleTypes := make(map[*ast.Rule][]map[string]varBinding, len(allRules))
	for _, r := range allRules {
		localSets, typeDiags := scanRuleResourceTypes(r, schemas, ruleFile[r])
		diagnostics = append(diagnostics, typeDiags...)

		converted := make([]map[string]varBinding, 0, len(localSets))
		for _, ls := range localSets {
			bs := make(map[string]varBinding, len(ls))
			for varName, rt := range ls {
				bs[varName] = varBinding{
					resourceType: rt,
					isSubPath:    false,
				}
			}
			converted = append(converted, bs)
		}
		localRuleTypes[r] = converted
	}

	// Pre-index partial-set consumers (e.g. `some rc in s3_buckets` or `some rc in h.s3_buckets`).
	partialSetConsumers := make(map[ruleKey][]partialSetConsumer)
	ruleConsumedSets := make(map[*ast.Rule][]consumedPartialSet)
	for _, r := range allRules {
		callerMod := ruleMod[r]
		callerPkg := rulePkg[r]
		for _, expr := range r.Body {
			for _, sb := range extractSomeInTargets(expr) {
				targetRules := resolveCalledRules(callerMod, callerPkg, sb.target, rulesByPkg)
				seenKeys := make(map[ruleKey]bool)
				for _, tr := range targetRules {
					if tr.Head == nil || len(tr.Head.Args) > 0 || tr.Head.Key == nil || tr.Head.Value != nil {
						continue
					}
					rk := ruleKey{pkg: rulePkg[tr], name: tr.Head.Name.String()}
					if !seenKeys[rk] {
						seenKeys[rk] = true
						partialSetConsumers[rk] = append(partialSetConsumers[rk], partialSetConsumer{
							rule:    r,
							varName: sb.varName,
						})
						ruleConsumedSets[r] = append(ruleConsumedSets[r], consumedPartialSet{
							key:     rk,
							varName: sb.varName,
						})
					}
				}
			}
		}
	}

	// Map each rule to deduplicated sets of rich variable bindings.
	ruleBindings := make(map[*ast.Rule][]map[string]varBinding, len(allRules))
	partialSetSummaries := make(map[ruleKey][]varBinding)
	var worklist []worklistItem

	enqueueRuleBindings := func(target *ast.Rule, incoming map[string]varBinding) {
		if len(ruleBindings[target]) >= maxBindingSetsPerRule {
			return
		}
		localSets := localRuleTypes[target]
		if len(localSets) == 0 {
			localSets = []map[string]varBinding{{}}
		}

		// Merge incoming bindings with each local resource type narrowing.
		// Explicit local type checks take precedence over caller bindings for the same variable.
		bases := make([]map[string]varBinding, 0, len(localSets))
		for _, ls := range localSets {
			merged := make(map[string]varBinding, len(incoming)+len(ls))
			for k, v := range incoming {
				if v.isSubPath && len(v.path) > maxBindingPathDepth {
					continue
				}
				merged[k] = cloneVarBinding(v)
			}
			for k, v := range ls {
				merged[k] = cloneVarBinding(v)
			}
			bases = append(bases, merged)
		}

		// Combine with any already-discovered partial-set summaries consumed by target.
		for _, cs := range ruleConsumedSets[target] {
			elems := partialSetSummaries[cs.key]
			if len(elems) == 0 {
				continue
			}
			capHint := min(len(bases)*len(elems), maxBindingSetsPerRule)
			nextBases := make([]map[string]varBinding, 0, capHint)
			for _, base := range bases {
				if len(nextBases) >= maxBindingSetsPerRule {
					break
				}
				if _, alreadyBound := base[cs.varName]; alreadyBound {
					nextBases = append(nextBases, base)
					continue
				}
				for _, elem := range elems {
					if len(nextBases) >= maxBindingSetsPerRule {
						break
					}
					if elem.isSubPath && len(elem.path) > maxBindingPathDepth {
						continue
					}
					clone := cloneBindingMap(base)
					clone[cs.varName] = cloneVarBinding(elem)
					nextBases = append(nextBases, clone)
				}
			}
			bases = nextBases
		}

		for _, bs := range bases {
			if len(bs) == 0 {
				continue
			}
			if len(ruleBindings[target]) >= maxBindingSetsPerRule {
				return
			}
			if !hasBindingSet(ruleBindings[target], bs) {
				ruleBindings[target] = append(ruleBindings[target], bs)
				worklist = append(worklist, worklistItem{rule: target, bindings: bs})
			}
		}
	}

	// Step 1: Seed the worklist from every rule that discovers local resource types.
	for _, r := range allRules {
		for _, ls := range localRuleTypes[r] {
			if len(ls) > 0 {
				enqueueRuleBindings(r, ls)
			}
		}
		if r.Else != nil && len(ruleBindings[r]) == 0 {
			propagateElseHelperCalls(r, nil, schemas, ruleFile, ruleMod, rulePkg, rulesByPkg, enqueueRuleBindings)
		}
	}

	// Step 2: Run bounded fixed-point propagation over helper calls and partial-set summaries.
	maxWorklistIterations := max(256, len(allRules)*32)
	for iter := 0; iter < len(worklist) && iter < maxWorklistIterations; iter++ {
		item := worklist[iter]
		r := item.rule

		localVarTypes, varBindings := collectRuleLocalBindings(r, item.bindings)

		// Record partial-set element summaries and notify consumer rules.
		if r.Head != nil && len(r.Head.Args) == 0 && r.Head.Key != nil && r.Head.Value == nil && !isPolicyEntrypoint(r.Head.Name.String()) {
			if elemBinding, ok := resolveTermBinding(r.Head.Key, localVarTypes, varBindings); ok {
				if !elemBinding.isSubPath || len(elemBinding.path) <= maxBindingPathDepth {
					rk := ruleKey{pkg: rulePkg[r], name: r.Head.Name.String()}
					if !hasVarBinding(partialSetSummaries[rk], elemBinding) {
						partialSetSummaries[rk] = append(partialSetSummaries[rk], cloneVarBinding(elemBinding))
						for _, consumer := range partialSetConsumers[rk] {
							existing := ruleBindings[consumer.rule]
							if len(existing) == 0 {
								enqueueRuleBindings(consumer.rule, map[string]varBinding{
									consumer.varName: cloneVarBinding(elemBinding),
								})
								continue
							}
							snapshot := slices.Clone(existing)
							for _, base := range snapshot {
								clone := cloneBindingMap(base)
								clone[consumer.varName] = cloneVarBinding(elemBinding)
								enqueueRuleBindings(consumer.rule, clone)
							}
						}
					}
				}
			}
		}

		// Propagate bindings across helper calls in this rule and any chained r.Else branches.
		propagateHelperCalls(r, item.bindings, localVarTypes, varBindings, schemas, ruleFile, ruleMod, rulePkg, rulesByPkg, enqueueRuleBindings)
	}

	// Step 3: Validate each rule against provider schemas using its originating file path.
	for _, r := range allRules {
		bindingSets := ruleBindings[r]
		if len(bindingSets) == 0 {
			bindingSets = []map[string]varBinding{{}}
		}

		for _, vt := range bindingSets {
			ruleDiags := validateRuleBody(r, vt, schemas, ruleFile[r])
			diagnostics = append(diagnostics, ruleDiags...)
		}
	}

	// Deduplicate diagnostics
	diagnostics = deduplicateDiagnostics(diagnostics)

	// Deterministic sort: PolicyFile ASC, Line ASC, ResourceType ASC, InvalidPath ASC
	sortDiagnostics(diagnostics)

	return &model.VerificationResult{
		PolicyPath:  joinedPolicyPath,
		PackageName: pkgName,
		Valid:       len(diagnostics) == 0,
		Diagnostics: diagnostics,
	}, nil
}

func isPolicyEntrypoint(headName string) bool {
	return headName == "deny" || headName == "violation" || headName == "warn"
}

func modulePackageName(mod *ast.Module) string {
	if mod == nil || mod.Package == nil || mod.Package.Path == nil {
		return ""
	}
	return strings.TrimPrefix(mod.Package.Path.String(), "data.")
}

// scanRuleResourceTypes discovers resource types bound in rule expressions
// (e.g. rc.type == "aws_s3_bucket" or rc.type in ["aws_s3_bucket", "azurerm_storage_account"]).
func scanRuleResourceTypes(r *ast.Rule, schemas model.ProviderSchemaMap, policyPath string) ([]map[string]string, []model.SchemaDiagnostic) {
	varTypeList := make(map[string][]string)
	var diags []model.SchemaDiagnostic
	nonResourceVars := collectNonResourceVars(r.Body)

	addVarType := func(varName, resType string) {
		if slices.Contains(varTypeList[varName], resType) {
			return
		}
		varTypeList[varName] = append(varTypeList[varName], resType)
	}

	for _, expr := range r.Body {
		terms, ok := expr.Terms.([]*ast.Term)
		if !ok || len(terms) < 2 {
			continue
		}

		op := expr.Operator().String()

		// Case 1: Equality or inequality (rc.type == "resource_type", "resource_type" == rc.type,
		// rc.type != "resource_type", or "resource_type" != rc.type)
		isEq := op == "equal" || op == "eq" || op == "="
		isNeq := op == "neq" || op == "!="
		if (isEq || isNeq) && len(terms) == 3 {
			varName, resType, locRow := extractTypeEquality(terms[1], terms[2], nonResourceVars)
			if varName == "" {
				varName, resType, locRow = extractTypeEquality(terms[2], terms[1], nonResourceVars)
			}
			if varName != "" && resType != "" {
				if _, ok := schemas[resType]; !ok {
					diags = append(diags, model.SchemaDiagnostic{
						PolicyFile:   policyPath,
						Line:         locRow,
						ResourceType: resType,
						Message:      formatUnknownResourceTypeMessage(resType, schemas),
						Severity:     "ERROR",
					})
				} else if isEq && !expr.Negated {
					addVarType(varName, resType)
				}
			}
		}

		// Case 2: rc.type in ["resource_type", ...] or rc.type in {"resource_type", ...} (internal.member_2)
		if op == "internal.member_2" && len(terms) == 3 {
			if ref, ok := terms[1].Value.(ast.Ref); ok && isTypeRef(ref, nonResourceVars) {
				varName := getRootVar(ref)
				row := 1
				if terms[1].Location != nil {
					row = terms[1].Location.Row
				}
				var elems []*ast.Term
				switch col := terms[2].Value.(type) {
				case *ast.Array:
					for i := 0; i < col.Len(); i++ {
						elems = append(elems, col.Elem(i))
					}
				case ast.Set:
					elems = col.Slice()
				}
				for _, elem := range elems {
					if str, ok := elem.Value.(ast.String); ok {
						resType := string(str)
						elemRow := row
						if elem.Location != nil {
							elemRow = elem.Location.Row
						}
						if _, ok := schemas[resType]; !ok {
							diags = append(diags, model.SchemaDiagnostic{
								PolicyFile:   policyPath,
								Line:         elemRow,
								ResourceType: resType,
								Message:      formatUnknownResourceTypeMessage(resType, schemas),
								Severity:     "ERROR",
							})
						} else if !expr.Negated {
							addVarType(varName, resType)
						}
					}
				}
			}
		}
	}

	if len(varTypeList) == 0 {
		return []map[string]string{{}}, diags
	}

	varNames := make([]string, 0, len(varTypeList))
	for k := range varTypeList {
		varNames = append(varNames, k)
	}
	slices.Sort(varNames)

	bindingSets := []map[string]string{{}}
	for _, varName := range varNames {
		types := varTypeList[varName]
		next := make([]map[string]string, 0, len(bindingSets)*len(types))
		for _, existing := range bindingSets {
			for _, rt := range types {
				clone := make(map[string]string, len(existing)+2)
				maps.Copy(clone, existing)
				clone[varName] = rt
				if varName == "input" || strings.HasPrefix(varName, "input.") {
					clone["input"] = rt
				}
				next = append(next, clone)
			}
		}
		bindingSets = next
	}

	return bindingSets, diags
}

// collectNonResourceVars identifies variables in a rule body that are bound to non-resource-change
// values (resource state paths, data refs, non-resource_changes fields, literals, or transitive aliases).
func collectNonResourceVars(body ast.Body) map[string]bool {
	nonResourceVars := make(map[string]bool)
	resourceChangeVars := make(map[string]bool)

	markNonResource := func(name string) bool {
		if name == "" || nonResourceVars[name] {
			return false
		}
		nonResourceVars[name] = true
		return true
	}

	markResourceChange := func(name string) bool {
		if name == "" || resourceChangeVars[name] {
			return false
		}
		resourceChangeVars[name] = true
		return true
	}

	changed := true
	for changed {
		changed = false
		for _, expr := range body {
			// 1. Ref-based bindings via extractBinding (some ... in <ref>, :=, =, ==).
			if bindVar, sourceTerm, _ := extractBinding(expr, nil); bindVar != "" {
				if sourceRef := termAsRef(sourceTerm); len(sourceRef) > 0 {
					if isResourceChangesRef(sourceRef) {
						if markResourceChange(bindVar) {
							changed = true
						}
					} else if isNonResourceBindingRef(sourceRef, resourceChangeVars, nonResourceVars) {
						if markNonResource(bindVar) {
							changed = true
						}
					}
				}
			}

			// 2. Non-ref bindings in some declarations (e.g. some x in arr, some k, v in obj).
			if someDecl, isSome := expr.Terms.(*ast.SomeDecl); isSome {
				for _, sym := range someDecl.Symbols {
					call, isCall := sym.Value.(ast.Call)
					if !isCall || len(call) < 3 {
						continue
					}
					fn := call[0].String()
					switch fn {
					case "internal.member_2":
						if v, isVar := call[1].Value.(ast.Var); isVar {
							if isNonResourceTerm(call[2], resourceChangeVars, nonResourceVars) {
								if markNonResource(string(v)) {
									changed = true
								}
							}
						}
					case "internal.member_3":
						if len(call) >= 4 {
							if k, isVar := call[1].Value.(ast.Var); isVar {
								if markNonResource(string(k)) {
									changed = true
								}
							}
							if v, isVar := call[2].Value.(ast.Var); isVar {
								if isNonResourceTerm(call[3], resourceChangeVars, nonResourceVars) {
									if markNonResource(string(v)) {
										changed = true
									}
								}
							}
						}
					}
				}
				continue
			}

			// 3. Non-ref assignments / equalities (literals, var-to-var aliases, calls).
			if expr == nil || expr.Negated {
				continue
			}
			terms, isTerms := expr.Terms.([]*ast.Term)
			if !isTerms || len(terms) != 3 {
				continue
			}
			op := expr.Operator().String()
			if op != "assign" && op != "equal" && op != "eq" && op != "=" {
				continue
			}

			lhs, rhs := terms[1], terms[2]
			if v, isVar := lhs.Value.(ast.Var); isVar {
				if isNonResourceTerm(rhs, resourceChangeVars, nonResourceVars) {
					if markNonResource(string(v)) {
						changed = true
					}
				}
			}
			if op != "assign" {
				if v, isVar := rhs.Value.(ast.Var); isVar {
					if isNonResourceTerm(lhs, resourceChangeVars, nonResourceVars) {
						if markNonResource(string(v)) {
							changed = true
						}
					}
				}
			}
		}
	}

	return nonResourceVars
}

func isResourceChangesRef(ref ast.Ref) bool {
	if len(ref) != 2 && len(ref) != 3 {
		return false
	}
	if getRootVar(ref) != "input" {
		return false
	}
	seg1, ok := ref[1].Value.(ast.String)
	if !ok || string(seg1) != "resource_changes" {
		return false
	}
	if len(ref) == 3 {
		if _, isStr := ref[2].Value.(ast.String); isStr {
			return false
		}
	}
	return true
}

func isNonResourceBindingRef(ref ast.Ref, resourceChangeVars, nonResourceVars map[string]bool) bool {
	if len(ref) == 0 {
		return false
	}
	if findStateIndex(ref) != -1 {
		return true
	}
	root := getRootVar(ref)
	if root == "data" {
		return true
	}
	if nonResourceVars[root] {
		return true
	}
	if root == "input" {
		return !isResourceChangesRef(ref)
	}
	if resourceChangeVars[root] && len(ref) >= 2 {
		return true
	}
	if len(ref) >= 2 {
		if seg1, ok := ref[1].Value.(ast.String); ok && string(seg1) == "change" {
			return true
		}
	}
	return false
}

func isNonResourceTerm(term *ast.Term, resourceChangeVars, nonResourceVars map[string]bool) bool {
	if term == nil || term.Value == nil {
		return false
	}
	switch val := term.Value.(type) {
	case ast.Object, *ast.Array, ast.Set, ast.String, ast.Number, ast.Boolean, ast.Null:
		return true
	case ast.Var:
		return nonResourceVars[string(val)]
	case ast.Ref:
		return isNonResourceBindingRef(val, resourceChangeVars, nonResourceVars)
	case ast.Call:
		found := false
		for _, arg := range val[1:] {
			if arg == nil || found {
				continue
			}
			ast.WalkTerms(arg, func(t *ast.Term) bool {
				if found || t == nil || t.Value == nil {
					return found
				}
				switch tv := t.Value.(type) {
				case ast.Ref:
					if isNonResourceBindingRef(tv, resourceChangeVars, nonResourceVars) {
						found = true
					}
					return true
				case ast.Var:
					if nonResourceVars[string(tv)] {
						found = true
					}
					return true
				}
				return false
			})
		}
		return found
	}
	return false
}

// extractTypeEquality checks if a term is an rc.type ref and the other is a resource type string literal.
func extractTypeEquality(termA, termB *ast.Term, nonResourceVars map[string]bool) (string, string, int) {
	ref, isRef := termA.Value.(ast.Ref)
	str, isStr := termB.Value.(ast.String)
	if !isRef || !isStr {
		return "", "", 0
	}
	if !isTypeRef(ref, nonResourceVars) {
		return "", "", 0
	}
	varName := getRootVar(ref)
	row := 1
	if termA.Location != nil {
		row = termA.Location.Row
	}
	return varName, string(str), row
}

func isTypeRef(ref ast.Ref, nonResourceVars map[string]bool) bool {
	if len(ref) < 2 {
		return false
	}
	last, ok := ref[len(ref)-1].Value.(ast.String)
	if !ok || string(last) != "type" {
		return false
	}
	if findStateIndex(ref) != -1 {
		return false
	}
	root := getRootVar(ref)
	if len(ref) == 2 {
		if root == "" || root == "input" || root == "data" {
			return false
		}
		return !nonResourceVars[root]
	}
	if len(ref) == 4 && root == "input" {
		seg1, ok := ref[1].Value.(ast.String)
		if !ok || string(seg1) != "resource_changes" {
			return false
		}
		if _, isStr := ref[2].Value.(ast.String); isStr {
			return false
		}
		return true
	}
	return false
}

func getRootVar(ref ast.Ref) string {
	if len(ref) == 0 {
		return ""
	}
	if v, ok := ref[0].Value.(ast.Var); ok {
		return string(v)
	}
	return ""
}

// propagateHelperCalls discovers calls to other rules in the policy (including across files/packages
// and through r.Else chains) and enqueues parameter bindings (whole-resource, pre-state, or state sub-path)
// onto the propagation worklist.
func propagateHelperCalls(
	r *ast.Rule,
	incoming map[string]varBinding,
	localVarTypes map[string]string,
	varBindings map[string]intermediateBinding,
	schemas model.ProviderSchemaMap,
	ruleFile map[*ast.Rule]string,
	ruleMod map[*ast.Rule]*ast.Module,
	rulePkg map[*ast.Rule]string,
	rulesByPkg map[string]map[string][]*ast.Rule,
	enqueue func(target *ast.Rule, bindings map[string]varBinding),
) {
	propagateHelperCallsInSingleRule(r, localVarTypes, varBindings, ruleMod, rulePkg, rulesByPkg, enqueue)
	propagateElseHelperCalls(r, incoming, schemas, ruleFile, ruleMod, rulePkg, rulesByPkg, enqueue)
}

func propagateElseHelperCalls(
	r *ast.Rule,
	incoming map[string]varBinding,
	schemas model.ProviderSchemaMap,
	ruleFile map[*ast.Rule]string,
	ruleMod map[*ast.Rule]*ast.Module,
	rulePkg map[*ast.Rule]string,
	rulesByPkg map[string]map[string][]*ast.Rule,
	enqueue func(target *ast.Rule, bindings map[string]varBinding),
) {
	for elseRule := r.Else; elseRule != nil; elseRule = elseRule.Else {
		elseBindingSets, _ := scanRuleResourceTypes(elseRule, schemas, ruleFile[elseRule])
		for _, elseLocal := range elseBindingSets {
			merged := cloneBindingMap(incoming)
			for varName, rt := range elseLocal {
				merged[varName] = varBinding{
					resourceType: rt,
					isSubPath:    false,
				}
			}
			elseVarTypes, elseVarBindings := collectRuleLocalBindings(elseRule, merged)
			propagateHelperCallsInSingleRule(elseRule, elseVarTypes, elseVarBindings, ruleMod, rulePkg, rulesByPkg, enqueue)
		}
	}
}

func propagateHelperCallsInSingleRule(
	r *ast.Rule,
	localVarTypes map[string]string,
	varBindings map[string]intermediateBinding,
	ruleMod map[*ast.Rule]*ast.Module,
	rulePkg map[*ast.Rule]string,
	rulesByPkg map[string]map[string][]*ast.Rule,
	enqueue func(target *ast.Rule, bindings map[string]varBinding),
) {
	callerMod := ruleMod[r]
	callerPkg := rulePkg[r]

	var callSlices [][]*ast.Term
	for _, expr := range r.Body {
		callSlices = append(callSlices, extractExprCallSlices(expr)...)
	}
	if r.Head != nil {
		if r.Head.Key != nil {
			callSlices = append(callSlices, extractTermCallSlices(r.Head.Key)...)
		}
		if r.Head.Value != nil {
			callSlices = append(callSlices, extractTermCallSlices(r.Head.Value)...)
		}
	}

	for _, terms := range callSlices {
		if len(terms) < 2 {
			continue
		}

		targetRules := resolveCalledRules(callerMod, callerPkg, terms[0], rulesByPkg)
		if len(targetRules) == 0 {
			continue
		}

		// Map arguments to parameter positions.
		for _, tr := range targetRules {
			if tr.Head == nil || len(tr.Head.Args) == 0 {
				continue
			}
			trBindings := make(map[string]varBinding)
			for argIdx := 1; argIdx < len(terms); argIdx++ {
				paramIdx := argIdx - 1
				if paramIdx >= len(tr.Head.Args) {
					break
				}
				paramVar, ok := tr.Head.Args[paramIdx].Value.(ast.Var)
				if !ok {
					continue
				}
				if argBinding, resolved := resolveTermBinding(terms[argIdx], localVarTypes, varBindings); resolved {
					trBindings[string(paramVar)] = argBinding
				}
			}
			if len(trBindings) > 0 {
				enqueue(tr, trBindings)
			}
		}
	}
}

func resolveCalledRules(
	callerMod *ast.Module,
	callerPkg string,
	fnTerm *ast.Term,
	rulesByPkg map[string]map[string][]*ast.Rule,
) []*ast.Rule {
	if fnTerm == nil || fnTerm.Value == nil {
		return nil
	}

	resolveUnqualified := func(fnName string) []*ast.Rule {
		if fnName == "" {
			return nil
		}
		if matches := resolveImportedRules(callerMod, fnName, nil, rulesByPkg, true); len(matches) > 0 {
			return matches
		}
		if pkgRules, ok := rulesByPkg[callerPkg]; ok {
			return pkgRules[fnName]
		}
		return nil
	}

	switch val := fnTerm.Value.(type) {
	case ast.Var:
		return resolveUnqualified(string(val))
	case ast.Ref:
		if len(val) == 0 {
			return nil
		}
		if len(val) == 1 {
			if v, ok := val[0].Value.(ast.Var); ok {
				return resolveUnqualified(string(v))
			}
			return nil
		}
		root := getRootVar(val)
		segs := extractRefStringSegments(val[1:])
		if len(segs) == 0 {
			return nil
		}
		if root == "data" {
			if len(segs) < 2 {
				return nil
			}
			targetPkg := strings.Join(segs[:len(segs)-1], ".")
			targetRule := segs[len(segs)-1]
			if pkgRules, ok := rulesByPkg[targetPkg]; ok {
				return pkgRules[targetRule]
			}
			return nil
		}
		return resolveImportedRules(callerMod, root, segs, rulesByPkg, false)
	}
	return nil
}

func resolveImportedRules(
	callerMod *ast.Module,
	aliasName string,
	trailingSegs []string,
	rulesByPkg map[string]map[string][]*ast.Rule,
	requireNonEmpty bool,
) []*ast.Rule {
	if callerMod == nil || aliasName == "" {
		return nil
	}
	for _, imp := range callerMod.Imports {
		if imp == nil || imp.Path == nil {
			continue
		}
		impRef, ok := imp.Path.Value.(ast.Ref)
		if !ok || len(impRef) < 2 || getRootVar(impRef) != "data" {
			continue
		}
		impSegs := extractRefStringSegments(impRef[1:])
		if len(impSegs) == 0 {
			continue
		}
		alias := string(imp.Alias)
		if alias == "" {
			alias = impSegs[len(impSegs)-1]
		}
		if alias != aliasName {
			continue
		}
		combined := impSegs
		if len(trailingSegs) > 0 {
			combined = append(append([]string{}, impSegs...), trailingSegs...)
		}
		if len(combined) < 2 {
			continue
		}
		targetPkg := strings.Join(combined[:len(combined)-1], ".")
		targetRule := combined[len(combined)-1]
		if pkgRules, ok := rulesByPkg[targetPkg]; ok {
			matches := pkgRules[targetRule]
			if !requireNonEmpty || len(matches) > 0 {
				return matches
			}
		}
	}
	return nil
}

func extractRefStringSegments(terms []*ast.Term) []string {
	segs := make([]string, 0, len(terms))
	for _, t := range terms {
		if t == nil {
			return nil
		}
		s, ok := t.Value.(ast.String)
		if !ok {
			return nil
		}
		segs = append(segs, string(s))
	}
	return segs
}

func extractExprCallSlices(expr *ast.Expr) [][]*ast.Term {
	var result [][]*ast.Term
	if terms, ok := expr.Terms.([]*ast.Term); ok && len(terms) >= 2 {
		result = append(result, terms)
		for _, t := range terms[1:] {
			result = append(result, extractTermCallSlices(t)...)
		}
	}
	return result
}

func extractTermCallSlices(term *ast.Term) [][]*ast.Term {
	if term == nil {
		return nil
	}
	var result [][]*ast.Term
	ast.WalkTerms(term, func(t *ast.Term) bool {
		if call, ok := t.Value.(ast.Call); ok && len(call) >= 2 {
			result = append(result, []*ast.Term(call))
		}
		return false
	})
	return result
}

func varBindingEqual(a, b varBinding) bool {
	return a.resourceType == b.resourceType &&
		a.isSubPath == b.isSubPath &&
		a.preState == b.preState &&
		segmentPathsEqual(a.path, b.path)
}

func cloneVarBinding(b varBinding) varBinding {
	if len(b.path) == 0 {
		return varBinding{
			resourceType: b.resourceType,
			isSubPath:    b.isSubPath,
			preState:     b.preState,
		}
	}
	return varBinding{
		resourceType: b.resourceType,
		isSubPath:    b.isSubPath,
		preState:     b.preState,
		path:         slices.Clone(b.path),
	}
}

func cloneBindingMap(src map[string]varBinding) map[string]varBinding {
	dst := make(map[string]varBinding, len(src))
	for k, v := range src {
		dst[k] = cloneVarBinding(v)
	}
	return dst
}

func hasVarBinding(existing []varBinding, candidate varBinding) bool {
	for _, b := range existing {
		if varBindingEqual(b, candidate) {
			return true
		}
	}
	return false
}

func hasBindingSet(existingSets []map[string]varBinding, candidate map[string]varBinding) bool {
	for _, existing := range existingSets {
		if len(existing) != len(candidate) {
			continue
		}
		match := true
		for k, v := range candidate {
			ev, ok := existing[k]
			if !ok || !varBindingEqual(ev, v) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func segmentPathsEqual(a, b []segmentInfo) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].name != b[i].name || a[i].kind != b[i].kind {
			return false
		}
	}
	return true
}

func collectRuleLocalBindings(r *ast.Rule, bindings map[string]varBinding) (map[string]string, map[string]intermediateBinding) {
	localVarTypes := make(map[string]string, len(bindings)+1)
	varBindings := make(map[string]intermediateBinding)

	for name, b := range bindings {
		if b.resourceType == "" {
			continue
		}
		if b.preState {
			varBindings[name] = intermediateBinding{
				resourceType: b.resourceType,
				preState:     true,
			}
		} else if b.isSubPath {
			varBindings[name] = intermediateBinding{
				resourceType: b.resourceType,
				path:         slices.Clone(b.path),
			}
		} else {
			localVarTypes[name] = b.resourceType
		}
	}

	// In single-resource rules, if only one resource type is known, bind "input" as well.
	if len(localVarTypes) == 1 {
		for _, rt := range localVarTypes {
			localVarTypes["input"] = rt
			break
		}
	}

	localTerms := extractLocalTermAssignments(r.Body)

	// Propagate variable-to-variable resource type aliases across the rule body first
	// so declarative equalities (= / ==) work regardless of expression order.
	propagateLocalVarAliases(r.Body, localVarTypes)

	// Converge local variable aliases and intermediate variable bindings across the rule body.
	for range len(r.Body) {
		changed := false
		for _, expr := range r.Body {
			if v1, v2 := extractVarAlias(expr); v1 != "" && v2 != "" {
				if applyVarAlias(v1, v2, localVarTypes, varBindings) {
					changed = true
				}
				continue
			}
			bindVar, sourceTerm, iterated := extractBinding(expr, varBindings)
			if bindVar == "" || sourceTerm == nil || ast.Var(bindVar).IsWildcard() {
				continue
			}
			next, ok := resolveTermPrefix(sourceTerm, localVarTypes, varBindings, localTerms)
			if !ok || next.resourceType == "" || len(next.path) > maxBindingPathDepth {
				continue
			}
			if iterated && !next.preState {
				row := 1
				if expr.Location != nil && expr.Location.Row > 0 {
					row = expr.Location.Row
				}
				next.path = append(next.path, segmentInfo{row: row, kind: segmentDynamic})
				next.iterated = true
			}
			if prev, exists := varBindings[bindVar]; !exists || prev.resourceType != next.resourceType || prev.preState != next.preState || prev.iterated != next.iterated || !segmentPathsEqual(prev.path, next.path) {
				varBindings[bindVar] = next
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	return localVarTypes, varBindings
}

func resolveTermBinding(
	term *ast.Term,
	localVarTypes map[string]string,
	varBindings map[string]intermediateBinding,
) (varBinding, bool) {
	if term == nil || term.Value == nil {
		return varBinding{}, false
	}
	switch val := term.Value.(type) {
	case ast.Var:
		name := string(val)
		if b, ok := varBindings[name]; ok && b.resourceType != "" {
			return varBinding{
				resourceType: b.resourceType,
				isSubPath:    !b.preState,
				preState:     b.preState,
				path:         slices.Clone(b.path),
			}, true
		}
		if rt, ok := localVarTypes[name]; ok && rt != "" {
			return varBinding{
				resourceType: rt,
				isSubPath:    false,
			}, true
		}
	case ast.Ref:
		if len(val) == 1 {
			if v, ok := val[0].Value.(ast.Var); ok {
				return resolveTermBinding(ast.NewTerm(v), localVarTypes, varBindings)
			}
			return varBinding{}, false
		}
		if binding, ok := resolveRefPrefix(val, localVarTypes, varBindings); ok {
			return varBinding{
				resourceType: binding.resourceType,
				isSubPath:    !binding.preState,
				preState:     binding.preState,
				path:         binding.path,
			}, true
		}
	}
	return varBinding{}, false
}

func extractSomeInTargets(expr *ast.Expr) []someInBinding {
	if expr == nil || expr.Negated {
		return nil
	}
	someDecl, isSome := expr.Terms.(*ast.SomeDecl)
	if !isSome {
		return nil
	}
	var results []someInBinding
	for _, sym := range someDecl.Symbols {
		if sym == nil || sym.Value == nil {
			continue
		}
		call, isCall := sym.Value.(ast.Call)
		if !isCall || len(call) < 3 {
			continue
		}
		fn := call[0].String()
		if fn == "internal.member_2" {
			if v, isVar := call[1].Value.(ast.Var); isVar && call[2] != nil {
				results = append(results, someInBinding{
					varName: string(v),
					target:  call[2],
				})
			}
		} else if fn == "internal.member_3" && len(call) >= 4 {
			if v, isVar := call[2].Value.(ast.Var); isVar && call[3] != nil {
				results = append(results, someInBinding{
					varName: string(v),
					target:  call[3],
				})
			}
		}
	}
	return results
}

// validateRuleBody performs AST ref extraction, remediation.attribute_path extraction, and schema cross-referencing
// across the rule body, rule head, and any chained r.Else branches.
func validateRuleBody(r *ast.Rule, bindings map[string]varBinding, schemas model.ProviderSchemaMap, policyPath string) []model.SchemaDiagnostic {
	diags := validateSingleRule(r, bindings, schemas, policyPath)

	for elseRule := r.Else; elseRule != nil; elseRule = elseRule.Else {
		elseBindingSets, typeDiags := scanRuleResourceTypes(elseRule, schemas, policyPath)
		diags = append(diags, typeDiags...)
		for _, elseLocal := range elseBindingSets {
			merged := cloneBindingMap(bindings)
			for varName, rt := range elseLocal {
				merged[varName] = varBinding{
					resourceType: rt,
					isSubPath:    false,
				}
			}
			diags = append(diags, validateSingleRule(elseRule, merged, schemas, policyPath)...)
		}
	}

	return diags
}

func validateSingleRule(r *ast.Rule, bindings map[string]varBinding, schemas model.ProviderSchemaMap, policyPath string) []model.SchemaDiagnostic {
	var diags []model.SchemaDiagnostic
	varBindings := make(map[string]intermediateBinding)
	localVarTypes := make(map[string]string, len(bindings)+1)

	for name, b := range bindings {
		if b.resourceType == "" {
			continue
		}
		if b.preState {
			varBindings[name] = intermediateBinding{
				resourceType: b.resourceType,
				preState:     true,
			}
		} else if b.isSubPath {
			varBindings[name] = intermediateBinding{
				resourceType: b.resourceType,
				path:         slices.Clone(b.path),
			}
		} else {
			localVarTypes[name] = b.resourceType
		}
	}

	// In single-resource rules, if only one resource type is known, bind "input" as well.
	if len(localVarTypes) == 1 {
		for _, rt := range localVarTypes {
			localVarTypes["input"] = rt
			break
		}
	}

	localTerms := extractLocalTermAssignments(r.Body)
	validateBody(r.Body, localVarTypes, varBindings, localTerms, schemas, policyPath, &diags, false)

	if r.Head != nil {
		for _, arg := range r.Head.Args {
			validateTerm(arg, localVarTypes, varBindings, localTerms, schemas, policyPath, &diags)
		}
		validateTerm(r.Head.Key, localVarTypes, varBindings, localTerms, schemas, policyPath, &diags)
		validateTerm(r.Head.Value, localVarTypes, varBindings, localTerms, schemas, policyPath, &diags)
	}

	// Validate remediation.attribute_path arrays in rule head and body.
	remDiags := validateRuleRemediationPaths(r, localVarTypes, schemas, policyPath)
	diags = append(diags, remDiags...)

	return diags
}

func cloneBindings(src map[string]intermediateBinding) map[string]intermediateBinding {
	dst := make(map[string]intermediateBinding, len(src))
	maps.Copy(dst, src)
	return dst
}

// clearLocalShadowedBindings removes outer bindings shadowed by local `some` or `:=` declarations in body.
// When clearVarTypes is true (child scopes like comprehensions and every blocks), shadowed names are also
// removed from localVarTypes and localTerms so an outer binding cannot leak into an inner iteration variable.
func clearLocalShadowedBindings(body ast.Body, localVarTypes map[string]string, varBindings map[string]intermediateBinding, localTerms map[string]*ast.Term, clearVarTypes bool) {
	clearVar := func(name string) {
		delete(varBindings, name)
		if clearVarTypes {
			delete(localVarTypes, name)
			delete(localTerms, name)
		}
	}

	for _, expr := range body {
		if expr == nil {
			continue
		}
		switch t := expr.Terms.(type) {
		case *ast.SomeDecl:
			for _, sym := range t.Symbols {
				if sym == nil || sym.Value == nil {
					continue
				}
				switch sv := sym.Value.(type) {
				case ast.Var:
					if !sv.IsWildcard() {
						clearVar(string(sv))
					}
				case ast.Call:
					if len(sv) >= 3 {
						fn := sv[0].String()
						if fn == "internal.member_2" {
							if v, ok := sv[1].Value.(ast.Var); ok && !v.IsWildcard() {
								clearVar(string(v))
							}
						} else if fn == "internal.member_3" && len(sv) >= 4 {
							if k, ok := sv[1].Value.(ast.Var); ok && !k.IsWildcard() {
								clearVar(string(k))
							}
							if v, ok := sv[2].Value.(ast.Var); ok && !v.IsWildcard() {
								clearVar(string(v))
							}
						}
					}
				}
			}
		case []*ast.Term:
			if len(t) == 3 && expr.Operator().String() == "assign" && t[1] != nil {
				if v, ok := t[1].Value.(ast.Var); ok && !v.IsWildcard() {
					clearVar(string(v))
				}
			}
		}
	}
}

func validateBody(
	body ast.Body,
	localVarTypes map[string]string,
	varBindings map[string]intermediateBinding,
	localTerms map[string]*ast.Term,
	schemas model.ProviderSchemaMap,
	policyPath string,
	diags *[]model.SchemaDiagnostic,
	clearVarTypes bool,
) {
	if len(body) == 0 {
		return
	}

	if clearVarTypes {
		clearLocalShadowedBindings(body, localVarTypes, varBindings, localTerms, clearVarTypes)
		if localTerms == nil {
			localTerms = make(map[string]*ast.Term)
		}
		maps.Copy(localTerms, extractLocalTermAssignments(body))
	}

	// Propagate variable-to-variable resource type aliases across the body first
	// so declarative equalities (= / ==) work regardless of expression order.
	propagateLocalVarAliases(body, localVarTypes)

	// Collect variable aliases and intermediate variable bindings across the body until a fixed point
	// so chained or out-of-order bindings resolve before validating expressions.
	for range len(body) {
		changed := false
		for _, expr := range body {
			if expr == nil {
				continue
			}
			if v1, v2 := extractVarAlias(expr); v1 != "" && v2 != "" {
				if applyVarAlias(v1, v2, localVarTypes, varBindings) {
					changed = true
				}
				continue
			}
			bindVar, sourceTerm, iterated := extractBinding(expr, varBindings)
			if bindVar == "" || sourceTerm == nil || ast.Var(bindVar).IsWildcard() {
				continue
			}
			if _, exists := varBindings[bindVar]; exists {
				continue
			}
			if binding, ok := resolveTermPrefix(sourceTerm, localVarTypes, varBindings, localTerms); ok {
				if iterated && !binding.preState {
					row := 1
					if expr.Location != nil && expr.Location.Row > 0 {
						row = expr.Location.Row
					}
					binding.path = append(binding.path, segmentInfo{row: row, kind: segmentDynamic})
					binding.iterated = true
				}
				varBindings[bindVar] = binding
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	for _, expr := range body {
		validateExpr(expr, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
	}
}

func validateObjectGetCall(
	call []*ast.Term,
	localVarTypes map[string]string,
	varBindings map[string]intermediateBinding,
	localTerms map[string]*ast.Term,
	schemas model.ProviderSchemaMap,
	policyPath string,
	diags *[]model.SchemaDiagnostic,
) {
	resType, segments, inState, _ := resolveObjectGetPath(call, localVarTypes, varBindings, localTerms, 0)
	if !inState || resType == "" || len(segments) == 0 {
		return
	}
	if d := validatePathAgainstSchema(policyPath, resType, segments, schemas); d != nil {
		*diags = append(*diags, *d)
	}
}

func validateExpr(
	expr *ast.Expr,
	localVarTypes map[string]string,
	varBindings map[string]intermediateBinding,
	localTerms map[string]*ast.Term,
	schemas model.ProviderSchemaMap,
	policyPath string,
	diags *[]model.SchemaDiagnostic,
) {
	if expr == nil {
		return
	}
	if expr.IsCall() {
		if terms, ok := expr.Terms.([]*ast.Term); ok && isObjectGetCall(terms) {
			validateObjectGetCall(terms, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
		}
	}
	switch t := expr.Terms.(type) {
	case *ast.Term:
		validateTerm(t, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
	case []*ast.Term:
		for _, term := range t {
			validateTerm(term, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
		}
	case *ast.SomeDecl:
		for _, sym := range t.Symbols {
			validateTerm(sym, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
		}
	case *ast.Every:
		validateEvery(t, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
	}
	for _, w := range expr.With {
		if w != nil {
			validateTerm(w.Target, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
			validateTerm(w.Value, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
		}
	}
}

func validateEvery(
	ev *ast.Every,
	localVarTypes map[string]string,
	varBindings map[string]intermediateBinding,
	localTerms map[string]*ast.Term,
	schemas model.ProviderSchemaMap,
	policyPath string,
	diags *[]model.SchemaDiagnostic,
) {
	if ev == nil {
		return
	}

	// Validate Domain in the parent scope so typos on the domain path report errors.
	validateTerm(ev.Domain, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)

	childVarTypes := maps.Clone(localVarTypes)
	childBindings := cloneBindings(varBindings)
	childLocalTerms := maps.Clone(localTerms)

	// Key variable is an index/key rather than a schema object; clear any shadowed outer binding/type.
	if ev.Key != nil {
		if kVar, ok := ev.Key.Value.(ast.Var); ok && !kVar.IsWildcard() {
			delete(childBindings, string(kVar))
			delete(childVarTypes, string(kVar))
			delete(childLocalTerms, string(kVar))
		}
	}

	// Bind non-wildcard Value variable to the resolved domain prefix, or clear any shadowed outer binding/type.
	if ev.Value != nil {
		if vVar, ok := ev.Value.Value.(ast.Var); ok && !vVar.IsWildcard() {
			varName := string(vVar)
			delete(childVarTypes, varName)
			delete(childLocalTerms, varName)
			bound := false
			if binding, ok := resolveTermPrefix(ev.Domain, localVarTypes, varBindings, localTerms); ok {
				if !binding.preState {
					row := termLine(ev.Domain, 1)
					binding.path = append(binding.path, segmentInfo{row: row, kind: segmentDynamic})
					binding.iterated = true
				}
				childBindings[varName] = binding
				bound = true
			}
			if !bound {
				delete(childBindings, varName)
			}
		}
	}

	validateBody(ev.Body, childVarTypes, childBindings, childLocalTerms, schemas, policyPath, diags, true)
}

func validateTerm(
	term *ast.Term,
	localVarTypes map[string]string,
	varBindings map[string]intermediateBinding,
	localTerms map[string]*ast.Term,
	schemas model.ProviderSchemaMap,
	policyPath string,
	diags *[]model.SchemaDiagnostic,
) {
	if term == nil || term.Value == nil {
		return
	}
	switch val := term.Value.(type) {
	case ast.Ref:
		resType, segments := resolveRefPath(val, localVarTypes, varBindings)
		if resType != "" && len(segments) > 0 {
			if d := validatePathAgainstSchema(policyPath, resType, segments, schemas); d != nil {
				*diags = append(*diags, *d)
			}
		}
		for _, elem := range val {
			validateTerm(elem, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
		}
	case ast.Object:
		val.Foreach(func(k, v *ast.Term) {
			validateTerm(k, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
			validateTerm(v, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
		})
	case *ast.Array:
		for i := 0; i < val.Len(); i++ {
			validateTerm(val.Elem(i), localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
		}
	case ast.Set:
		for _, elem := range val.Slice() {
			validateTerm(elem, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
		}
	case ast.Call:
		terms := []*ast.Term(val)
		if isObjectGetCall(terms) {
			validateObjectGetCall(terms, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
		}
		for _, elem := range val {
			validateTerm(elem, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
		}
	case *ast.ArrayComprehension:
		childVarTypes := maps.Clone(localVarTypes)
		childBindings := cloneBindings(varBindings)
		childLocalTerms := maps.Clone(localTerms)
		validateBody(val.Body, childVarTypes, childBindings, childLocalTerms, schemas, policyPath, diags, true)
		validateTerm(val.Term, childVarTypes, childBindings, childLocalTerms, schemas, policyPath, diags)
	case *ast.SetComprehension:
		childVarTypes := maps.Clone(localVarTypes)
		childBindings := cloneBindings(varBindings)
		childLocalTerms := maps.Clone(localTerms)
		validateBody(val.Body, childVarTypes, childBindings, childLocalTerms, schemas, policyPath, diags, true)
		validateTerm(val.Term, childVarTypes, childBindings, childLocalTerms, schemas, policyPath, diags)
	case *ast.ObjectComprehension:
		childVarTypes := maps.Clone(localVarTypes)
		childBindings := cloneBindings(varBindings)
		childLocalTerms := maps.Clone(localTerms)
		validateBody(val.Body, childVarTypes, childBindings, childLocalTerms, schemas, policyPath, diags, true)
		validateTerm(val.Key, childVarTypes, childBindings, childLocalTerms, schemas, policyPath, diags)
		validateTerm(val.Value, childVarTypes, childBindings, childLocalTerms, schemas, policyPath, diags)
	case *ast.TemplateString:
		for _, part := range val.Parts {
			switch p := part.(type) {
			case *ast.Expr:
				validateExpr(p, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
			case *ast.Term:
				validateTerm(p, localVarTypes, varBindings, localTerms, schemas, policyPath, diags)
			}
		}
	}
}

// validateRuleRemediationPaths extracts and validates remediation.attribute_path arrays across r.Head and r.Body.
func validateRuleRemediationPaths(r *ast.Rule, localVarTypes map[string]string, schemas model.ProviderSchemaMap, policyPath string) []model.SchemaDiagnostic {
	seenTypes := make(map[string]bool)
	var ruleResourceTypes []string
	for _, rt := range localVarTypes {
		if rt != "" && !seenTypes[rt] {
			seenTypes[rt] = true
			ruleResourceTypes = append(ruleResourceTypes, rt)
		}
	}
	slices.Sort(ruleResourceTypes)

	localTerms := extractLocalTermAssignments(r.Body)

	var objects []ast.Object
	collectObjects := func(obj ast.Object) {
		objects = append(objects, obj)
	}

	if r.Head != nil {
		walkTerm(r.Head.Key, collectObjects)
		walkTerm(r.Head.Value, collectObjects)
		for _, arg := range r.Head.Args {
			walkTerm(arg, collectObjects)
		}
	}
	for _, expr := range r.Body {
		switch t := expr.Terms.(type) {
		case *ast.Term:
			walkTerm(t, collectObjects)
		case []*ast.Term:
			for _, term := range t {
				walkTerm(term, collectObjects)
			}
		case *ast.SomeDecl:
			for _, sym := range t.Symbols {
				walkTerm(sym, collectObjects)
			}
		}
	}

	var diags []model.SchemaDiagnostic
	validatedRemObjects := make(map[ast.Object]bool)

	// Pass 1: Validate objects containing a "remediation" key (violation objects).
	for _, obj := range objects {
		remKeyTerm, remValTerm := objectKeyTerm(obj, "remediation")
		if remValTerm == nil {
			continue
		}

		resolvedRem := resolveTerm(remValTerm, localTerms)
		if resolvedRem == nil {
			continue
		}
		remObj, ok := resolvedRem.Value.(ast.Object)
		if !ok {
			continue
		}
		validatedRemObjects[remObj] = true

		targetTypes := resolveViolationResourceTypes(obj, localTerms, localVarTypes, ruleResourceTypes, schemas)
		if len(targetTypes) == 0 {
			continue
		}

		diags = append(diags, validateRemediationObjectAttributePath(
			remObj,
			localTerms,
			targetTypes,
			schemas,
			policyPath,
			termLine(remValTerm, termLine(remKeyTerm, 1)),
		)...)
	}

	// Pass 2: Validate any standalone remediation objects (containing "attribute_path") not already validated in Pass 1.
	if len(ruleResourceTypes) > 0 {
		for _, obj := range objects {
			if validatedRemObjects[obj] {
				continue
			}
			diags = append(diags, validateRemediationObjectAttributePath(
				obj,
				localTerms,
				ruleResourceTypes,
				schemas,
				policyPath,
				1,
			)...)
		}
	}

	return diags
}

func validateRemediationObjectAttributePath(
	remObj ast.Object,
	localTerms map[string]*ast.Term,
	targetTypes []string,
	schemas model.ProviderSchemaMap,
	policyPath string,
	baseFallbackRow int,
) []model.SchemaDiagnostic {
	attrKeyTerm, attrValTerm := objectKeyTerm(remObj, "attribute_path")
	if attrValTerm == nil {
		return nil
	}

	fallbackRow := termLine(attrValTerm, termLine(attrKeyTerm, baseFallbackRow))
	resolvedAttrPath := resolveTerm(attrValTerm, localTerms)
	if resolvedAttrPath == nil {
		return nil
	}
	arr, ok := resolvedAttrPath.Value.(*ast.Array)
	if !ok {
		return nil
	}

	segments := extractArraySegments(arr, localTerms, termLine(resolvedAttrPath, fallbackRow))
	if len(segments) == 0 {
		return nil
	}

	var diags []model.SchemaDiagnostic
	for _, rt := range targetTypes {
		if d := validateRemediationPathAgainstSchema(policyPath, rt, segments, schemas); d != nil {
			diags = append(diags, *d)
		}
	}
	return diags
}

func resolveViolationResourceTypes(violationObj ast.Object, localTerms map[string]*ast.Term, localVarTypes map[string]string, fallbackTypes []string, schemas model.ProviderSchemaMap) []string {
	_, rtValTerm := objectKeyTerm(violationObj, "resource_type")
	if rtValTerm != nil {
		resolvedRT := resolveTerm(rtValTerm, localTerms)
		if resolvedRT != nil {
			switch val := resolvedRT.Value.(type) {
			case ast.String:
				rt := string(val)
				if _, ok := schemas[rt]; ok {
					return []string{rt}
				}
			case ast.Ref:
				root := getRootVar(val)
				if rt, ok := localVarTypes[root]; ok && rt != "" {
					return []string{rt}
				}
			}
		}
	}
	return fallbackTypes
}

func extractLocalTermAssignments(body ast.Body) map[string]*ast.Term {
	localTerms := make(map[string]*ast.Term)
	for _, expr := range body {
		terms, ok := expr.Terms.([]*ast.Term)
		if !ok || len(terms) != 3 {
			continue
		}
		op := expr.Operator().String()
		if op != "assign" && op != "equal" && op != "eq" && op != "=" {
			continue
		}
		lhs, rhs := terms[1], terms[2]
		if v, isVar := lhs.Value.(ast.Var); isVar {
			if _, rhsIsVar := rhs.Value.(ast.Var); !rhsIsVar {
				localTerms[string(v)] = rhs
			} else if _, exists := localTerms[string(v)]; !exists {
				localTerms[string(v)] = rhs
			}
		}
		if v, isVar := rhs.Value.(ast.Var); isVar {
			if _, lhsIsVar := lhs.Value.(ast.Var); !lhsIsVar {
				localTerms[string(v)] = lhs
			} else if _, exists := localTerms[string(v)]; !exists {
				localTerms[string(v)] = lhs
			}
		}
	}
	return localTerms
}

func resolveTerm(term *ast.Term, localTerms map[string]*ast.Term) *ast.Term {
	curr := term
	for depth := 0; depth < 8 && curr != nil; depth++ {
		switch val := curr.Value.(type) {
		case ast.Var:
			next, ok := localTerms[string(val)]
			if !ok || next == curr {
				return curr
			}
			curr = next
		case ast.Ref:
			if len(val) == 1 {
				if v, ok := val[0].Value.(ast.Var); ok {
					next, exists := localTerms[string(v)]
					if exists && next != curr {
						curr = next
						continue
					}
				}
			}
			return curr
		default:
			return curr
		}
	}
	return curr
}

func walkTerm(term *ast.Term, visitObj func(ast.Object)) {
	if term == nil || term.Value == nil {
		return
	}
	switch val := term.Value.(type) {
	case ast.Object:
		visitObj(val)
		val.Foreach(func(k, v *ast.Term) {
			walkTerm(k, visitObj)
			walkTerm(v, visitObj)
		})
	case *ast.Array:
		for i := 0; i < val.Len(); i++ {
			walkTerm(val.Elem(i), visitObj)
		}
	case ast.Set:
		for _, elem := range val.Slice() {
			walkTerm(elem, visitObj)
		}
	case ast.Call:
		for _, elem := range val {
			walkTerm(elem, visitObj)
		}
	}
}

func objectKeyTerm(obj ast.Object, key string) (*ast.Term, *ast.Term) {
	var foundK, foundV *ast.Term
	obj.Foreach(func(k, v *ast.Term) {
		if foundV != nil {
			return
		}
		if s, ok := k.Value.(ast.String); ok && string(s) == key {
			foundK = k
			foundV = v
		}
	})
	return foundK, foundV
}

func termLine(t *ast.Term, fallback int) int {
	if t != nil && t.Location != nil && t.Location.Row > 0 {
		return t.Location.Row
	}
	return fallback
}

func extractArraySegments(arr *ast.Array, localTerms map[string]*ast.Term, fallbackRow int) []segmentInfo {
	segments := make([]segmentInfo, 0, arr.Len())
	for i := 0; i < arr.Len(); i++ {
		rawElem := arr.Elem(i)
		row := termLine(rawElem, fallbackRow)
		resolvedElem := resolveTerm(rawElem, localTerms)
		if resolvedElem == nil {
			break
		}
		row = termLine(resolvedElem, row)
		str, ok := resolvedElem.Value.(ast.String)
		if !ok {
			break
		}
		segments = append(segments, segmentInfo{
			name: string(str),
			row:  row,
		})
	}
	return segments
}

// extractVarAlias discovers variable-to-variable assignments and equalities (e.g. r := rc, r = rc, r == rc).
func extractVarAlias(expr *ast.Expr) (string, string) {
	if expr == nil || expr.Negated {
		return "", ""
	}
	terms, isTerms := expr.Terms.([]*ast.Term)
	if !isTerms || len(terms) != 3 {
		return "", ""
	}
	op := expr.Operator().String()
	if op != "assign" && op != "equal" && op != "eq" && op != "=" {
		return "", ""
	}
	if terms[1] == nil || terms[2] == nil {
		return "", ""
	}
	v1, ok1 := terms[1].Value.(ast.Var)
	v2, ok2 := terms[2].Value.(ast.Var)
	if ok1 && ok2 && !v1.IsWildcard() && !v2.IsWildcard() {
		return string(v1), string(v2)
	}
	return "", ""
}

func applyVarAlias(v1, v2 string, localVarTypes map[string]string, varBindings map[string]intermediateBinding) bool {
	if v1 == "" || v2 == "" || v1 == v2 {
		return false
	}
	changed := false
	if localVarTypes != nil {
		if rt, ok := localVarTypes[v2]; ok && rt != "" {
			if _, exists := localVarTypes[v1]; !exists {
				localVarTypes[v1] = rt
				changed = true
			}
		} else if rt, ok := localVarTypes[v1]; ok && rt != "" {
			if _, exists := localVarTypes[v2]; !exists {
				localVarTypes[v2] = rt
				changed = true
			}
		}
	}
	if varBindings != nil {
		if b, ok := varBindings[v2]; ok {
			if _, exists := varBindings[v1]; !exists {
				varBindings[v1] = intermediateBinding{
					resourceType: b.resourceType,
					path:         slices.Clone(b.path),
					preState:     b.preState,
					iterated:     b.iterated,
				}
				changed = true
			}
		} else if b, ok := varBindings[v1]; ok {
			if _, exists := varBindings[v2]; !exists {
				varBindings[v2] = intermediateBinding{
					resourceType: b.resourceType,
					path:         slices.Clone(b.path),
					preState:     b.preState,
					iterated:     b.iterated,
				}
				changed = true
			}
		}
	}
	return changed
}

func propagateLocalVarAliases(body ast.Body, localVarTypes map[string]string) {
	if len(localVarTypes) == 0 {
		return
	}
	for {
		changed := false
		for _, expr := range body {
			if v1, v2 := extractVarAlias(expr); v1 != "" && v2 != "" {
				if applyVarAlias(v1, v2, localVarTypes, nil) {
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
}

func termAsRef(t *ast.Term) ast.Ref {
	if t == nil || t.Value == nil {
		return nil
	}
	switch v := t.Value.(type) {
	case ast.Ref:
		return v
	case ast.Var:
		if !v.IsWildcard() {
			return ast.Ref{t}
		}
	}
	return nil
}

// extractBinding discovers variable assignments from some ... in ... or := / = / ==.
func extractBinding(expr *ast.Expr, varBindings map[string]intermediateBinding) (string, *ast.Term, bool) {
	if expr == nil || expr.Negated {
		return "", nil, false
	}
	if someDecl, isSome := expr.Terms.(*ast.SomeDecl); isSome {
		for _, sym := range someDecl.Symbols {
			if sym == nil || sym.Value == nil {
				continue
			}
			if call, isCall := sym.Value.(ast.Call); isCall {
				if len(call) >= 3 {
					fn := call[0].String()
					if fn == "internal.member_2" {
						if v, isVar := call[1].Value.(ast.Var); isVar && !v.IsWildcard() && isBindableSource(call[2]) {
							return string(v), call[2], true
						}
					} else if fn == "internal.member_3" && len(call) >= 4 {
						if v, isVar := call[2].Value.(ast.Var); isVar && !v.IsWildcard() && isBindableSource(call[3]) {
							return string(v), call[3], true
						}
					}
				}
			}
		}
	} else if terms, isTerms := expr.Terms.([]*ast.Term); isTerms && len(terms) == 3 {
		op := expr.Operator().String()
		if op == "assign" {
			if terms[1] != nil && terms[2] != nil {
				if v, isVar := terms[1].Value.(ast.Var); isVar && !v.IsWildcard() && isBindableSource(terms[2]) {
					return string(v), terms[2], false
				}
			}
		} else if op == "equal" || op == "eq" || op == "=" {
			if terms[1] == nil || terms[2] == nil {
				return "", nil, false
			}
			v1, isVar1 := terms[1].Value.(ast.Var)
			v2, isVar2 := terms[2].Value.(ast.Var)
			switch {
			case isVar1 && isVar2:
				if varBindings != nil {
					_, bound1 := varBindings[string(v1)]
					_, bound2 := varBindings[string(v2)]
					if bound2 && !bound1 && !v1.IsWildcard() {
						return string(v1), terms[2], false
					}
					if bound1 && !bound2 && !v2.IsWildcard() {
						return string(v2), terms[1], false
					}
				} else if !v1.IsWildcard() && !v2.IsWildcard() {
					return string(v1), terms[2], false
				}
			case isVar1 && !v1.IsWildcard() && isBindableSource(terms[2]):
				return string(v1), terms[2], false
			case isVar2 && !v2.IsWildcard() && isBindableSource(terms[1]):
				return string(v2), terms[1], false
			}
		}
	}
	return "", nil, false
}

func isBindableSource(term *ast.Term) bool {
	if term == nil || term.Value == nil {
		return false
	}
	switch val := term.Value.(type) {
	case ast.Ref:
		return true
	case ast.Var:
		return !val.IsWildcard()
	case ast.Call:
		return isObjectGetCall([]*ast.Term(val))
	default:
		return false
	}
}

func isObjectGetCall(terms []*ast.Term) bool {
	return len(terms) >= 4 && terms[0] != nil && terms[0].String() == "object.get"
}

func resolveTermPrefix(
	term *ast.Term,
	varTypes map[string]string,
	varBindings map[string]intermediateBinding,
	localTerms map[string]*ast.Term,
) (intermediateBinding, bool) {
	if term == nil || term.Value == nil {
		return intermediateBinding{}, false
	}
	switch val := term.Value.(type) {
	case ast.Ref:
		return resolveRefPrefix(val, varTypes, varBindings)
	case ast.Var:
		if binding, ok := varBindings[string(val)]; ok && binding.resourceType != "" {
			binding.path = slices.Clone(binding.path)
			return binding, true
		}
		return intermediateBinding{}, false
	case ast.Call:
		terms := []*ast.Term(val)
		if !isObjectGetCall(terms) {
			return intermediateBinding{}, false
		}
		resType, segments, inState, complete := resolveObjectGetPath(terms, varTypes, varBindings, localTerms, 0)
		if !inState || !complete || resType == "" {
			return intermediateBinding{}, false
		}
		return intermediateBinding{resourceType: resType, path: segments}, true
	default:
		return intermediateBinding{}, false
	}
}

func resolveObjectGetPath(
	terms []*ast.Term,
	varTypes map[string]string,
	varBindings map[string]intermediateBinding,
	localTerms map[string]*ast.Term,
	depth int,
) (string, []segmentInfo, bool, bool) {
	if depth > 16 || !isObjectGetCall(terms) {
		return "", nil, false, false
	}

	resType, baseSegs, inState, ok := resolveObjectGetBase(terms[1], varTypes, varBindings, localTerms, depth+1)
	if !ok || resType == "" {
		return "", nil, false, false
	}

	fallbackRow := termLine(terms[2], termLine(terms[0], 1))
	keySegs, keyComplete := extractObjectGetKeySegments(terms[2], localTerms, fallbackRow)
	if !keyComplete && len(keySegs) == 0 {
		return "", nil, false, false
	}

	if inState {
		combined := make([]segmentInfo, 0, len(baseSegs)+len(keySegs))
		combined = append(combined, baseSegs...)
		combined = append(combined, keySegs...)
		return resType, combined, true, keyComplete
	}

	// Base is a pre-state resource reference (e.g. rc or rc.change); scan key segments for after/before/after_unknown.
	for i, seg := range keySegs {
		if isStateSegment(seg.name) {
			afterSegs := make([]segmentInfo, len(keySegs[i+1:]))
			copy(afterSegs, keySegs[i+1:])
			return resType, afterSegs, true, keyComplete
		}
	}

	return resType, nil, false, keyComplete
}

func resolveObjectGetBase(
	baseTerm *ast.Term,
	varTypes map[string]string,
	varBindings map[string]intermediateBinding,
	localTerms map[string]*ast.Term,
	depth int,
) (string, []segmentInfo, bool, bool) {
	if depth > 16 || baseTerm == nil || baseTerm.Value == nil {
		return "", nil, false, false
	}

	switch val := baseTerm.Value.(type) {
	case ast.Var:
		name := string(val)
		if binding, ok := varBindings[name]; ok && binding.resourceType != "" {
			segments := slices.Clone(binding.path)
			row := termLine(baseTerm, 1)
			for i := range segments {
				if segments[i].row == 0 {
					segments[i].row = row
				}
			}
			return binding.resourceType, segments, true, true
		}
		if resType, ok := varTypes[name]; ok && resType != "" {
			return resType, nil, false, true
		}
		resolved := resolveTerm(baseTerm, localTerms)
		if resolved != nil && resolved != baseTerm {
			return resolveObjectGetBase(resolved, varTypes, varBindings, localTerms, depth+1)
		}
		return "", nil, false, false

	case ast.Ref:
		if len(val) == 0 {
			return "", nil, false, false
		}
		if len(val) == 1 {
			return resolveObjectGetBase(val[0], varTypes, varBindings, localTerms, depth+1)
		}
		if resType, segments := resolveRefPath(val, varTypes, varBindings); resType != "" {
			return resType, segments, true, true
		}
		root := getRootVar(val)
		resType, ok := varTypes[root]
		if !ok && root == "input" {
			resType = varTypes["input"]
		}
		if resType != "" && findStateIndex(val) == -1 {
			return resType, nil, false, true
		}
		return "", nil, false, false

	case ast.Call:
		terms := []*ast.Term(val)
		if !isObjectGetCall(terms) {
			return "", nil, false, false
		}
		resType, segments, inState, complete := resolveObjectGetPath(terms, varTypes, varBindings, localTerms, depth+1)
		if !complete || resType == "" {
			return "", nil, false, false
		}
		return resType, segments, inState, true

	default:
		return "", nil, false, false
	}
}

func extractObjectGetKeySegments(keyTerm *ast.Term, localTerms map[string]*ast.Term, fallbackRow int) ([]segmentInfo, bool) {
	if keyTerm == nil {
		return nil, false
	}
	row := termLine(keyTerm, fallbackRow)
	resolved := resolveTerm(keyTerm, localTerms)
	if resolved == nil || resolved.Value == nil {
		return nil, false
	}
	row = termLine(resolved, row)

	switch val := resolved.Value.(type) {
	case ast.String:
		return []segmentInfo{{name: string(val), row: row, kind: segmentField}}, true
	case ast.Number:
		return []segmentInfo{{name: string(val), row: row, kind: segmentIndex}}, true
	case *ast.Array:
		segments := make([]segmentInfo, 0, val.Len())
		for i := 0; i < val.Len(); i++ {
			rawElem := val.Elem(i)
			elemRow := termLine(rawElem, row)
			resolvedElem := resolveTerm(rawElem, localTerms)
			if resolvedElem == nil || resolvedElem.Value == nil {
				return segments, false
			}
			elemRow = termLine(resolvedElem, elemRow)
			switch elemVal := resolvedElem.Value.(type) {
			case ast.String:
				segments = append(segments, segmentInfo{name: string(elemVal), row: elemRow, kind: segmentField})
			case ast.Number:
				segments = append(segments, segmentInfo{name: string(elemVal), row: elemRow, kind: segmentIndex})
			default:
				return segments, false
			}
		}
		return segments, true
	default:
		return nil, false
	}
}

func isStateSegment(seg string) bool {
	return seg == "after" || seg == "before" || seg == "after_unknown"
}

// resolveRefPrefix extracts the schema prefix path or pre-state binding for an intermediate source.
func resolveRefPrefix(ref ast.Ref, varTypes map[string]string, varBindings map[string]intermediateBinding) (intermediateBinding, bool) {
	resType, segments := resolveRefPath(ref, varTypes, varBindings)
	if resType != "" {
		prefix := make([]segmentInfo, len(segments))
		copy(prefix, segments)
		return intermediateBinding{
			resourceType: resType,
			path:         prefix,
			preState:     false,
		}, true
	}

	if len(ref) < 2 || findStateIndex(ref) != -1 {
		return intermediateBinding{}, false
	}

	root := getRootVar(ref)
	if root == "" {
		return intermediateBinding{}, false
	}

	if binding, ok := varBindings[root]; ok && binding.preState {
		return intermediateBinding{
			resourceType: binding.resourceType,
			preState:     true,
		}, true
	}

	if rt, ok := varTypes[root]; ok && rt != "" {
		// When root is "input", only treat input.change as a pre-state binding so
		// plan-level collections like input.resource_changes are not misclassified.
		if root == "input" {
			if seg, ok := ref[1].Value.(ast.String); !ok || string(seg) != "change" {
				return intermediateBinding{}, false
			}
		}
		return intermediateBinding{
			resourceType: rt,
			preState:     true,
		}, true
	}

	return intermediateBinding{}, false
}

func termToSegment(term *ast.Term, fallbackRow int) segmentInfo {
	row := fallbackRow
	if term != nil && term.Location != nil && term.Location.Row > 0 {
		row = term.Location.Row
	}
	if term == nil {
		return segmentInfo{row: row, kind: segmentDynamic}
	}
	switch v := term.Value.(type) {
	case ast.String:
		return segmentInfo{name: string(v), row: row, kind: segmentField}
	case ast.Number:
		return segmentInfo{name: string(v), row: row, kind: segmentIndex}
	default:
		return segmentInfo{row: row, kind: segmentDynamic}
	}
}

// resolveRefPath extracts the full sequence of schema segment names, kinds, and line numbers for a ref.
func resolveRefPath(ref ast.Ref, varTypes map[string]string, varBindings map[string]intermediateBinding) (string, []segmentInfo) {
	if len(ref) == 0 {
		return "", nil
	}
	root := getRootVar(ref)

	// Case 1: Ref rooted at intermediate variable (e.g. def.sse_algorithm, ssec.rule, or pre-state ch.after.foo)
	if binding, ok := varBindings[root]; ok {
		if binding.preState {
			afterIdx := findStateIndex(ref[1:])
			if afterIdx == -1 {
				return "", nil
			}
			segments := make([]segmentInfo, 0, len(ref)-(afterIdx+2))
			for _, term := range ref[afterIdx+2:] {
				segments = append(segments, termToSegment(term, 1))
			}
			return binding.resourceType, segments
		}

		segments := make([]segmentInfo, 0, len(binding.path)+len(ref)-1)
		rootRow := 1
		if ref[0].Location != nil && ref[0].Location.Row > 0 {
			rootRow = ref[0].Location.Row
		}
		for _, p := range binding.path {
			segments = append(segments, segmentInfo{name: p.name, row: rootRow, kind: p.kind})
		}
		for _, term := range ref[1:] {
			segments = append(segments, termToSegment(term, rootRow))
		}
		return binding.resourceType, segments
	}

	// Case 2: Ref rooted at resource variable (e.g. rc.change.after.foo, rc.after.foo, or rc.change.after_unknown.foo)
	resType, ok := varTypes[root]
	if !ok && root == "input" {
		resType = varTypes["input"]
	}
	if resType == "" {
		return "", nil
	}

	afterIdx := findStateIndex(ref)
	if afterIdx == -1 {
		return "", nil
	}

	segments := make([]segmentInfo, 0, len(ref)-afterIdx-1)
	for _, term := range ref[afterIdx+1:] {
		segments = append(segments, termToSegment(term, 1))
	}

	return resType, segments
}

func findStateIndex(ref ast.Ref) int {
	for idx, term := range ref {
		if str, ok := term.Value.(ast.String); ok {
			val := string(str)
			if val == "after" || val == "before" || val == "after_unknown" {
				return idx
			}
		}
	}
	return -1
}

// validatePathAgainstSchema traverses the schema definition for a resource and validates path segments.
func validatePathAgainstSchema(policyPath string, resourceType string, segments []segmentInfo, schemas model.ProviderSchemaMap) *model.SchemaDiagnostic {
	return validateSchemaPath(policyPath, resourceType, segments, schemas, false)
}

// validateRemediationPathAgainstSchema validates a remediation.attribute_path slice against the resource schema,
// ensuring all segments exist and the final segment resolves to an attribute (or map/object/dynamic key) rather than a nested block.
func validateRemediationPathAgainstSchema(policyPath string, resourceType string, segments []segmentInfo, schemas model.ProviderSchemaMap) *model.SchemaDiagnostic {
	return validateSchemaPath(policyPath, resourceType, segments, schemas, true)
}

func validateSchemaPath(policyPath string, resourceType string, segments []segmentInfo, schemas model.ProviderSchemaMap, requireAttributeLeaf bool) *model.SchemaDiagnostic {
	if len(segments) == 0 {
		return nil
	}
	curr, ok := schemas[resourceType]
	if !ok {
		return nil
	}

	for i := 0; i < len(segments); i++ {
		seg := segments[i]
		isFinal := (i == len(segments)-1)

		// Dynamic/index segment at ResourceSchema level (e.g. iterating over rc.change.after directly)
		// cannot be statically resolved to a named attribute.
		if seg.kind != segmentField {
			return nil
		}

		// When validating a remediation target, ensure the final segment is an Attribute
		// (or beneath a map/object/dynamic attribute), not solely a NestedBlock, because
		// hcl_patcher sets the final segment via SetAttributeValue.
		if isFinal && requireAttributeLeaf {
			if _, isAttr := curr.Attributes[seg.name]; isAttr {
				return nil
			}
			if _, isBlock := curr.NestedBlocks[seg.name]; isBlock {
				return &model.SchemaDiagnostic{
					PolicyFile:   policyPath,
					Line:         seg.row,
					ResourceType: resourceType,
					InvalidPath:  seg.name,
					Message:      fmt.Sprintf("Remediation target %q is a nested block, not an attribute on resource %q", seg.name, resourceType),
					Severity:     "ERROR",
				}
			}
			return &model.SchemaDiagnostic{
				PolicyFile:   policyPath,
				Line:         seg.row,
				ResourceType: resourceType,
				InvalidPath:  seg.name,
				Message:      formatUnknownSchemaPathMessage(seg.name, resourceType, attributeKeys(curr.Attributes)),
				Severity:     "ERROR",
			}
		}

		// 1. Does seg exist in NestedBlocks?
		if nb, ok := curr.NestedBlocks[seg.name]; ok {
			curr = nb
			if i+1 < len(segments) {
				next := segments[i+1]
				if nb.NestingMode == "map" {
					// Consume one map-key segment (literal string, variable/wildcard, or some-in iteration).
					i++
					if i == len(segments)-1 && requireAttributeLeaf {
						return &model.SchemaDiagnostic{
							PolicyFile:   policyPath,
							Line:         next.row,
							ResourceType: resourceType,
							InvalidPath:  next.name,
							Message:      fmt.Sprintf("Remediation target %q is a nested block, not an attribute on resource %q", seg.name, resourceType),
							Severity:     "ERROR",
						}
					}
				} else if next.kind == segmentIndex || next.kind == segmentDynamic {
					// Consume one list/set/group block index or some-in iteration step.
					i++
				}
			}
			continue
		}

		// 2. Does seg exist in Attributes?
		if attr, ok := curr.Attributes[seg.name]; ok {
			if isFinal {
				return nil
			}
			return validateAttributePath(policyPath, resourceType, attr, seg, segments[i+1:], requireAttributeLeaf)
		}

		// 3. Neither block nor attribute exists.
		return &model.SchemaDiagnostic{
			PolicyFile:   policyPath,
			Line:         seg.row,
			ResourceType: resourceType,
			InvalidPath:  seg.name,
			Message:      formatUnknownSchemaPathMessage(seg.name, resourceType, attributeAndBlockKeys(curr)),
			Severity:     "ERROR",
		}
	}

	return nil
}

func validateAttributePath(
	policyPath string,
	resourceType string,
	attr model.AttributeDef,
	parentSeg segmentInfo,
	rem []segmentInfo,
	requireAttributeLeaf bool,
) *model.SchemaDiagnostic {
	if len(rem) == 0 {
		return nil
	}

	switch attr.Type {
	case "dynamic":
		return nil

	case "object":
		// Untyped object (e.g., hand-constructed fixture or empty object schema) permits arbitrary key traversal.
		if len(attr.ObjectAttributes) == 0 {
			return nil
		}
		next := rem[0]
		if next.kind == segmentDynamic {
			// Dynamic key lookup on a typed object (e.g. obj[k] or some v in obj) cannot be statically checked.
			return nil
		}
		if next.kind == segmentIndex {
			return &model.SchemaDiagnostic{
				PolicyFile:   policyPath,
				Line:         next.row,
				ResourceType: resourceType,
				InvalidPath:  parentSeg.name,
				Message:      fmt.Sprintf("Attribute %q is an object and cannot be indexed numerically on resource %q — potential silent fail-open bug", parentSeg.name, resourceType),
				Severity:     "ERROR",
			}
		}
		subAttr, ok := attr.ObjectAttributes[next.name]
		if !ok {
			return missingObjectAttrDiag(policyPath, resourceType, parentSeg.name, next, attr.ObjectAttributes)
		}
		if len(rem) == 1 {
			return nil
		}
		return validateAttributePath(policyPath, resourceType, subAttr, next, rem[1:], requireAttributeLeaf)

	case "map":
		// Hand-constructed map attribute without ElementType permits free-form key traversal.
		if attr.ElementType == nil {
			return nil
		}
		// Consume one map-key segment (literal string, variable/wildcard, or some-in iteration).
		if len(rem) == 1 {
			return nil
		}
		return validateAttributePath(policyPath, resourceType, *attr.ElementType, parentSeg, rem[1:], requireAttributeLeaf)

	case "list":
		next := rem[0]
		if next.kind == segmentIndex || next.kind == segmentDynamic {
			// Consume one list/set/tuple index or some-in iteration step.
			if len(rem) == 1 {
				return nil
			}
			if attr.ElementType == nil {
				return &model.SchemaDiagnostic{
					PolicyFile:   policyPath,
					Line:         parentSeg.row,
					ResourceType: resourceType,
					InvalidPath:  parentSeg.name,
					Message:      fmt.Sprintf("Attribute %q is not a nested block on resource %q — potential silent fail-open bug", parentSeg.name, resourceType),
					Severity:     "ERROR",
				}
			}
			return validateAttributePath(policyPath, resourceType, *attr.ElementType, parentSeg, rem[1:], requireAttributeLeaf)
		}
		// Accessing a named field directly on a list without indexing or iterating (e.g. rules.from_port).
		return &model.SchemaDiagnostic{
			PolicyFile:   policyPath,
			Line:         parentSeg.row,
			ResourceType: resourceType,
			InvalidPath:  parentSeg.name,
			Message:      fmt.Sprintf("Attribute %q is a list and requires indexing or iteration before accessing %q on resource %q — potential silent fail-open bug", parentSeg.name, next.name, resourceType),
			Severity:     "ERROR",
		}

	default:
		return &model.SchemaDiagnostic{
			PolicyFile:   policyPath,
			Line:         parentSeg.row,
			ResourceType: resourceType,
			InvalidPath:  parentSeg.name,
			Message:      fmt.Sprintf("Attribute %q is not a nested block on resource %q — potential silent fail-open bug", parentSeg.name, resourceType),
			Severity:     "ERROR",
		}
	}
}

func missingObjectAttrDiag(policyPath string, resourceType string, parentName string, seg segmentInfo, objectAttrs map[string]model.AttributeDef) *model.SchemaDiagnostic {
	baseMsg := fmt.Sprintf("Attribute %q does not exist in object attribute %q on resource %q — potential silent fail-open bug", seg.name, parentName, resourceType)
	return &model.SchemaDiagnostic{
		PolicyFile:   policyPath,
		Line:         seg.row,
		ResourceType: resourceType,
		InvalidPath:  seg.name,
		Message:      appendSuggestion(baseMsg, closestSchemaMatch(seg.name, attributeKeys(objectAttrs))),
		Severity:     "ERROR",
	}
}

func sortDiagnostics(diags []model.SchemaDiagnostic) {
	slices.SortFunc(diags, func(a, b model.SchemaDiagnostic) int {
		return cmp.Or(
			cmp.Compare(a.PolicyFile, b.PolicyFile),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.ResourceType, b.ResourceType),
			cmp.Compare(a.InvalidPath, b.InvalidPath),
		)
	})
}

func deduplicateDiagnostics(diags []model.SchemaDiagnostic) []model.SchemaDiagnostic {
	seen := make(map[string]bool)
	result := make([]model.SchemaDiagnostic, 0, len(diags))
	for _, d := range diags {
		key := fmt.Sprintf("%s:%d:%s:%s:%s", d.PolicyFile, d.Line, d.ResourceType, d.InvalidPath, d.Message)
		if !seen[key] {
			seen[key] = true
			result = append(result, d)
		}
	}
	return result
}

// validateExternalDataRefs validates static data.* references and import data.* aliases
// against the loaded external OPA data tree while skipping loaded Rego package namespaces
// and dynamic lookup segments.
func validateExternalDataRefs(orderedModules []parsedModule, data map[string]any) []model.SchemaDiagnostic {
	loadedPkgs := make(map[string]bool, len(orderedModules))
	loadedPkgAncestors := make(map[string]bool, len(orderedModules))
	for _, pm := range orderedModules {
		if pm.mod == nil || pm.mod.Package == nil || len(pm.mod.Package.Path) < 2 {
			continue
		}
		pkgSegs := extractRefStringSegments(pm.mod.Package.Path[1:])
		if len(pkgSegs) == 0 {
			continue
		}
		fullPkg := strings.Join(pkgSegs, ".")
		loadedPkgs[fullPkg] = true
		for i := 1; i <= len(pkgSegs); i++ {
			loadedPkgAncestors[strings.Join(pkgSegs[:i], ".")] = true
		}
	}

	isLoadedPkgPath := func(segments []segmentInfo) bool {
		if len(segments) == 0 {
			return false
		}
		var b strings.Builder
		for i, seg := range segments {
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(seg.name)
			if loadedPkgs[b.String()] {
				return true
			}
		}
		return loadedPkgAncestors[b.String()]
	}

	var diags []model.SchemaDiagnostic

	for _, pm := range orderedModules {
		if pm.mod == nil {
			continue
		}

		// Collect import data.* aliases and validate imported data.* paths.
		importAliases := make(map[string][]string)
		for _, imp := range pm.mod.Imports {
			if imp == nil || imp.Path == nil {
				continue
			}
			impFallbackRow := 1
			if imp.Location != nil && imp.Location.Row > 0 {
				impFallbackRow = imp.Location.Row
			}
			ast.WalkRefs(imp.Path, func(ref ast.Ref) bool {
				if len(ref) < 2 || getRootVar(ref) != "data" {
					return false
				}
				segs := extractLeadingStaticSegments(ref[1:], termLine(ref[0], impFallbackRow))
				if len(segs) == 0 {
					return false
				}
				if !isLoadedPkgPath(segs) {
					if d := validateDataSegments(pm.path, segs, data); d != nil {
						diags = append(diags, *d)
					}
				}
				return false
			})

			impRef, ok := imp.Path.Value.(ast.Ref)
			if !ok || len(impRef) < 2 || getRootVar(impRef) != "data" {
				continue
			}
			impSegs := extractRefStringSegments(impRef[1:])
			if len(impSegs) == 0 {
				continue
			}
			alias := string(imp.Alias)
			if alias == "" {
				alias = impSegs[len(impSegs)-1]
			}
			importAliases[alias] = impSegs
		}

		// Walk all rules to validate direct data.* references and import data.* alias references.
		for _, r := range pm.mod.Rules {
			if r == nil {
				continue
			}
			shadowed := make(map[string]bool)
			if r.Head != nil {
				for _, arg := range r.Head.Args {
					if arg != nil {
						if v, ok := arg.Value.(ast.Var); ok && !v.IsWildcard() {
							shadowed[string(v)] = true
						}
					}
				}
			}

			validateRef := func(ref ast.Ref, scope map[string]bool) {
				if len(ref) < 2 {
					return
				}
				root := getRootVar(ref)
				if root == "" {
					return
				}
				rootRow := termLine(ref[0], 1)

				var segments []segmentInfo
				if root == "data" {
					segments = extractLeadingStaticSegments(ref[1:], rootRow)
				} else if !scope[root] {
					if prefix, ok := importAliases[root]; ok {
						trailing := extractLeadingStaticSegments(ref[1:], rootRow)
						segments = make([]segmentInfo, 0, len(prefix)+len(trailing))
						for _, p := range prefix {
							segments = append(segments, segmentInfo{name: p, row: rootRow})
						}
						segments = append(segments, trailing...)
					}
				}

				if len(segments) == 0 || isLoadedPkgPath(segments) {
					return
				}
				if d := validateDataSegments(pm.path, segments, data); d != nil {
					diags = append(diags, *d)
				}
			}

			collectShadowedDataAliases(r.Body, shadowed)
			walkDataRefsInBody(r.Body, shadowed, validateRef)
			if r.Head != nil {
				walkDataRefsInTerm(r.Head.Key, shadowed, validateRef)
				walkDataRefsInTerm(r.Head.Value, shadowed, validateRef)
			}
		}
	}

	return diags
}

func collectShadowedDataAliases(body ast.Body, shadowed map[string]bool) {
	for _, expr := range body {
		if expr == nil {
			continue
		}
		switch t := expr.Terms.(type) {
		case *ast.SomeDecl:
			for _, sym := range t.Symbols {
				if sym == nil || sym.Value == nil {
					continue
				}
				switch sv := sym.Value.(type) {
				case ast.Var:
					if !sv.IsWildcard() {
						shadowed[string(sv)] = true
					}
				case ast.Call:
					if len(sv) >= 3 {
						fn := sv[0].String()
						if fn == "internal.member_2" {
							if v, ok := sv[1].Value.(ast.Var); ok && !v.IsWildcard() {
								shadowed[string(v)] = true
							}
						} else if fn == "internal.member_3" && len(sv) >= 4 {
							if k, ok := sv[1].Value.(ast.Var); ok && !k.IsWildcard() {
								shadowed[string(k)] = true
							}
							if v, ok := sv[2].Value.(ast.Var); ok && !v.IsWildcard() {
								shadowed[string(v)] = true
							}
						}
					}
				}
			}
		case []*ast.Term:
			if len(t) == 3 && expr.Operator().String() == "assign" && t[1] != nil {
				if v, ok := t[1].Value.(ast.Var); ok && !v.IsWildcard() {
					shadowed[string(v)] = true
				}
			}
		}
	}
}

func walkDataRefsInBody(body ast.Body, shadowed map[string]bool, visit func(ast.Ref, map[string]bool)) {
	for _, expr := range body {
		if expr == nil {
			continue
		}
		switch t := expr.Terms.(type) {
		case *ast.Term:
			walkDataRefsInTerm(t, shadowed, visit)
		case []*ast.Term:
			for _, term := range t {
				walkDataRefsInTerm(term, shadowed, visit)
			}
		case *ast.SomeDecl:
			for _, sym := range t.Symbols {
				walkDataRefsInTerm(sym, shadowed, visit)
			}
		case *ast.Every:
			if t == nil {
				continue
			}
			walkDataRefsInTerm(t.Domain, shadowed, visit)
			child := maps.Clone(shadowed)
			if t.Key != nil {
				if kv, ok := t.Key.Value.(ast.Var); ok && !kv.IsWildcard() {
					child[string(kv)] = true
				}
			}
			if t.Value != nil {
				if vv, ok := t.Value.Value.(ast.Var); ok && !vv.IsWildcard() {
					child[string(vv)] = true
				}
			}
			collectShadowedDataAliases(t.Body, child)
			walkDataRefsInBody(t.Body, child, visit)
		}
		for _, w := range expr.With {
			if w != nil {
				walkDataRefsInTerm(w.Target, shadowed, visit)
				walkDataRefsInTerm(w.Value, shadowed, visit)
			}
		}
	}
}

func walkDataRefsInTerm(term *ast.Term, shadowed map[string]bool, visit func(ast.Ref, map[string]bool)) {
	if term == nil || term.Value == nil {
		return
	}
	switch val := term.Value.(type) {
	case ast.Ref:
		visit(val, shadowed)
		for _, elem := range val {
			walkDataRefsInTerm(elem, shadowed, visit)
		}
	case ast.Object:
		val.Foreach(func(k, v *ast.Term) {
			walkDataRefsInTerm(k, shadowed, visit)
			walkDataRefsInTerm(v, shadowed, visit)
		})
	case *ast.Array:
		for i := 0; i < val.Len(); i++ {
			walkDataRefsInTerm(val.Elem(i), shadowed, visit)
		}
	case ast.Set:
		for _, elem := range val.Slice() {
			walkDataRefsInTerm(elem, shadowed, visit)
		}
	case ast.Call:
		for _, elem := range val {
			walkDataRefsInTerm(elem, shadowed, visit)
		}
	case *ast.ArrayComprehension:
		child := maps.Clone(shadowed)
		collectShadowedDataAliases(val.Body, child)
		walkDataRefsInBody(val.Body, child, visit)
		walkDataRefsInTerm(val.Term, child, visit)
	case *ast.SetComprehension:
		child := maps.Clone(shadowed)
		collectShadowedDataAliases(val.Body, child)
		walkDataRefsInBody(val.Body, child, visit)
		walkDataRefsInTerm(val.Term, child, visit)
	case *ast.ObjectComprehension:
		child := maps.Clone(shadowed)
		collectShadowedDataAliases(val.Body, child)
		walkDataRefsInBody(val.Body, child, visit)
		walkDataRefsInTerm(val.Key, child, visit)
		walkDataRefsInTerm(val.Value, child, visit)
	case *ast.TemplateString:
		for _, part := range val.Parts {
			switch p := part.(type) {
			case *ast.Expr:
				walkDataRefsInBody(ast.Body{p}, shadowed, visit)
			case *ast.Term:
				walkDataRefsInTerm(p, shadowed, visit)
			}
		}
	}
}

// extractLeadingStaticSegments extracts consecutive leading ast.String segments from ref terms,
// stopping at the first dynamic or non-string segment.
func extractLeadingStaticSegments(terms []*ast.Term, fallbackRow int) []segmentInfo {
	segs := make([]segmentInfo, 0, len(terms))
	for _, t := range terms {
		if t == nil {
			break
		}
		str, ok := t.Value.(ast.String)
		if !ok {
			break
		}
		segs = append(segs, segmentInfo{
			name: string(str),
			row:  termLine(t, fallbackRow),
		})
	}
	return segs
}

func validateDataSegments(policyPath string, segments []segmentInfo, data map[string]any) *model.SchemaDiagnostic {
	var curr any = data
	pathParts := make([]string, 0, len(segments))

	for _, seg := range segments {
		parentPath := strings.Join(pathParts, ".")
		pathParts = append(pathParts, seg.name)
		fullPath := strings.Join(pathParts, ".")

		currMap, ok := curr.(map[string]any)
		if !ok {
			return &model.SchemaDiagnostic{
				PolicyFile:   policyPath,
				Line:         seg.row,
				ResourceType: "data",
				InvalidPath:  fullPath,
				Message:      fmt.Sprintf("External data path \"data.%s\" traverses non-object value at \"data.%s\" — potential silent fail-open bug", fullPath, parentPath),
				Severity:     "ERROR",
			}
		}

		next, exists := currMap[seg.name]
		if !exists {
			msg := fmt.Sprintf("External data key %q does not exist at \"data.%s\"", seg.name, fullPath)
			if suggestion := closestDataKey(seg.name, currMap); suggestion != "" {
				msg = fmt.Sprintf("%s (did you mean %q?)", msg, suggestion)
			}
			msg += " — potential silent fail-open bug"
			return &model.SchemaDiagnostic{
				PolicyFile:   policyPath,
				Line:         seg.row,
				ResourceType: "data",
				InvalidPath:  fullPath,
				Message:      msg,
				Severity:     "ERROR",
			}
		}
		curr = next
	}

	return nil
}

func closestDataKey(target string, m map[string]any) string {
	if len(m) == 0 || target == "" {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	targetLower := strings.ToLower(target)
	targetLen := utf8.RuneCountInString(targetLower)
	maxDist := min(3, max(2, targetLen/3))
	if targetLen <= 2 {
		maxDist = 1
	}

	bestKey := ""
	bestDist := maxDist + 1
	for _, k := range keys {
		candLower := strings.ToLower(k)
		candLen := utf8.RuneCountInString(candLower)
		d := dataKeyEditDistance(targetLower, candLower)
		if d < bestDist && d < max(targetLen, candLen) {
			bestDist = d
			bestKey = k
		}
	}
	return bestKey
}

// dataKeyEditDistance computes rune-based Levenshtein distance for external data typo suggestions.
// Named uniquely so this PR stays standalone without colliding with PR #84's suggest.go.
func dataKeyEditDistance(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}

	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			curr[j] = min(
				prev[j]+1,
				curr[j-1]+1,
				prev[j-1]+cost,
			)
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}

type fixtureSnapshot struct {
	displayPath string
	snapshot    *model.PlanSnapshot
}

// VerifyPoliciesWithFixtures performs static AST and provider schema analysis on one or more Rego policies,
// and additionally evaluates optional pass-fixture plans (expecting 0 violations) and fail-fixture plans
// (expecting >= 1 violation).
func (v *Verifier) VerifyPoliciesWithFixtures(
	ctx context.Context,
	policyPaths []string,
	schemas model.ProviderSchemaMap,
	passFixturePaths []string,
	failFixturePaths []string,
) (*model.VerificationResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(policyPaths) == 0 {
		return nil, fmt.Errorf("at least one policy path must be provided")
	}

	policies, err := readPolicyFiles(ctx, policyPaths)
	if err != nil {
		return nil, err
	}

	return v.VerifyPoliciesContentsWithFixtures(ctx, policies, schemas, passFixturePaths, failFixturePaths)
}

// VerifyPoliciesContentsWithFixtures performs static AST and provider schema analysis on one or more in-memory Rego policies,
// and additionally evaluates optional pass-fixture plans (expecting 0 violations) and fail-fixture plans
// (expecting >= 1 violation).
func (v *Verifier) VerifyPoliciesContentsWithFixtures(
	ctx context.Context,
	policies []model.PolicyContent,
	schemas model.ProviderSchemaMap,
	passFixturePaths []string,
	failFixturePaths []string,
) (*model.VerificationResult, error) {
	res, err := v.VerifyPoliciesContents(ctx, policies, schemas)
	if err != nil {
		return nil, err
	}

	cleanedPass := cleanNonEmptyStrings(passFixturePaths)
	cleanedFail := cleanNonEmptyStrings(failFixturePaths)
	if len(cleanedPass) == 0 && len(cleanedFail) == 0 {
		return res, nil
	}

	passSnaps, err := loadFixtureSnapshots(ctx, cleanedPass)
	if err != nil {
		return nil, err
	}
	failSnaps, err := loadFixtureSnapshots(ctx, cleanedFail)
	if err != nil {
		return nil, err
	}

	// If the policy failed Rego syntax parsing, AST compilation, or lacks a deny/violation/warn entrypoint,
	// return the static diagnostics directly rather than failing with a runtime evaluator compilation error.
	if !canEvaluatePolicy(res) {
		return res, nil
	}

	ev := engine.NewEvaluator(engine.WithData(v.data))
	policyFileLabel := policies[0].Path
	if policyFileLabel == "" {
		policyFileLabel = "policy_0.rego"
	}
	var fixtureDiags []model.SchemaDiagnostic

	for _, fs := range passSnaps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		evalRes, err := ev.EvaluatePlanContents(ctx, policies, fs.snapshot)
		if err != nil {
			return nil, fmt.Errorf("evaluating pass fixture %q: %w", fs.displayPath, err)
		}
		totalFindings := len(evalRes.Violations) + len(evalRes.Warnings)
		if totalFindings > 0 {
			ruleSet := make(map[string]bool)
			var ruleIDs []string
			for _, viol := range evalRes.Violations {
				id := strings.TrimSpace(viol.RuleID)
				if id == "" {
					id = "unknown"
				}
				if !ruleSet[id] {
					ruleSet[id] = true
					ruleIDs = append(ruleIDs, id)
				}
			}
			for _, warn := range evalRes.Warnings {
				id := strings.TrimSpace(warn.RuleID)
				if id == "" {
					id = "unknown"
				}
				if !ruleSet[id] {
					ruleSet[id] = true
					ruleIDs = append(ruleIDs, id)
				}
			}
			slices.Sort(ruleIDs)
			var msg string
			switch {
			case len(evalRes.Warnings) == 0:
				msg = fmt.Sprintf("Pass fixture %q failed: expected 0 violations, got %d (%s)", fs.displayPath, len(evalRes.Violations), strings.Join(ruleIDs, ", "))
			case len(evalRes.Violations) == 0:
				msg = fmt.Sprintf("Pass fixture %q failed: expected 0 warnings, got %d (%s)", fs.displayPath, len(evalRes.Warnings), strings.Join(ruleIDs, ", "))
			default:
				msg = fmt.Sprintf("Pass fixture %q failed: expected 0 violations/warnings, got %d violations and %d warnings (%s)", fs.displayPath, len(evalRes.Violations), len(evalRes.Warnings), strings.Join(ruleIDs, ", "))
			}
			fixtureDiags = append(fixtureDiags, model.SchemaDiagnostic{
				PolicyFile:   policyFileLabel,
				Line:         1,
				ResourceType: "fixture:pass",
				InvalidPath:  fs.displayPath,
				Message:      msg,
				Severity:     "ERROR",
			})
		}
	}

	for _, fs := range failSnaps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		evalRes, err := ev.EvaluatePlanContents(ctx, policies, fs.snapshot)
		if err != nil {
			return nil, fmt.Errorf("evaluating fail fixture %q: %w", fs.displayPath, err)
		}
		if len(evalRes.Violations) == 0 && len(evalRes.Warnings) == 0 {
			fixtureDiags = append(fixtureDiags, model.SchemaDiagnostic{
				PolicyFile:   policyFileLabel,
				Line:         1,
				ResourceType: "fixture:fail",
				InvalidPath:  fs.displayPath,
				Message:      fmt.Sprintf("Fail fixture %q passed unexpectedly: expected at least 1 violation, got 0 — potential silent fail-open bug", fs.displayPath),
				Severity:     "ERROR",
			})
		}
	}

	if len(fixtureDiags) > 0 {
		res.Diagnostics = append(res.Diagnostics, fixtureDiags...)
		res.Diagnostics = deduplicateDiagnostics(res.Diagnostics)
		sortDiagnostics(res.Diagnostics)
		res.Valid = false
	}

	return res, nil
}

func cleanNonEmptyStrings(items []string) []string {
	var out []string
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func canEvaluatePolicy(res *model.VerificationResult) bool {
	if res == nil || strings.TrimSpace(res.PackageName) == "" {
		return false
	}
	for _, d := range res.Diagnostics {
		if d.ResourceType == "" {
			return false
		}
	}
	return true
}

func loadFixtureSnapshots(ctx context.Context, paths []string) ([]fixtureSnapshot, error) {
	p := parser.NewParser()
	var results []fixtureSnapshot

	for _, rawPath := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lfi, err := os.Lstat(rawPath)
		if err != nil {
			return nil, fmt.Errorf("stat fixture path %q: %w", rawPath, err)
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("fixture path %q is a symlink", rawPath)
		}

		if !lfi.IsDir() {
			base := filepath.Base(rawPath)
			repoName := strings.TrimSuffix(base, filepath.Ext(base))
			snap, err := p.ParsePlanFile(ctx, rawPath, repoName)
			if err != nil {
				return nil, fmt.Errorf("parsing fixture plan %q: %w", rawPath, err)
			}
			results = append(results, fixtureSnapshot{
				displayPath: filepath.ToSlash(rawPath),
				snapshot:    snap,
			})
			continue
		}

		var jsonFiles []string
		err = filepath.WalkDir(rawPath, func(walkPath string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if !d.IsDir() && strings.EqualFold(filepath.Ext(walkPath), ".json") {
				jsonFiles = append(jsonFiles, walkPath)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walking fixture directory %q: %w", rawPath, err)
		}
		if len(jsonFiles) == 0 {
			return nil, fmt.Errorf("fixture directory %q contains no .json plan files", rawPath)
		}
		slices.Sort(jsonFiles)

		for _, jf := range jsonFiles {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			base := filepath.Base(jf)
			repoName := strings.TrimSuffix(base, filepath.Ext(base))
			snap, err := p.ParsePlanFile(ctx, jf, repoName)
			if err != nil {
				return nil, fmt.Errorf("parsing fixture plan %q: %w", jf, err)
			}
			results = append(results, fixtureSnapshot{
				displayPath: filepath.ToSlash(jf),
				snapshot:    snap,
			})
		}
	}

	return results, nil
}
