package engine

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/policy"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	"golang.org/x/sync/singleflight"
)

const maxCacheEntries = 64

type preparedEntrypoint struct {
	pkg        string
	entrypoint string
	query      rego.PreparedEvalQuery
}

type rawPolicyFile struct {
	path    string
	content string
}

// Evaluator implements in-memory Rego policy evaluation against PlanSnapshot models.
type Evaluator struct {
	mu             sync.RWMutex
	compileGroup   singleflight.Group
	maxEntries     int
	cache          map[string][]preparedEntrypoint
	order          []string
	failOnSeverity string
	failOnWarn     bool
	exceptions     *policy.ExceptionSet
	ruleFilter     *policy.RuleFilter
	data           map[string]any
	dataDigest     string
	dataErr        error
	nowFn          func() time.Time
	compileHook    func()
}

// Option configures Evaluator instances.
type Option func(*Evaluator)

// WithFailOnSeverity configures the minimum violation severity that sets EvalResult.Passed = false.
// Empty string defaults to "LOW". Invalid values surface an error on EvaluatePlan / EvaluatePlanContents.
func WithFailOnSeverity(threshold string) Option {
	return func(e *Evaluator) {
		e.failOnSeverity = threshold
	}
}

// WithFailOnWarn configures whether unwaived warnings from Rego `warn` rules set EvalResult.Passed = false.
func WithFailOnWarn(failOnWarn bool) Option {
	return func(e *Evaluator) {
		e.failOnWarn = failOnWarn
	}
}

// WithExceptions configures scoped policy waivers applied during plan evaluation.
func WithExceptions(exceptions *policy.ExceptionSet) Option {
	return func(e *Evaluator) {
		e.exceptions = exceptions
	}
}

// WithRuleFilter configures include/exclude rule_id glob filtering applied after OPA query evaluation
// and before policy governance without altering the compiled query cache key.
func WithRuleFilter(filter *policy.RuleFilter) Option {
	return func(e *Evaluator) {
		e.ruleFilter = filter
	}
}

// WithNowFunc overrides the UTC clock used for waiver expiration checks (defaults to time.Now).
func WithNowFunc(nowFn func() time.Time) Option {
	return func(e *Evaluator) {
		if nowFn != nil {
			e.nowFn = nowFn
		}
	}
}

// WithData configures an external data document tree injected into OPA's in-memory store (data.*).
// The provided map is deep-cloned so subsequent caller mutations cannot affect evaluation or caching.
func WithData(data map[string]any) Option {
	return func(e *Evaluator) {
		e.applyDataLocked(data)
	}
}

// SetData updates the external OPA data document tree on an existing Evaluator instance.
// Queries prepared with previous data payloads remain isolated via the data digest in the cache key.
func (e *Evaluator) SetData(data map[string]any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.applyDataLocked(data)
}

func (e *Evaluator) applyDataLocked(data map[string]any) {
	if len(data) == 0 {
		e.data = nil
		e.dataDigest = ""
		e.dataErr = nil
		return
	}
	cloned := deepCloneMap(data)
	digest, err := canonicalDataDigest(cloned)
	if err != nil {
		e.data = nil
		e.dataDigest = ""
		e.dataErr = err
		return
	}
	e.data = cloned
	e.dataDigest = digest
	e.dataErr = nil
}

func (e *Evaluator) snapshotData() (map[string]any, string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.data, e.dataDigest, e.dataErr
}

func canonicalDataDigest(data map[string]any) (string, error) {
	if len(data) == 0 {
		return "", nil
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return "", fmt.Errorf("marshaling external data for cache key: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func deepCloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = deepCloneValue(v)
	}
	return out
}

func deepCloneValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return deepCloneMap(val)
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = deepCloneValue(elem)
		}
		return out
	default:
		return val
	}
}

// NewEvaluator creates a new PolicyEvaluator instance with optional governance settings.
func NewEvaluator(opts ...Option) *Evaluator {
	e := &Evaluator{
		cache:      make(map[string][]preparedEntrypoint),
		maxEntries: maxCacheEntries,
		nowFn:      time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	if e.nowFn == nil {
		e.nowFn = time.Now
	}
	return e
}

// SetMaxCacheEntries sets the maximum number of cached query plans.
// If n <= 0, the default maxCacheEntries (64) is used.
func (e *Evaluator) SetMaxCacheEntries(n int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if n <= 0 {
		e.maxEntries = maxCacheEntries
	} else {
		e.maxEntries = n
	}
	for len(e.order) > e.maxEntries {
		oldest := e.order[0]
		e.order = e.order[1:]
		delete(e.cache, oldest)
	}
}

// CacheLen returns the current number of cached query plans.
func (e *Evaluator) CacheLen() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.cache)
}

// promoteKey moves key to the end of e.order (most recently used).
// Caller MUST hold e.mu.Lock().
func (e *Evaluator) promoteKey(key string) {
	if len(e.order) > 0 && e.order[len(e.order)-1] == key {
		return
	}
	for i, k := range e.order {
		if k == key {
			e.order = append(e.order[:i], e.order[i+1:]...)
			break
		}
	}
	e.order = append(e.order, key)
}

var _ model.PolicyEvaluator = (*Evaluator)(nil)
var _ model.ContentPolicyEvaluator = (*Evaluator)(nil)

// EvaluatePlan evaluates the provided policy files against a PlanSnapshot.
func (e *Evaluator) EvaluatePlan(ctx context.Context, policyPaths []string, snapshot *model.PlanSnapshot) (*model.EvalResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if snapshot == nil {
		return nil, fmt.Errorf("plan snapshot cannot be nil")
	}
	if len(policyPaths) == 0 {
		return nil, fmt.Errorf("at least one policy path must be provided")
	}
	if strings.TrimSpace(e.failOnSeverity) != "" {
		if _, err := policy.ParseSeverityThreshold(e.failOnSeverity); err != nil {
			return nil, err
		}
	}

	policies := make([]model.PolicyContent, 0, len(policyPaths))
	for _, p := range policyPaths {
		if err := ctx.Err(); err != nil {
			return nil, err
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

	return e.EvaluatePlanContents(ctx, policies, snapshot)
}

// EvaluatePlanContents evaluates in-memory Rego policy contents against a PlanSnapshot.
func (e *Evaluator) EvaluatePlanContents(ctx context.Context, policies []model.PolicyContent, snapshot *model.PlanSnapshot) (*model.EvalResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if snapshot == nil {
		return nil, fmt.Errorf("plan snapshot cannot be nil")
	}
	if len(policies) == 0 {
		return nil, fmt.Errorf("at least one policy must be provided")
	}
	if strings.TrimSpace(e.failOnSeverity) != "" {
		if _, err := policy.ParseSeverityThreshold(e.failOnSeverity); err != nil {
			return nil, err
		}
	}

	// 1. Dual-envelope input map construction (supporting rc.change.{before,after,after_unknown} and rc.{before,after,after_unknown})
	rcList := make([]any, 0, len(snapshot.ResourceChanges))
	for _, rc := range snapshot.ResourceChanges {
		rcMap := map[string]any{
			"address":        rc.Address,
			"module_address": rc.ModuleAddress,
			"type":           rc.Type,
			"name":           rc.Name,
			"provider_name":  rc.ProviderName,
			"actions":        rc.Actions,
			"before":         rc.Before,
			"after":          rc.After,
			"after_unknown":  rc.AfterUnknown,
			"change": map[string]any{
				"actions":       rc.Actions,
				"before":        rc.Before,
				"after":         rc.After,
				"after_unknown": rc.AfterUnknown,
			},
		}
		rcList = append(rcList, rcMap)
	}
	input := map[string]any{
		"resource_changes":  rcList,
		"terraform_version": snapshot.TerraformVer,
		"repo_name":         snapshot.RepoName,
		"snapshot_id":       snapshot.SnapshotID,
	}

	// 2. Load or retrieve cached pre-compiled Rego queries per detected package and entrypoint
	preparedQueries, err := e.getOrPrepareQueries(ctx, policies)
	if err != nil {
		return nil, err
	}

	violations := make([]model.PolicyViolation, 0)
	var warnings []model.PolicyViolation

	if len(preparedQueries) > 0 {
		parsedInput, err := ast.InterfaceToValue(input)
		if err != nil {
			return nil, fmt.Errorf("convert plan input to OPA value: %w", err)
		}

		// 3. Query execution per prepared entrypoint using pre-converted EvalParsedInput
		for _, pe := range preparedQueries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			rs, err := pe.query.Eval(ctx, rego.EvalParsedInput(parsedInput))
			if err != nil {
				return nil, fmt.Errorf("evaluate query for %s.%s: %w", pe.pkg, pe.entrypoint, err)
			}

			isWarn := pe.entrypoint == "warn"
			for _, res := range rs {
				for _, expr := range res.Expressions {
					if expr.Value == nil {
						continue
					}
					if slice, ok := expr.Value.([]any); ok {
						for _, item := range slice {
							v, ok := unmarshalViolation(item)
							if ok {
								if isWarn {
									if strings.TrimSpace(v.Severity) == "" {
										v.Severity = "WARNING"
									}
									warnings = append(warnings, v)
								} else {
									violations = append(violations, v)
								}
							}
						}
					} else if itemMap, ok := expr.Value.(map[string]any); ok {
						v, ok := unmarshalViolation(itemMap)
						if ok {
							if isWarn {
								if strings.TrimSpace(v.Severity) == "" {
									v.Severity = "WARNING"
								}
								warnings = append(warnings, v)
							} else {
								violations = append(violations, v)
							}
						}
					}
				}
			}
		}
	}

	if e.ruleFilter != nil {
		violations = e.ruleFilter.FilterViolations(violations)
		warnings = e.ruleFilter.FilterViolations(warnings)
	}

	// 4. Deterministic sort: ResourceAddress ASC, RuleID ASC
	slices.SortFunc(violations, func(a, b model.PolicyViolation) int {
		return cmp.Or(
			cmp.Compare(a.ResourceAddress, b.ResourceAddress),
			cmp.Compare(a.RuleID, b.RuleID),
		)
	})
	if len(warnings) > 0 {
		slices.SortFunc(warnings, func(a, b model.PolicyViolation) int {
			return cmp.Or(
				cmp.Compare(a.ResourceAddress, b.ResourceAddress),
				cmp.Compare(a.RuleID, b.RuleID),
				cmp.Compare(a.Message, b.Message),
			)
		})
	}

	nowFn := e.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	rawRes := &model.EvalResult{
		SnapshotID:     snapshot.SnapshotID,
		RepoName:       snapshot.RepoName,
		TotalResources: len(snapshot.ResourceChanges),
		Passed:         len(violations) == 0 && (!e.failOnWarn || len(warnings) == 0),
		Violations:     violations,
		Warnings:       warnings,
	}
	return policy.ApplyEvalGovernanceWithOptions(rawRes, e.failOnSeverity, e.failOnWarn, e.exceptions, nowFn().UTC())
}

func (e *Evaluator) lookupCache(cacheKey string) ([]preparedEntrypoint, bool) {
	e.mu.RLock()
	if e.cache != nil {
		if cached, ok := e.cache[cacheKey]; ok {
			isMRU := len(e.order) > 0 && e.order[len(e.order)-1] == cacheKey
			e.mu.RUnlock()
			if !isMRU {
				e.mu.Lock()
				if _, stillCached := e.cache[cacheKey]; stillCached {
					e.promoteKey(cacheKey)
				}
				e.mu.Unlock()
			}
			return cached, true
		}
	}
	e.mu.RUnlock()
	return nil, false
}

func (e *Evaluator) getOrPrepareQueries(ctx context.Context, policies []model.PolicyContent) ([]preparedEntrypoint, error) {
	extData, dataDigest, dataErr := e.snapshotData()
	if dataErr != nil {
		return nil, dataErr
	}

	hasher := sha256.New()

	for i, p := range policies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := p.Path
		if name == "" {
			name = fmt.Sprintf("policy_%d.rego", i)
		}
		fmt.Fprintf(hasher, "%d:%s:%d:", len(name), name, len(p.Content))
		hasher.Write(p.Content)
	}
	fmt.Fprintf(hasher, "|data:%d:%s", len(dataDigest), dataDigest)

	cacheKey := hex.EncodeToString(hasher.Sum(nil))

	if cached, ok := e.lookupCache(cacheKey); ok {
		return cached, nil
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	compileCtx := context.WithoutCancel(ctx)
	ch := e.compileGroup.DoChan(cacheKey, func() (any, error) {
		if cached, ok := e.lookupCache(cacheKey); ok {
			return cached, nil
		}

		prepared, err := e.compilePolicies(compileCtx, policies, extData)
		if err != nil {
			return nil, err
		}

		e.mu.Lock()
		if e.cache == nil {
			e.cache = make(map[string][]preparedEntrypoint)
		}
		limit := e.maxEntries
		if limit <= 0 {
			limit = maxCacheEntries
		}

		if _, exists := e.cache[cacheKey]; exists {
			e.promoteKey(cacheKey)
			e.cache[cacheKey] = prepared
		} else {
			for len(e.order) >= limit {
				oldest := e.order[0]
				e.order = e.order[1:]
				delete(e.cache, oldest)
			}
			e.cache[cacheKey] = prepared
			e.order = append(e.order, cacheKey)
		}
		e.mu.Unlock()

		return prepared, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]preparedEntrypoint), nil
	}
}

func (e *Evaluator) compilePolicies(ctx context.Context, policies []model.PolicyContent, extData map[string]any) ([]preparedEntrypoint, error) {
	if e.compileHook != nil {
		e.compileHook()
	}

	rawFiles := make([]rawPolicyFile, 0, len(policies))
	for i, p := range policies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := p.Path
		if name == "" {
			name = fmt.Sprintf("policy_%d.rego", i)
		}
		rawFiles = append(rawFiles, rawPolicyFile{
			path:    name,
			content: string(p.Content),
		})
	}

	packages := make(map[string]map[string]bool) // pkgName -> set of entrypoint rule heads ("deny", "violation", "warn")
	parsedModules := make(map[string]*ast.Module, len(rawFiles))
	for _, rf := range rawFiles {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		mod, err := ast.ParseModuleWithOpts(rf.path, rf.content, ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			return nil, fmt.Errorf("parse policy file %s: %w", rf.path, err)
		}
		parsedModules[rf.path] = mod

		pkgName := ""
		if mod.Package != nil && mod.Package.Path != nil {
			pkgName = strings.TrimPrefix(mod.Package.Path.String(), "data.")
		}
		if pkgName != "" {
			if _, ok := packages[pkgName]; !ok {
				packages[pkgName] = make(map[string]bool)
			}
			for _, r := range mod.Rules {
				ruleHead := r.Head.Name.String()
				if ruleHead == "deny" || ruleHead == "violation" || ruleHead == "warn" {
					packages[pkgName][ruleHead] = true
				}
			}
		}
	}

	pkgNames := make([]string, 0, len(packages))
	for pkg := range packages {
		pkgNames = append(pkgNames, pkg)
	}
	slices.Sort(pkgNames)

	type entrypointSpec struct {
		pkg        string
		entrypoint string
	}
	entrypoints := make([]entrypointSpec, 0)
	for _, pkg := range pkgNames {
		epMap := packages[pkg]
		if len(epMap) == 0 {
			continue
		}
		epNames := make([]string, 0, len(epMap))
		for ep := range epMap {
			epNames = append(epNames, ep)
		}
		slices.Sort(epNames)
		for _, entrypoint := range epNames {
			entrypoints = append(entrypoints, entrypointSpec{
				pkg:        pkg,
				entrypoint: entrypoint,
			})
		}
	}

	prepared := make([]preparedEntrypoint, 0, len(entrypoints))
	if len(entrypoints) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		caps := SafeCapabilities()
		compiler := ast.NewCompiler().WithCapabilities(caps)
		compiler.Compile(parsedModules)
		if compiler.Failed() {
			return nil, fmt.Errorf("compile policy modules: %w", compiler.Errors)
		}

		var store storage.Store
		if len(extData) > 0 {
			store = inmem.NewFromObject(extData)
		}

		for _, ep := range entrypoints {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			regoOpts := []func(*rego.Rego){
				rego.Query("data." + ep.pkg + "." + ep.entrypoint),
				rego.Compiler(compiler),
				rego.Capabilities(caps),
			}
			if store != nil {
				regoOpts = append(regoOpts, rego.Store(store))
			}

			r := rego.New(regoOpts...)
			pq, err := r.PrepareForEval(ctx)
			if err != nil {
				return nil, fmt.Errorf("prepare query for %s.%s: %w", ep.pkg, ep.entrypoint, err)
			}

			prepared = append(prepared, preparedEntrypoint{
				pkg:        ep.pkg,
				entrypoint: ep.entrypoint,
				query:      pq,
			})
		}
	}

	return prepared, nil
}

func unmarshalViolation(item any) (model.PolicyViolation, bool) {
	bytes, err := json.Marshal(item)
	if err != nil {
		return model.PolicyViolation{}, false
	}
	var v model.PolicyViolation
	if err := json.Unmarshal(bytes, &v); err != nil {
		return model.PolicyViolation{}, false
	}
	if v.RuleID == "" && v.ResourceAddress == "" {
		return model.PolicyViolation{}, false
	}
	v.Waiver = nil
	return v, true
}
