package backtest

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/justr00t/tf-sim/internal/engine"
	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/parser"
	"github.com/justr00t/tf-sim/internal/policy"
	"golang.org/x/sync/errgroup"
)

// Ensure Runner satisfies model.BacktestRunner and model.ContentBacktestRunner at compile time.
var _ model.BacktestRunner = (*Runner)(nil)
var _ model.ContentBacktestRunner = (*Runner)(nil)

// Runner coordinates concurrent evaluation of historical plan snapshots against candidate policies.
type Runner struct {
	evaluator        model.PolicyEvaluator
	defaultEvaluator bool
	parser           model.PlanParser
	concurrency      int
	failOnSeverity   string
	exceptions       *policy.ExceptionSet
	data             map[string]any
	ruleFilter       *policy.RuleFilter
	nowFn            func() time.Time
}

// Option configures Runner instances.
type Option func(*Runner)

// WithEvaluator injects a custom PolicyEvaluator (defaults to engine.NewEvaluator()).
func WithEvaluator(eval model.PolicyEvaluator) Option {
	return func(r *Runner) {
		if eval != nil {
			r.evaluator = eval
		}
	}
}

// WithParser injects a custom PlanParser (defaults to parser.NewParser()).
// When concurrency exceeds 1, the provided PlanParser must be safe for concurrent calls.
func WithParser(p model.PlanParser) Option {
	return func(r *Runner) {
		if p != nil {
			r.parser = p
		}
	}
}

// WithConcurrency configures the maximum number of worker goroutines (defaults to runtime.NumCPU(), min 1).
func WithConcurrency(workers int) Option {
	return func(r *Runner) {
		if workers < 1 {
			workers = 1
		}
		r.concurrency = workers
	}
}

// WithFailOnSeverity configures the minimum violation severity that marks a plan as blocked in BlastRadiusReport.
func WithFailOnSeverity(threshold string) Option {
	return func(r *Runner) {
		r.failOnSeverity = threshold
	}
}

// WithExceptions configures scoped policy waivers applied across all backtested snapshots.
func WithExceptions(exceptions *policy.ExceptionSet) Option {
	return func(r *Runner) {
		r.exceptions = exceptions
	}
}

// WithRuleFilter configures include/exclude rule_id glob filtering applied across all backtested snapshots.
func WithRuleFilter(filter *policy.RuleFilter) Option {
	return func(r *Runner) {
		r.ruleFilter = filter
	}
}

// WithNowFunc overrides the UTC clock used for waiver expiration checks during backtesting (defaults to time.Now).
func WithNowFunc(nowFn func() time.Time) Option {
	return func(r *Runner) {
		if nowFn != nil {
			r.nowFn = nowFn
		}
	}
}

// WithData configures an external OPA data document tree (data.*) forwarded to the default evaluator.
func WithData(data map[string]any) Option {
	return func(r *Runner) {
		r.data = data
	}
}

// NewRunner creates a new BacktestRunner instance with configured or default options.
func NewRunner(opts ...Option) *Runner {
	workers := max(runtime.NumCPU(), 1)
	r := &Runner{
		concurrency: workers,
		nowFn:       time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	if r.concurrency < 1 {
		r.concurrency = 1
	}
	if r.nowFn == nil {
		r.nowFn = time.Now
	}
	if r.evaluator == nil {
		r.evaluator = engine.NewEvaluator(
			engine.WithFailOnSeverity(r.failOnSeverity),
			engine.WithExceptions(r.exceptions),
			engine.WithData(r.data),
			engine.WithRuleFilter(r.ruleFilter),
			engine.WithNowFunc(r.nowFn),
		)
		r.defaultEvaluator = true
	}
	if r.parser == nil {
		r.parser = parser.NewParser()
	}
	return r
}

// ExtractProviderName extracts a cloud provider identifier from a resource change's ProviderName
// or ResourceType in a 100% cloud-agnostic manner.
func ExtractProviderName(rcProviderName, resourceType string) string {
	rcProviderName = strings.TrimSpace(rcProviderName)
	if rcProviderName != "" {
		lastSlash := strings.LastIndex(rcProviderName, "/")
		if lastSlash >= 0 && lastSlash < len(rcProviderName)-1 {
			res := rcProviderName[lastSlash+1:]
			if res != "" {
				return res
			}
		}
		if lastSlash < 0 {
			return rcProviderName
		}
	}
	resourceType = strings.TrimSpace(resourceType)
	if strings.Contains(resourceType, "_") {
		parts := strings.SplitN(resourceType, "_", 2)
		if parts[0] != "" {
			return parts[0]
		}
	}
	return "unknown"
}

// RunBacktest evaluates the given policy files concurrently across the provided plan snapshots.
func (r *Runner) RunBacktest(ctx context.Context, policyPaths []string, snapshots []*model.PlanSnapshot) (*model.BlastRadiusReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(policyPaths) == 0 {
		return nil, fmt.Errorf("at least one policy path must be provided")
	}

	return r.runBacktestWithEvalFn(ctx, strings.Join(policyPaths, ", "), snapshots, func(gctx context.Context, s *model.PlanSnapshot) (*model.EvalResult, error) {
		return r.evaluator.EvaluatePlan(gctx, policyPaths, s)
	})
}

// RunBacktestContents evaluates in-memory Rego policy contents concurrently across the provided plan snapshots.
func (r *Runner) RunBacktestContents(ctx context.Context, policies []model.PolicyContent, snapshots []*model.PlanSnapshot) (*model.BlastRadiusReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(policies) == 0 {
		return nil, fmt.Errorf("at least one policy must be provided")
	}

	policyLabels := make([]string, len(policies))
	for i, p := range policies {
		if p.Path != "" {
			policyLabels[i] = p.Path
		} else {
			policyLabels[i] = fmt.Sprintf("policy_%d.rego", i)
		}
	}
	joinedPolicyPath := strings.Join(policyLabels, ", ")

	if contentEval, ok := r.evaluator.(model.ContentPolicyEvaluator); ok {
		return r.runBacktestWithEvalFn(ctx, joinedPolicyPath, snapshots, func(gctx context.Context, s *model.PlanSnapshot) (*model.EvalResult, error) {
			return contentEval.EvaluatePlanContents(gctx, policies, s)
		})
	}

	// Fallback when a custom model.PolicyEvaluator mock without ContentPolicyEvaluator is injected.
	if len(snapshots) == 0 {
		return r.runBacktestWithEvalFn(ctx, joinedPolicyPath, snapshots, nil)
	}

	tmpDir, err := os.MkdirTemp("", "tfsim-backtest-*")
	if err != nil {
		return nil, fmt.Errorf("creating temporary policy directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	tempPaths := make([]string, 0, len(policies))
	for i, p := range policies {
		tmpFile := filepath.Join(tmpDir, fmt.Sprintf("policy_%03d.rego", i))
		if err := os.WriteFile(tmpFile, p.Content, 0o600); err != nil {
			return nil, fmt.Errorf("writing temporary policy %q: %w", policyLabels[i], err)
		}
		tempPaths = append(tempPaths, tmpFile)
	}

	return r.runBacktestWithEvalFn(ctx, joinedPolicyPath, snapshots, func(gctx context.Context, s *model.PlanSnapshot) (*model.EvalResult, error) {
		return r.evaluator.EvaluatePlan(gctx, tempPaths, s)
	})
}

func (r *Runner) runBacktestWithEvalFn(
	ctx context.Context,
	policyLabel string,
	snapshots []*model.PlanSnapshot,
	evalFn func(ctx context.Context, s *model.PlanSnapshot) (*model.EvalResult, error),
) (*model.BlastRadiusReport, error) {
	canonicalThreshold := model.SeverityLow
	if strings.TrimSpace(r.failOnSeverity) != "" {
		var err error
		canonicalThreshold, err = policy.ParseSeverityThreshold(r.failOnSeverity)
		if err != nil {
			return nil, err
		}
	}

	report := &model.BlastRadiusReport{
		PolicyPath:          policyLabel,
		TotalReposAnalyzed:  0,
		ImpactedReposCount:  0,
		TotalPlansAnalyzed:  0,
		BlockedPlansCount:   0,
		TotalResources:      0,
		TotalViolations:     0,
		BreakdownByProvider: make(map[string]int),
		RepoImpacts:         make([]model.RepoImpact, 0),
	}
	if canonicalThreshold != model.SeverityLow {
		report.FailOnSeverity = canonicalThreshold
	}

	if len(snapshots) == 0 {
		return report, nil
	}

	for i, snap := range snapshots {
		if snap == nil {
			return nil, fmt.Errorf("plan snapshot at index %d cannot be nil", i)
		}
	}

	var evalNow time.Time
	if !r.defaultEvaluator {
		nowFn := r.nowFn
		if nowFn == nil {
			nowFn = time.Now
		}
		evalNow = nowFn().UTC()
	}

	results := make([]*model.EvalResult, len(snapshots))
	g, gctx := errgroup.WithContext(ctx)
	concurrency := max(r.concurrency, 1)
	g.SetLimit(concurrency)

	for i, snap := range snapshots {
		idx := i
		s := snap
		g.Go(func() error {
			res, err := evalFn(gctx, s)
			if err != nil {
				return fmt.Errorf("evaluating plan %s (repo %s): %w", s.SnapshotID, s.RepoName, err)
			}
			if !r.defaultEvaluator {
				if r.ruleFilter != nil {
					filtered := *res
					filtered.Violations = r.ruleFilter.FilterViolations(res.Violations)
					res = &filtered
				}
				res, err = policy.ApplyEvalGovernance(res, canonicalThreshold, r.exceptions, evalNow)
				if err != nil {
					return fmt.Errorf("applying governance to plan %s (repo %s): %w", s.SnapshotID, s.RepoName, err)
				}
			}
			results[idx] = res
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Multi-Snapshot Repository Aggregation & Deterministic Sorting
	type repoAccumulator struct {
		repoName          string
		totalPlansTested  int
		blockedPlansCount int
		violations        []model.PolicyViolation
		waivedViolations  []model.PolicyViolation
	}

	repoMap := make(map[string]*repoAccumulator)
	breakdownByProvider := make(map[string]int)

	totalResources := 0
	totalViolations := 0
	waivedViolationsCount := 0
	blockedPlansCount := 0

	for i, snap := range snapshots {
		res := results[i]
		totalResources += len(snap.ResourceChanges)
		totalViolations += len(res.Violations)
		waivedViolationsCount += len(res.WaivedViolations)
		if !res.Passed {
			blockedPlansCount++
		}

		// Provider lookup
		addrToProvider := make(map[string]string, len(snap.ResourceChanges))
		for _, rc := range snap.ResourceChanges {
			addrToProvider[rc.Address] = rc.ProviderName
		}
		for _, v := range res.Violations {
			rcProv := addrToProvider[v.ResourceAddress]
			prov := ExtractProviderName(rcProv, v.ResourceType)
			breakdownByProvider[prov]++
		}

		// Repo aggregation
		acc, ok := repoMap[snap.RepoName]
		if !ok {
			acc = &repoAccumulator{
				repoName:   snap.RepoName,
				violations: make([]model.PolicyViolation, 0),
			}
			repoMap[snap.RepoName] = acc
		}
		acc.totalPlansTested++
		if !res.Passed {
			acc.blockedPlansCount++
		}
		acc.violations = append(acc.violations, res.Violations...)
		acc.waivedViolations = append(acc.waivedViolations, res.WaivedViolations...)
	}

	// Deterministic sorting of violations and repo impacts
	repoImpacts := make([]model.RepoImpact, 0, len(repoMap))
	impactedReposCount := 0

	for _, acc := range repoMap {
		if acc.blockedPlansCount > 0 {
			impactedReposCount++
		}
		// Sort Violations: ResourceAddress ASC, RuleID ASC, Message ASC
		sortViolationsDeterministic(acc.violations)
		sortViolationsDeterministic(acc.waivedViolations)

		vList := acc.violations
		if vList == nil {
			vList = make([]model.PolicyViolation, 0)
		}
		var waivedList []model.PolicyViolation
		if len(acc.waivedViolations) > 0 {
			waivedList = acc.waivedViolations
		}
		repoImpacts = append(repoImpacts, model.RepoImpact{
			RepoName:          acc.repoName,
			TotalPlansTested:  acc.totalPlansTested,
			BlockedPlansCount: acc.blockedPlansCount,
			Violations:        vList,
			WaivedViolations:  waivedList,
		})
	}

	// Sort RepoImpacts: RepoName ASC
	slices.SortFunc(repoImpacts, func(a, b model.RepoImpact) int {
		return cmp.Compare(a.RepoName, b.RepoName)
	})

	report.TotalReposAnalyzed = len(repoMap)
	report.ImpactedReposCount = impactedReposCount
	report.TotalPlansAnalyzed = len(snapshots)
	report.BlockedPlansCount = blockedPlansCount
	report.TotalResources = totalResources
	report.TotalViolations = totalViolations
	report.WaivedViolationsCount = waivedViolationsCount
	report.BreakdownByProvider = breakdownByProvider
	report.RepoImpacts = repoImpacts

	return report, nil
}

func sortViolationsDeterministic(violations []model.PolicyViolation) {
	slices.SortFunc(violations, func(a, b model.PolicyViolation) int {
		return cmp.Or(
			cmp.Compare(a.ResourceAddress, b.ResourceAddress),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Message, b.Message),
		)
	})
}

// LoadSnapshotsFromDir recursively walks dirPath, discovers all regular .json files in alphabetical order
// (skipping symlinks and non-regular files, and rejecting symlinked root directories),
// parses each into a PlanSnapshot concurrently (bounded by r.concurrency) while preserving
// alphabetical order, and infers repoName from directory or filename stems.
func (r *Runner) LoadSnapshotsFromDir(ctx context.Context, dirPath string) ([]*model.PlanSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if dirPath != "" {
		dirPath = filepath.Clean(dirPath)
	}
	fi, err := os.Lstat(dirPath)
	if err != nil {
		return nil, fmt.Errorf("stat directory %q: %w", dirPath, err)
	}
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return nil, fmt.Errorf("plans directory %q is a symlink", dirPath)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("path %q is not a directory", dirPath)
	}

	var jsonPaths []string
	err = filepath.WalkDir(dirPath, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if d.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil
		}
		if d.Type().IsRegular() && strings.EqualFold(filepath.Ext(path), ".json") {
			jsonPaths = append(jsonPaths, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking directory %q: %w", dirPath, err)
	}

	if len(jsonPaths) == 0 {
		return []*model.PlanSnapshot{}, nil
	}

	slices.Sort(jsonPaths)

	rawSnapshots := make([]*model.PlanSnapshot, len(jsonPaths))
	g, gctx := errgroup.WithContext(ctx)
	concurrency := max(r.concurrency, 1)
	g.SetLimit(concurrency)

	for i, p := range jsonPaths {
		if gctx.Err() != nil {
			break
		}
		idx := i
		path := p
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
			lfi, err := os.Lstat(path)
			if err != nil {
				return fmt.Errorf("stat plan file %s: %w", path, err)
			}
			if lfi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || !lfi.Mode().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(dirPath, path)
			if err != nil {
				return fmt.Errorf("resolving relative path for %s: %w", path, err)
			}
			relDir := filepath.Dir(rel)
			var repoName string
			if relDir != "." && relDir != "" {
				parts := strings.Split(filepath.ToSlash(relDir), "/")
				repoName = parts[0]
			} else {
				base := filepath.Base(path)
				repoName = strings.TrimSuffix(base, filepath.Ext(base))
			}

			snap, err := r.parser.ParsePlanFile(gctx, path, repoName)
			if err != nil {
				return fmt.Errorf("parsing plan file %s: %w", path, err)
			}
			rawSnapshots[idx] = snap
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	snapshots := rawSnapshots[:0]
	for _, snap := range rawSnapshots {
		if snap != nil {
			snapshots = append(snapshots, snap)
		}
	}

	return snapshots, nil
}
