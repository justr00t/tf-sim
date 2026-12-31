package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/justr00t/tf-sim/internal/backtest"
	"github.com/justr00t/tf-sim/internal/engine"
	"github.com/justr00t/tf-sim/internal/model"
	"github.com/justr00t/tf-sim/internal/parser"
	"github.com/justr00t/tf-sim/internal/policy"
	"github.com/justr00t/tf-sim/internal/remediate"
	"github.com/justr00t/tf-sim/internal/report"
	"github.com/justr00t/tf-sim/internal/scrubber"
	"github.com/justr00t/tf-sim/internal/server"
	"github.com/justr00t/tf-sim/internal/verifier"
	"github.com/spf13/cobra"
)

// Standard CLI exit codes.
const (
	ExitOK        = 0
	ExitViolation = 1
	ExitError     = 2
)

// errExitViolation is a sentinel error indicating policy verification failure,
// plan evaluation violations, or blocked historical plans during backtesting.
var errExitViolation = errors.New("policy violation or verification failure detected")

func main() {
	os.Exit(Execute(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// Execute runs the CLI with the given arguments and writers, returning a deterministic exit code (0, 1, or 2).
func Execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if ctx == nil {
		ctx = context.Background()
	}

	rootCmd := NewRootCmd(stdout, stderr)
	rootCmd.SetArgs(args)

	if err := rootCmd.ExecuteContext(ctx); err != nil {
		if errors.Is(err, errExitViolation) {
			return ExitViolation
		}
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return ExitError
	}
	return ExitOK
}

// NewRootCmd constructs the root cobra.Command for tf-sim with verify, eval, backtest, remediate, scrub, packs, serve, and version subcommands.
func NewRootCmd(stdout, stderr io.Writer) *cobra.Command {
	info := currentBuildInfo()

	var (
		configPath string
		noConfig   bool
	)

	rootCmd := &cobra.Command{
		Use:           "tf-sim",
		Short:         "Cloud-agnostic Terraform/OpenTofu policy verification, blast-radius simulation, and HCL remediation engine",
		Version:       fmt.Sprintf("%s (commit: %s, built: %s)", info.Version, info.Commit, info.Date),
		SilenceUsage:  true,
		SilenceErrors: true,
		CompletionOptions: cobra.CompletionOptions{
			DisableDefaultCmd: true,
		},
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return applyConfigAndEnv(cmd, configPath, noConfig)
		},
	}

	rootCmd.PersistentFlags().StringVar(&configPath, "config", "", "Path to a .tf-sim.yaml configuration file")
	rootCmd.PersistentFlags().BoolVar(&noConfig, "no-config", false, "Disable loading .tf-sim.yaml / .tf-sim.yml configuration files")

	rootCmd.SetVersionTemplate("tf-sim version {{.Version}}\n")
	rootCmd.SetOut(stdout)
	rootCmd.SetErr(stderr)

	rootCmd.AddCommand(
		newVerifyCmd(stdout),
		newEvalCmd(stdout),
		newBacktestCmd(stdout),
		newRemediateCmd(stdout),
		newScrubCmd(stdout),
		newPacksCmd(stdout),
		newServeCmd(stdout),
		newVersionCmd(stdout),
	)

	return rootCmd
}

func newVerifyCmd(stdout io.Writer) *cobra.Command {
	var (
		policyPaths  []string
		packNames    []string
		dataPaths    []string
		schemaPath   string
		passFixtures []string
		failFixtures []string
		format       string
		outputs      []string
	)

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify Rego policy AST(s) against provider schemas to prevent fail-open bugs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			targets, err := resolveOutputTargets(cmd, format, outputs)
			if err != nil {
				return err
			}
			loadedPolicies, err := policy.LoadPolicies(policyPaths, packNames)
			if err != nil {
				return fmt.Errorf("loading policies: %w", err)
			}
			extData, err := loadOptionalData(cmd, dataPaths)
			if err != nil {
				return err
			}

			var schemas model.ProviderSchemaMap
			if strings.TrimSpace(schemaPath) != "" {
				p := parser.NewParser()
				loaded, err := p.LoadProviderSchemas(ctx, schemaPath)
				if err != nil {
					return fmt.Errorf("loading provider schemas: %w", err)
				}
				schemas = loaded
			}

			v := verifier.NewVerifier(verifier.WithData(extData))
			res, err := v.VerifyPoliciesContentsWithFixtures(ctx, loadedPolicies, schemas, passFixtures, failFixtures)
			if err != nil {
				return fmt.Errorf("verifying policy: %w", err)
			}

			if err := writeOutputTargets(stdout, targets, func(fmtName string) (string, error) {
				return report.FormatVerificationResult(res, fmtName)
			}); err != nil {
				return err
			}

			if !res.Valid {
				return errExitViolation
			}
			return nil
		},
	}

	cmd.Flags().StringSliceVar(&policyPaths, "policy", nil, "Path(s) to Rego policy file(s) (.rego) or directory(ies)")
	cmd.Flags().StringSliceVar(&packNames, "pack", nil, "Bundled starter policy pack(s) to include (aws, azure, gcp, all)")
	cmd.Flags().StringSliceVarP(&dataPaths, "data", "d", nil, "Path(s) to external JSON/YAML data file(s) or directory(ies) loaded into OPA data.*")
	cmd.Flags().StringVar(&schemaPath, "schema", "", "Path to the Terraform provider schema JSON file")
	cmd.Flags().StringSliceVar(&passFixtures, "pass-fixtures", nil, "Path(s) to compliant Terraform plan JSON file(s) or directory that must pass policy evaluation (0 violations)")
	cmd.Flags().StringSliceVar(&failFixtures, "fail-fixtures", nil, "Path(s) to non-compliant Terraform plan JSON file(s) or directory that must trigger policy violations (>= 1 violation)")
	cmd.Flags().StringVar(&format, "format", report.FormatTable, "Output format (table|json|markdown|sarif|junit)")
	cmd.Flags().StringArrayVar(&outputs, "output", nil, "Repeatable output target in <format>[=<path>] syntax (omit path or use '-' for stdout; formats: table|json|markdown|sarif|junit)")

	return cmd
}

func newEvalCmd(stdout io.Writer) *cobra.Command {
	var (
		policyPaths      []string
		packNames        []string
		dataPaths        []string
		rulePatterns     []string
		skipRulePatterns []string
		planPath         string
		repoName         string
		format           string
		outputs          []string
		includeNoOp      bool
		failOnSeverity   string
		failOnWarn       bool
		exceptionsPath   string
	)

	cmd := &cobra.Command{
		Use:   "eval",
		Short: "Evaluate a single Terraform plan JSON against one or more Rego policies",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			targets, err := resolveOutputTargets(cmd, format, outputs)
			if err != nil {
				return err
			}
			loadedPolicies, err := policy.LoadPolicies(policyPaths, packNames)
			if err != nil {
				return fmt.Errorf("loading policies: %w", err)
			}
			extData, err := loadOptionalData(cmd, dataPaths)
			if err != nil {
				return err
			}
			threshold, err := policy.ParseSeverityThreshold(failOnSeverity)
			if err != nil {
				return err
			}
			excSet, err := loadOptionalExceptions(cmd, exceptionsPath)
			if err != nil {
				return err
			}
			ruleFilter, err := loadOptionalRuleFilter(cmd, rulePatterns, skipRulePatterns)
			if err != nil {
				return err
			}
			if strings.TrimSpace(planPath) == "" {
				return fmt.Errorf("--plan is required")
			}

			p := parser.NewParser(parser.WithIncludeNoOp(includeNoOp))
			snapshot, err := loadPlanSnapshot(ctx, cmd, p, planPath, repoName)
			if err != nil {
				return err
			}

			ev := engine.NewEvaluator(
				engine.WithFailOnSeverity(threshold),
				engine.WithFailOnWarn(failOnWarn),
				engine.WithExceptions(excSet),
				engine.WithData(extData),
				engine.WithRuleFilter(ruleFilter),
			)
			res, err := ev.EvaluatePlanContents(ctx, loadedPolicies, snapshot)
			if err != nil {
				return fmt.Errorf("evaluating plan: %w", err)
			}

			if err := writeOutputTargets(stdout, targets, func(fmtName string) (string, error) {
				return report.FormatEvalResult(res, fmtName)
			}); err != nil {
				return err
			}

			if !res.Passed {
				return errExitViolation
			}
			return nil
		},
	}

	cmd.Flags().StringSliceVar(&policyPaths, "policy", nil, "Path(s) to Rego policy file(s) (.rego) or directory(ies)")
	cmd.Flags().StringSliceVar(&packNames, "pack", nil, "Bundled starter policy pack(s) to include (aws, azure, gcp, all)")
	cmd.Flags().StringSliceVarP(&dataPaths, "data", "d", nil, "Path(s) to external JSON/YAML data file(s) or directory(ies) loaded into OPA data.*")
	cmd.Flags().StringSliceVar(&rulePatterns, "rule", nil, "Rule ID(s) or wildcard pattern(s) to include (repeatable, comma-separated)")
	cmd.Flags().StringSliceVar(&skipRulePatterns, "skip-rule", nil, "Rule ID(s) or wildcard pattern(s) to exclude (repeatable, comma-separated)")
	cmd.Flags().StringVar(&planPath, "plan", "", "Path to Terraform plan JSON file (or '-' for stdin)")
	cmd.Flags().StringVar(&repoName, "repo", "", "Repository name for reporting (defaults to plan filename stem, or 'stdin' when reading from stdin)")
	cmd.Flags().StringVar(&format, "format", report.FormatTable, "Output format (table|json|markdown|sarif|junit)")
	cmd.Flags().StringArrayVar(&outputs, "output", nil, "Repeatable output target in <format>[=<path>] syntax (omit path or use '-' for stdout; formats: table|json|markdown|sarif|junit)")
	cmd.Flags().BoolVar(&includeNoOp, "include-no-op", false, "Include no-op resource changes when evaluating plans")
	cmd.Flags().StringVar(&failOnSeverity, "fail-on-severity", model.SeverityLow, "Minimum violation severity to fail with exit code 1 (LOW|MEDIUM|HIGH|CRITICAL)")
	cmd.Flags().BoolVar(&failOnWarn, "fail-on-warn", false, "Treat unwaived warnings from Rego warn rules as evaluation failures (exit code 1)")
	cmd.Flags().StringVar(&exceptionsPath, "exceptions", "", "Optional path to YAML or JSON policy exceptions/waivers file")
	_ = cmd.MarkFlagRequired("plan")

	return cmd
}

func newBacktestCmd(stdout io.Writer) *cobra.Command {
	var (
		policyPaths      []string
		packNames        []string
		dataPaths        []string
		rulePatterns     []string
		skipRulePatterns []string
		plansDir         string
		concurrency      int
		format           string
		outputs          []string
		includeNoOp      bool
		failOnSeverity   string
		failOnWarn       bool
		exceptionsPath   string
	)

	cmd := &cobra.Command{
		Use:   "backtest",
		Short: "Simulate blast radius of Rego policies across a historical corpus of Terraform plans",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			targets, err := resolveOutputTargets(cmd, format, outputs)
			if err != nil {
				return err
			}
			loadedPolicies, err := policy.LoadPolicies(policyPaths, packNames)
			if err != nil {
				return fmt.Errorf("loading policies: %w", err)
			}
			extData, err := loadOptionalData(cmd, dataPaths)
			if err != nil {
				return err
			}
			threshold, err := policy.ParseSeverityThreshold(failOnSeverity)
			if err != nil {
				return err
			}
			excSet, err := loadOptionalExceptions(cmd, exceptionsPath)
			if err != nil {
				return err
			}
			ruleFilter, err := loadOptionalRuleFilter(cmd, rulePatterns, skipRulePatterns)
			if err != nil {
				return err
			}
			if strings.TrimSpace(plansDir) == "" {
				return fmt.Errorf("--plans-dir is required")
			}

			opts := []backtest.Option{
				backtest.WithParser(parser.NewParser(parser.WithIncludeNoOp(includeNoOp))),
				backtest.WithFailOnSeverity(threshold),
				backtest.WithFailOnWarn(failOnWarn),
				backtest.WithExceptions(excSet),
				backtest.WithData(extData),
				backtest.WithRuleFilter(ruleFilter),
			}
			if concurrency > 0 {
				opts = append(opts, backtest.WithConcurrency(concurrency))
			}

			runner := backtest.NewRunner(opts...)
			snapshots, err := runner.LoadSnapshotsFromDir(ctx, plansDir)
			if err != nil {
				return fmt.Errorf("loading plan snapshots: %w", err)
			}

			rep, err := runner.RunBacktestContents(ctx, loadedPolicies, snapshots)
			if err != nil {
				return fmt.Errorf("running backtest: %w", err)
			}

			if err := writeOutputTargets(stdout, targets, func(fmtName string) (string, error) {
				return report.FormatBlastRadiusReport(rep, fmtName)
			}); err != nil {
				return err
			}

			if rep.BlockedPlansCount > 0 {
				return errExitViolation
			}
			return nil
		},
	}

	cmd.Flags().StringSliceVar(&policyPaths, "policy", nil, "Path(s) to Rego policy file(s) (.rego) or directory(ies)")
	cmd.Flags().StringSliceVar(&packNames, "pack", nil, "Bundled starter policy pack(s) to include (aws, azure, gcp, all)")
	cmd.Flags().StringSliceVarP(&dataPaths, "data", "d", nil, "Path(s) to external JSON/YAML data file(s) or directory(ies) loaded into OPA data.*")
	cmd.Flags().StringSliceVar(&rulePatterns, "rule", nil, "Rule ID(s) or wildcard pattern(s) to include (repeatable, comma-separated)")
	cmd.Flags().StringSliceVar(&skipRulePatterns, "skip-rule", nil, "Rule ID(s) or wildcard pattern(s) to exclude (repeatable, comma-separated)")
	cmd.Flags().StringVar(&plansDir, "plans-dir", "", "Directory containing historical Terraform plan JSON files")
	cmd.Flags().IntVar(&concurrency, "concurrency", 0, "Worker pool concurrency (defaults to runtime.NumCPU())")
	cmd.Flags().StringVar(&format, "format", report.FormatTable, "Output format (table|json|markdown|sarif|junit)")
	cmd.Flags().StringArrayVar(&outputs, "output", nil, "Repeatable output target in <format>[=<path>] syntax (omit path or use '-' for stdout; formats: table|json|markdown|sarif|junit)")
	cmd.Flags().BoolVar(&includeNoOp, "include-no-op", false, "Include no-op resource changes when loading historical plans")
	cmd.Flags().StringVar(&failOnSeverity, "fail-on-severity", model.SeverityLow, "Minimum violation severity to count a plan as blocked and fail with exit code 1 (LOW|MEDIUM|HIGH|CRITICAL)")
	cmd.Flags().BoolVar(&failOnWarn, "fail-on-warn", false, "Count plans with unwaived warnings as blocked and fail with exit code 1")
	cmd.Flags().StringVar(&exceptionsPath, "exceptions", "", "Optional path to YAML or JSON policy exceptions/waivers file")
	_ = cmd.MarkFlagRequired("plans-dir")

	return cmd
}

func newRemediateCmd(stdout io.Writer) *cobra.Command {
	var (
		policyPaths      []string
		packNames        []string
		dataPaths        []string
		rulePatterns     []string
		skipRulePatterns []string
		planPath         string
		tfDir            string
		repoRoot         string
		repoName         string
		writeFlag        bool
		includeSkipped   bool
		includeNoOp      bool
		exceptionsPath   string
		format           string
		outputs          []string
	)

	cmd := &cobra.Command{
		Use:   "remediate",
		Short: "Generate surgical HCL AST patches and unified diffs for violated resources",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			targets, err := resolveOutputTargets(cmd, format, outputs)
			if err != nil {
				return err
			}
			loadedPolicies, err := policy.LoadPolicies(policyPaths, packNames)
			if err != nil {
				return fmt.Errorf("loading policies: %w", err)
			}
			extData, err := loadOptionalData(cmd, dataPaths)
			if err != nil {
				return err
			}
			excSet, err := loadOptionalExceptions(cmd, exceptionsPath)
			if err != nil {
				return err
			}
			ruleFilter, err := loadOptionalRuleFilter(cmd, rulePatterns, skipRulePatterns)
			if err != nil {
				return err
			}
			if strings.TrimSpace(planPath) == "" {
				return fmt.Errorf("--plan is required")
			}
			if strings.TrimSpace(tfDir) == "" {
				return fmt.Errorf("--tf-dir is required")
			}

			p := parser.NewParser(parser.WithIncludeNoOp(includeNoOp))
			snapshot, err := loadPlanSnapshot(ctx, cmd, p, planPath, repoName)
			if err != nil {
				return err
			}

			ev := engine.NewEvaluator(
				engine.WithExceptions(excSet),
				engine.WithData(extData),
				engine.WithRuleFilter(ruleFilter),
			)
			evalRes, err := ev.EvaluatePlanContents(ctx, loadedPolicies, snapshot)
			if err != nil {
				return fmt.Errorf("evaluating plan: %w", err)
			}

			patcherOpts := []remediate.Option{remediate.WithWriteChanges(writeFlag)}
			if strings.TrimSpace(repoRoot) != "" {
				patcherOpts = append(patcherOpts, remediate.WithRepoRoot(repoRoot))
			}
			patcher := remediate.NewPatcher(patcherOpts...)
			rep, err := patcher.GenerateRemediationReport(ctx, tfDir, evalRes.Violations)
			if err != nil {
				return fmt.Errorf("generating remediation report: %w", err)
			}

			if err := writeOutputTargets(stdout, targets, func(fmtName string) (string, error) {
				if fmtName == report.FormatJSON && !includeSkipped {
					return report.FormatRemediationPatches(rep.Patches, fmtName)
				}
				return report.FormatRemediationReport(rep, fmtName)
			}); err != nil {
				return err
			}

			return nil
		},
	}

	cmd.Flags().StringSliceVar(&policyPaths, "policy", nil, "Path(s) to Rego policy file(s) (.rego) or directory(ies)")
	cmd.Flags().StringSliceVar(&packNames, "pack", nil, "Bundled starter policy pack(s) to include (aws, azure, gcp, all)")
	cmd.Flags().StringSliceVarP(&dataPaths, "data", "d", nil, "Path(s) to external JSON/YAML data file(s) or directory(ies) loaded into OPA data.*")
	cmd.Flags().StringSliceVar(&rulePatterns, "rule", nil, "Rule ID(s) or wildcard pattern(s) to include (repeatable, comma-separated)")
	cmd.Flags().StringSliceVar(&skipRulePatterns, "skip-rule", nil, "Rule ID(s) or wildcard pattern(s) to exclude (repeatable, comma-separated)")
	cmd.Flags().StringVar(&planPath, "plan", "", "Path to Terraform plan JSON file (or '-' for stdin)")
	cmd.Flags().StringVar(&tfDir, "tf-dir", "", "Directory containing Terraform (.tf) source files")
	cmd.Flags().StringVar(&repoRoot, "repo-root", "", "Optional repository root boundary for resolving sibling local modules and emitting repo-relative diff paths (defaults to --tf-dir)")
	cmd.Flags().StringVar(&repoName, "repo", "", "Repository name for reporting (defaults to plan filename stem, or 'stdin' when reading from stdin)")
	cmd.Flags().BoolVar(&writeFlag, "write", false, "Write patched HCL changes back to .tf files in-place")
	cmd.Flags().BoolVar(&includeSkipped, "include-skipped", false, "Include skipped/manual-review diagnostics and summary envelope in --format json output")
	cmd.Flags().BoolVar(&includeNoOp, "include-no-op", false, "Include no-op resource changes when evaluating plans for remediation")
	cmd.Flags().StringVar(&exceptionsPath, "exceptions", "", "Optional path to YAML or JSON policy exceptions/waivers file (excludes active-waived violations from patching)")
	cmd.Flags().StringVar(&format, "format", report.FormatMarkdown, "Output format (table|json|markdown|sarif|junit)")
	cmd.Flags().StringArrayVar(&outputs, "output", nil, "Repeatable output target in <format>[=<path>] syntax (omit path or use '-' for stdout; formats: table|json|markdown|sarif|junit)")
	_ = cmd.MarkFlagRequired("plan")
	_ = cmd.MarkFlagRequired("tf-dir")

	return cmd
}

func newScrubCmd(stdout io.Writer) *cobra.Command {
	var (
		planPath   string
		outPath    string
		redactKeys []string
		pretty     bool
	)

	cmd := &cobra.Command{
		Use:   "scrub",
		Short: "Sanitize a Terraform/OpenTofu plan JSON by stripping state/config bloat and redacting secrets",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			planPath = strings.TrimSpace(planPath)
			outPath = strings.TrimSpace(outPath)

			if planPath == "" {
				return fmt.Errorf("--plan is required")
			}
			if cmd.Flags().Changed("redact-key") && len(redactKeys) == 0 {
				return fmt.Errorf("--redact-key value cannot be empty")
			}
			for _, rk := range redactKeys {
				if strings.TrimSpace(rk) == "" {
					return fmt.Errorf("--redact-key value cannot be empty")
				}
			}

			opts := []scrubber.Option{
				scrubber.WithRedactKeys(redactKeys...),
			}
			if pretty {
				opts = append(opts, scrubber.WithIndent("  "))
			}
			s := scrubber.NewScrubber(opts...)

			readFromStdin := planPath == "-"
			writeToStdout := outPath == "" || outPath == "-"

			switch {
			case !readFromStdin && !writeToStdout:
				if _, err := s.ScrubFile(ctx, planPath, outPath); err != nil {
					return fmt.Errorf("scrubbing plan: %w", err)
				}
				return nil

			case readFromStdin && !writeToStdout:
				if _, err := s.ScrubReaderToFile(ctx, cmd.InOrStdin(), outPath); err != nil {
					return fmt.Errorf("scrubbing plan: %w", err)
				}
				return nil

			case readFromStdin && writeToStdout:
				if _, err := s.ScrubStream(ctx, cmd.InOrStdin(), stdout); err != nil {
					return fmt.Errorf("scrubbing plan: %w", err)
				}
				return nil

			default:
				fi, err := os.Stat(planPath)
				if err != nil {
					return fmt.Errorf("scrubbing plan: stat plan file %s: %w", planPath, err)
				}
				if fi.IsDir() {
					return fmt.Errorf("scrubbing plan: path is a directory, not a file: %s", planPath)
				}
				f, err := os.Open(planPath)
				if err != nil {
					return fmt.Errorf("scrubbing plan: open plan file %s: %w", planPath, err)
				}
				defer f.Close()

				if _, err := s.ScrubStream(ctx, f, stdout); err != nil {
					return fmt.Errorf("scrubbing plan: %w", err)
				}
				return nil
			}
		},
	}

	cmd.Flags().StringVar(&planPath, "plan", "", "Path to Terraform/OpenTofu plan JSON file (or '-' for stdin)")
	cmd.Flags().StringVar(&outPath, "out", "", "Path to write scrubbed plan JSON (defaults to stdout, or '-' for stdout)")
	cmd.Flags().StringSliceVar(&redactKeys, "redact-key", nil, "Additional attribute or map key name(s) to redact with [REDACTED]")
	cmd.Flags().BoolVar(&pretty, "pretty", false, "Pretty-print scrubbed JSON output with 2-space indentation")
	_ = cmd.MarkFlagRequired("plan")

	return cmd
}

func newPacksCmd(stdout io.Writer) *cobra.Command {
	var (
		format    string
		listRules bool
		packNames []string
	)

	cmd := &cobra.Command{
		Use:   "packs",
		Short: "List bundled multi-cloud starter policy packs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			norm := strings.ToLower(strings.TrimSpace(format))
			if norm != report.FormatJSON && norm != report.FormatTable {
				return fmt.Errorf("unsupported output format %q: expected %q or %q", format, report.FormatTable, report.FormatJSON)
			}

			if cmd.Flags().Changed("pack") && len(packNames) == 0 {
				return fmt.Errorf("--pack value cannot be empty: valid packs are aws, azure, gcp, all")
			}

			if listRules {
				rules, err := policy.ListPackRules(packNames)
				if err != nil {
					return err
				}
				switch norm {
				case report.FormatJSON:
					data, err := json.MarshalIndent(rules, "", "  ")
					if err != nil {
						return fmt.Errorf("marshaling policy pack rules to JSON: %w", err)
					}
					writeOutput(stdout, string(data))
					return nil

				case report.FormatTable:
					var b strings.Builder
					w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
					fmt.Fprintln(w, "PACK\tRULE_ID\tSEVERITY\tRESOURCE_TYPE\tDESCRIPTION")
					for _, r := range rules {
						fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.Pack, r.RuleID, r.Severity, r.ResourceType, r.Description)
					}
					w.Flush()
					writeOutput(stdout, b.String())
					return nil
				}
			}

			packs, err := policy.ListPacksFiltered(packNames)
			if err != nil {
				return err
			}

			switch norm {
			case report.FormatJSON:
				data, err := json.MarshalIndent(packs, "", "  ")
				if err != nil {
					return fmt.Errorf("marshaling policy packs to JSON: %w", err)
				}
				writeOutput(stdout, string(data))
				return nil

			case report.FormatTable:
				var b strings.Builder
				w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
				fmt.Fprintln(w, "PACK\tPROVIDER\tFILES\tRULES\tDESCRIPTION")
				for _, pk := range packs {
					fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\n", pk.Name, pk.Provider, pk.FileCount, pk.RuleCount, pk.Description)
				}
				w.Flush()
				writeOutput(stdout, b.String())
				return nil
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", report.FormatTable, "Output format (table|json)")
	cmd.Flags().BoolVar(&listRules, "list", false, "List individual rules in bundled starter policy packs")
	cmd.Flags().StringSliceVar(&packNames, "pack", nil, "Filter output to specific bundled starter policy pack(s) (aws, azure, gcp, all)")

	return cmd
}

func newServeCmd(stdout io.Writer) *cobra.Command {
	var (
		addr         string
		workspaceDir string
		policyPath   string
		schemaPath   string
		corpusDir    string
		plansDir     string
		reposDir     string
		reposDirAlt  string
		workers      int
		allowWrite   bool
		allowedHosts []string
	)

	cmd := &cobra.Command{
		Use:     "serve",
		Aliases: []string{"ui"},
		Short:   "Launch the local-first Basel Brass Policy Lifecycle & Blast-Radius Control Plane",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			resolvedCorpus := strings.TrimSpace(corpusDir)
			if strings.TrimSpace(plansDir) != "" && !cmd.Flags().Changed("corpus") {
				resolvedCorpus = strings.TrimSpace(plansDir)
			}
			resolvedRepos := strings.TrimSpace(reposDir)
			if strings.TrimSpace(reposDirAlt) != "" && !cmd.Flags().Changed("repos") {
				resolvedRepos = strings.TrimSpace(reposDirAlt)
			}

			srv, err := server.NewServer(server.Config{
				Addr:         addr,
				WorkspaceDir: workspaceDir,
				PolicyPath:   policyPath,
				SchemaPath:   schemaPath,
				CorpusDir:    resolvedCorpus,
				ReposDir:     resolvedRepos,
				Workers:      workers,
				AllowWrite:   allowWrite,
				AllowedHosts: allowedHosts,
				Version:      currentBuildInfo().Version,
			})
			if err != nil {
				return fmt.Errorf("initializing control-plane server: %w", err)
			}

			fmt.Fprintf(stdout, "tf-sim control-plane listening on http://%s\n", srv.Addr())
			return srv.ListenAndServe(sigCtx)
		},
	}

	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:8080", "Loopback bind address for the local control-plane server")
	cmd.Flags().StringVar(&workspaceDir, "workspace", ".", "Workspace root directory containing policies, schemas, plans, and repos")
	cmd.Flags().StringVar(&policyPath, "policy", filepath.FromSlash("testdata/policies/storage_encryption.rego"), "Default Rego policy file relative to workspace")
	cmd.Flags().StringVar(&schemaPath, "schema", filepath.FromSlash("testdata/schemas/multicloud_schema.json"), "Default Terraform provider schema JSON file relative to workspace")
	cmd.Flags().StringVar(&corpusDir, "corpus", filepath.FromSlash("testdata/plans"), "Directory containing historical Terraform plan JSON snapshots relative to workspace")
	cmd.Flags().StringVar(&plansDir, "plans-dir", "", "Alias for --corpus directory containing historical Terraform plan JSON snapshots")
	cmd.Flags().StringVar(&reposDir, "repos", filepath.FromSlash("testdata/repos"), "Directory containing target Terraform (.tf) repositories relative to workspace")
	cmd.Flags().StringVar(&reposDirAlt, "repos-dir", "", "Alias for --repos directory containing target Terraform (.tf) repositories")
	cmd.Flags().IntVar(&workers, "workers", 0, "Worker pool concurrency for corpus simulation (defaults to runtime.NumCPU())")
	cmd.Flags().BoolVar(&allowWrite, "allow-write", false, "Allow POST /api/apply with write=true to mutate .tf files on disk")
	cmd.Flags().StringSliceVar(&allowedHosts, "allowed-hosts", nil, "Additional allowed Host header values (host or host:port) for reverse-proxy or container access")

	return cmd
}

func loadOptionalData(cmd *cobra.Command, dataPaths []string) (map[string]any, error) {
	if !cmd.Flags().Changed("data") && len(dataPaths) == 0 {
		return nil, nil
	}
	cleaned := make([]string, 0, len(dataPaths))
	for _, p := range dataPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		return nil, fmt.Errorf("--data path cannot be empty")
	}
	data, err := policy.LoadData(cleaned)
	if err != nil {
		return nil, fmt.Errorf("loading external data: %w", err)
	}
	return data, nil
}

func loadPlanSnapshot(ctx context.Context, cmd *cobra.Command, p *parser.Parser, planPath, repoName string) (*model.PlanSnapshot, error) {
	trimmedPlan := strings.TrimSpace(planPath)
	if trimmedPlan == "" {
		return nil, fmt.Errorf("--plan is required")
	}

	resolvedRepo := strings.TrimSpace(repoName)
	if trimmedPlan == "-" {
		if resolvedRepo == "" {
			resolvedRepo = "stdin"
		}
		snapshot, err := p.ParsePlanReader(ctx, cmd.InOrStdin(), resolvedRepo, "stdin")
		if err != nil {
			return nil, fmt.Errorf("parsing plan from stdin: %w", err)
		}
		return snapshot, nil
	}

	if resolvedRepo == "" {
		base := filepath.Base(trimmedPlan)
		resolvedRepo = strings.TrimSuffix(base, filepath.Ext(base))
	}
	snapshot, err := p.ParsePlanFile(ctx, trimmedPlan, resolvedRepo)
	if err != nil {
		return nil, fmt.Errorf("parsing plan file: %w", err)
	}
	return snapshot, nil
}

func loadOptionalExceptions(cmd *cobra.Command, exceptionsPath string) (*policy.ExceptionSet, error) {
	if !cmd.Flags().Changed("exceptions") && strings.TrimSpace(exceptionsPath) == "" {
		return nil, nil
	}
	if strings.TrimSpace(exceptionsPath) == "" {
		return nil, fmt.Errorf("--exceptions path cannot be empty")
	}
	excSet, err := policy.LoadExceptionsFile(exceptionsPath)
	if err != nil {
		return nil, fmt.Errorf("loading exceptions: %w", err)
	}
	return excSet, nil
}

func loadOptionalRuleFilter(cmd *cobra.Command, include, exclude []string) (*policy.RuleFilter, error) {
	if cmd.Flags().Changed("rule") && len(include) == 0 {
		return nil, fmt.Errorf("--rule value cannot be empty")
	}
	if cmd.Flags().Changed("skip-rule") && len(exclude) == 0 {
		return nil, fmt.Errorf("--skip-rule value cannot be empty")
	}
	if len(include) == 0 && len(exclude) == 0 {
		return nil, nil
	}
	filter, err := policy.NewRuleFilter(include, exclude)
	if err != nil {
		return nil, fmt.Errorf("invalid rule filter: %w", err)
	}
	return filter, nil
}

func writeOutput(w io.Writer, out string) {
	if strings.HasSuffix(out, "\n") {
		fmt.Fprint(w, out)
	} else {
		fmt.Fprintln(w, out)
	}
}

type outputTarget struct {
	format string
	path   string // empty string selects stdout
}

func resolveOutputTargets(cmd *cobra.Command, formatFlag string, outputSpecs []string) ([]outputTarget, error) {
	outputChanged := cmd.Flags().Changed("output")
	formatChanged := cmd.Flags().Changed("format")

	if !outputChanged {
		norm, err := report.NormalizeFormat(formatFlag)
		if err != nil {
			return nil, err
		}
		return []outputTarget{{format: norm, path: ""}}, nil
	}

	if len(outputSpecs) == 0 {
		return nil, fmt.Errorf("--output value cannot be empty")
	}

	targets := make([]outputTarget, 0, len(outputSpecs)+1)
	hasStdout := false
	seenPaths := make(map[string]bool)

	if formatChanged {
		norm, err := report.NormalizeFormat(formatFlag)
		if err != nil {
			return nil, err
		}
		targets = append(targets, outputTarget{format: norm, path: ""})
		hasStdout = true
	}

	for _, raw := range outputSpecs {
		if strings.TrimSpace(raw) == "" {
			return nil, fmt.Errorf("--output value cannot be empty")
		}
		formatPart, pathPart, hasEq := strings.Cut(raw, "=")
		norm, err := report.NormalizeFormat(formatPart)
		if err != nil {
			return nil, fmt.Errorf("invalid --output %q: %w", raw, err)
		}

		targetPath := ""
		if hasEq {
			trimmedPath := strings.TrimSpace(pathPart)
			if trimmedPath == "" {
				return nil, fmt.Errorf("invalid --output %q: output path cannot be empty", raw)
			}
			if trimmedPath != "-" {
				targetPath = trimmedPath
			}
		}

		if targetPath == "" {
			if hasStdout {
				return nil, fmt.Errorf("multiple output targets cannot write to stdout")
			}
			hasStdout = true
		} else {
			pathKey := filepath.Clean(targetPath)
			if abs, err := filepath.Abs(targetPath); err == nil {
				pathKey = abs
			}
			if seenPaths[pathKey] {
				return nil, fmt.Errorf("duplicate --output path %q", targetPath)
			}
			seenPaths[pathKey] = true
		}

		targets = append(targets, outputTarget{format: norm, path: targetPath})
	}

	return targets, nil
}

func writeOutputTargets(stdout io.Writer, targets []outputTarget, render func(format string) (string, error)) error {
	rendered := make(map[string]string, len(targets))
	for _, t := range targets {
		out, ok := rendered[t.format]
		if !ok {
			var err error
			out, err = render(t.format)
			if err != nil {
				return err
			}
			if !strings.HasSuffix(out, "\n") {
				out += "\n"
			}
			rendered[t.format] = out
		}

		if t.path == "" {
			fmt.Fprint(stdout, out)
			continue
		}

		dir := filepath.Dir(t.path)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("creating output directory %q: %w", dir, err)
			}
		}
		if err := os.WriteFile(t.path, []byte(out), 0o600); err != nil {
			return fmt.Errorf("writing output file %q: %w", t.path, err)
		}
	}
	return nil
}
