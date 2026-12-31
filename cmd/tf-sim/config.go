package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/justr00t/tf-sim/internal/config"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type valueSource int

const (
	sourceDefault valueSource = iota
	sourceTopYAML
	sourceCmdYAML
	sourceEnv
	sourceCLI
)

func envVarForFlag(flagName string) string {
	return "TFSIM_" + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}

func lookupNonEmptyEnv(name string) (string, bool) {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return "", false
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	return trimmed, true
}

func applyConfigAndEnv(cmd *cobra.Command, configPath string, noConfig bool) error {
	switch cmd.Name() {
	case "verify", "eval", "backtest", "remediate", "scrub", "serve":
	default:
		return nil
	}

	cfg, err := loadEffectiveConfig(cmd, configPath, noConfig)
	if err != nil {
		return err
	}

	switch cmd.Name() {
	case "verify":
		return applyVerifyConfig(cmd, cfg)
	case "eval":
		return applyEvalConfig(cmd, cfg)
	case "backtest":
		return applyBacktestConfig(cmd, cfg)
	case "remediate":
		return applyRemediateConfig(cmd, cfg)
	case "scrub":
		return applyScrubConfig(cmd, cfg)
	case "serve":
		return applyServeConfig(cmd, cfg)
	default:
		return nil
	}
}

func loadEffectiveConfig(cmd *cobra.Command, configPath string, noConfig bool) (*config.Config, error) {
	configChanged := cmd.Flags().Changed("config")
	noConfigChanged := cmd.Flags().Changed("no-config")

	if configChanged && noConfigChanged && noConfig {
		return nil, fmt.Errorf("cannot specify both --config and --no-config")
	}

	skipConfig := false
	switch {
	case noConfigChanged:
		skipConfig = noConfig
	case configChanged:
		// Explicit CLI --config overrides TFSIM_NO_CONFIG.
		skipConfig = false
	default:
		if raw, ok := lookupNonEmptyEnv(envVarForFlag("no-config")); ok {
			parsed, err := strconv.ParseBool(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid value for %s %q: %w", envVarForFlag("no-config"), raw, err)
			}
			skipConfig = parsed
		}
	}

	if skipConfig {
		return &config.Config{}, nil
	}

	if configChanged {
		if strings.TrimSpace(configPath) == "" {
			return nil, fmt.Errorf("--config path cannot be empty")
		}
		return config.LoadFile(configPath)
	}

	if envPath, ok := lookupNonEmptyEnv(envVarForFlag("config")); ok {
		return config.LoadFile(envPath)
	}

	discovered, err := config.DiscoverPath(".")
	if err != nil {
		return nil, err
	}
	if discovered == "" {
		return &config.Config{}, nil
	}
	return config.LoadFile(discovered)
}

func applyVerifyConfig(cmd *cobra.Command, cfg *config.Config) error {
	var c config.VerifyConfig
	if cfg.Verify != nil {
		c = *cfg.Verify
	}
	if _, err := applyStringSliceFlag(cmd, "policy", c.Policy, cfg.Policy); err != nil {
		return err
	}
	if _, err := applyStringSliceFlag(cmd, "pack", c.Pack, cfg.Pack); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "schema", c.Schema, cfg.Schema); err != nil {
		return err
	}
	if _, err := applyStringSliceFlag(cmd, "pass-fixtures", c.PassFixtures, nil); err != nil {
		return err
	}
	if _, err := applyStringSliceFlag(cmd, "fail-fixtures", c.FailFixtures, nil); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "format", c.Format, cfg.Format); err != nil {
		return err
	}
	return nil
}

func applyEvalConfig(cmd *cobra.Command, cfg *config.Config) error {
	var c config.EvalConfig
	if cfg.Eval != nil {
		c = *cfg.Eval
	}
	if _, err := applyStringSliceFlag(cmd, "policy", c.Policy, cfg.Policy); err != nil {
		return err
	}
	if _, err := applyStringSliceFlag(cmd, "pack", c.Pack, cfg.Pack); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "plan", c.Plan, nil); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "repo", c.Repo, nil); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "format", c.Format, cfg.Format); err != nil {
		return err
	}
	if _, err := applyBoolFlag(cmd, "include-no-op", c.IncludeNoOp, cfg.IncludeNoOp); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "fail-on-severity", c.FailOnSeverity, cfg.FailOnSeverity); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "exceptions", c.Exceptions, cfg.Exceptions); err != nil {
		return err
	}
	return nil
}

func applyBacktestConfig(cmd *cobra.Command, cfg *config.Config) error {
	var c config.BacktestConfig
	if cfg.Backtest != nil {
		c = *cfg.Backtest
	}
	if _, err := applyStringSliceFlag(cmd, "policy", c.Policy, cfg.Policy); err != nil {
		return err
	}
	if _, err := applyStringSliceFlag(cmd, "pack", c.Pack, cfg.Pack); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "plans-dir", c.PlansDir, nil); err != nil {
		return err
	}
	if _, err := applyIntFlag(cmd, "concurrency", c.Concurrency, nil); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "format", c.Format, cfg.Format); err != nil {
		return err
	}
	if _, err := applyBoolFlag(cmd, "include-no-op", c.IncludeNoOp, cfg.IncludeNoOp); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "fail-on-severity", c.FailOnSeverity, cfg.FailOnSeverity); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "exceptions", c.Exceptions, cfg.Exceptions); err != nil {
		return err
	}
	return nil
}

func applyRemediateConfig(cmd *cobra.Command, cfg *config.Config) error {
	var c config.RemediateConfig
	if cfg.Remediate != nil {
		c = *cfg.Remediate
	}
	if _, err := applyStringSliceFlag(cmd, "policy", c.Policy, cfg.Policy); err != nil {
		return err
	}
	if _, err := applyStringSliceFlag(cmd, "pack", c.Pack, cfg.Pack); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "plan", c.Plan, nil); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "tf-dir", c.TfDir, nil); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "repo-root", c.RepoRoot, nil); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "repo", c.Repo, nil); err != nil {
		return err
	}
	if _, err := applyBoolFlag(cmd, "write", c.Write, nil); err != nil {
		return err
	}
	if _, err := applyBoolFlag(cmd, "include-skipped", c.IncludeSkipped, nil); err != nil {
		return err
	}
	if _, err := applyBoolFlag(cmd, "include-no-op", c.IncludeNoOp, cfg.IncludeNoOp); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "exceptions", c.Exceptions, cfg.Exceptions); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "format", c.Format, cfg.Format); err != nil {
		return err
	}
	return nil
}

func applyScrubConfig(cmd *cobra.Command, cfg *config.Config) error {
	var c config.ScrubConfig
	if cfg.Scrub != nil {
		c = *cfg.Scrub
	}
	if _, err := applyStringFlag(cmd, "plan", c.Plan, nil); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "out", c.Out, nil); err != nil {
		return err
	}
	if _, err := applyStringSliceFlag(cmd, "redact-key", c.RedactKey, nil); err != nil {
		return err
	}
	if _, err := applyBoolFlag(cmd, "pretty", c.Pretty, nil); err != nil {
		return err
	}
	return nil
}

func applyServeConfig(cmd *cobra.Command, cfg *config.Config) error {
	var c config.ServeConfig
	if cfg.Serve != nil {
		c = *cfg.Serve
	}

	var topSinglePolicy *string
	if cfg.Policy != nil && len(*cfg.Policy) == 1 {
		p := (*cfg.Policy)[0]
		topSinglePolicy = &p
	}

	if _, err := applyStringFlag(cmd, "addr", c.Addr, nil); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "workspace", c.Workspace, nil); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "policy", c.Policy, topSinglePolicy); err != nil {
		return err
	}
	if _, err := applyStringFlag(cmd, "schema", c.Schema, cfg.Schema); err != nil {
		return err
	}

	corpusSrc, err := applyStringFlag(cmd, "corpus", c.Corpus, nil)
	if err != nil {
		return err
	}
	if err := applyStringAliasFlag(cmd, "plans-dir", c.PlansDir, corpusSrc); err != nil {
		return err
	}

	reposSrc, err := applyStringFlag(cmd, "repos", c.Repos, nil)
	if err != nil {
		return err
	}
	if err := applyStringAliasFlag(cmd, "repos-dir", c.ReposDir, reposSrc); err != nil {
		return err
	}

	if _, err := applyIntFlag(cmd, "workers", c.Workers, nil); err != nil {
		return err
	}
	if _, err := applyBoolFlag(cmd, "allow-write", c.AllowWrite, nil); err != nil {
		return err
	}
	if _, err := applyStringSliceFlag(cmd, "allowed-hosts", c.AllowedHosts, nil); err != nil {
		return err
	}
	return nil
}

func applyStringAliasFlag(cmd *cobra.Command, flagName string, cmdVal *string, primarySrc valueSource) error {
	f := cmd.Flags().Lookup(flagName)
	if f == nil || f.Changed {
		return nil
	}
	if val, ok := lookupNonEmptyEnv(envVarForFlag(flagName)); ok {
		if sourceEnv >= primarySrc {
			return setFlagWithoutChanged(f, val)
		}
		return nil
	}
	if cmdVal != nil && sourceCmdYAML >= primarySrc {
		return setFlagWithoutChanged(f, *cmdVal)
	}
	return nil
}

func applyStringFlag(cmd *cobra.Command, flagName string, cmdVal, topVal *string) (valueSource, error) {
	f := cmd.Flags().Lookup(flagName)
	if f == nil {
		return sourceDefault, nil
	}
	if f.Changed {
		return sourceCLI, nil
	}
	if val, ok := lookupNonEmptyEnv(envVarForFlag(flagName)); ok {
		return sourceEnv, setFlagWithoutChanged(f, val)
	}
	if cmdVal != nil {
		return sourceCmdYAML, setFlagWithoutChanged(f, *cmdVal)
	}
	if topVal != nil {
		return sourceTopYAML, setFlagWithoutChanged(f, *topVal)
	}
	return sourceDefault, nil
}

func applyBoolFlag(cmd *cobra.Command, flagName string, cmdVal, topVal *bool) (valueSource, error) {
	f := cmd.Flags().Lookup(flagName)
	if f == nil {
		return sourceDefault, nil
	}
	if f.Changed {
		return sourceCLI, nil
	}
	envName := envVarForFlag(flagName)
	if raw, ok := lookupNonEmptyEnv(envName); ok {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return sourceDefault, fmt.Errorf("invalid value for %s %q: %w", envName, raw, err)
		}
		return sourceEnv, setFlagWithoutChanged(f, strconv.FormatBool(parsed))
	}
	if cmdVal != nil {
		return sourceCmdYAML, setFlagWithoutChanged(f, strconv.FormatBool(*cmdVal))
	}
	if topVal != nil {
		return sourceTopYAML, setFlagWithoutChanged(f, strconv.FormatBool(*topVal))
	}
	return sourceDefault, nil
}

func applyIntFlag(cmd *cobra.Command, flagName string, cmdVal, topVal *int) (valueSource, error) {
	f := cmd.Flags().Lookup(flagName)
	if f == nil {
		return sourceDefault, nil
	}
	if f.Changed {
		return sourceCLI, nil
	}
	envName := envVarForFlag(flagName)
	if raw, ok := lookupNonEmptyEnv(envName); ok {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return sourceDefault, fmt.Errorf("invalid value for %s %q: %w", envName, raw, err)
		}
		return sourceEnv, setFlagWithoutChanged(f, strconv.Itoa(parsed))
	}
	if cmdVal != nil {
		return sourceCmdYAML, setFlagWithoutChanged(f, strconv.Itoa(*cmdVal))
	}
	if topVal != nil {
		return sourceTopYAML, setFlagWithoutChanged(f, strconv.Itoa(*topVal))
	}
	return sourceDefault, nil
}

func applyStringSliceFlag(cmd *cobra.Command, flagName string, cmdVal, topVal *config.StringList) (valueSource, error) {
	f := cmd.Flags().Lookup(flagName)
	if f == nil {
		return sourceDefault, nil
	}
	if f.Changed {
		return sourceCLI, nil
	}
	if raw, ok := lookupNonEmptyEnv(envVarForFlag(flagName)); ok {
		parts := strings.Split(raw, ",")
		items := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				items = append(items, trimmed)
			}
		}
		if len(items) > 0 {
			return sourceEnv, setSliceFlagWithoutChanged(f, items)
		}
	}
	if cmdVal != nil {
		return sourceCmdYAML, setSliceFlagWithoutChanged(f, []string(*cmdVal))
	}
	if topVal != nil {
		return sourceTopYAML, setSliceFlagWithoutChanged(f, []string(*topVal))
	}
	return sourceDefault, nil
}

func setFlagWithoutChanged(f *pflag.Flag, val string) error {
	if err := f.Value.Set(val); err != nil {
		return fmt.Errorf("setting flag --%s: %w", f.Name, err)
	}
	if isRequiredFlag(f) && strings.TrimSpace(val) != "" {
		f.Changed = true
	}
	return nil
}

func setSliceFlagWithoutChanged(f *pflag.Flag, vals []string) error {
	if sv, ok := f.Value.(pflag.SliceValue); ok {
		if err := sv.Replace(vals); err != nil {
			return fmt.Errorf("setting flag --%s: %w", f.Name, err)
		}
	} else {
		if err := f.Value.Set(strings.Join(vals, ",")); err != nil {
			return fmt.Errorf("setting flag --%s: %w", f.Name, err)
		}
	}
	if isRequiredFlag(f) && len(vals) > 0 {
		f.Changed = true
	}
	return nil
}

func isRequiredFlag(f *pflag.Flag) bool {
	req, ok := f.Annotations[cobra.BashCompOneRequiredFlag]
	return ok && len(req) > 0 && req[0] == "true"
}
