package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	// DefaultConfigYAML is the primary default configuration filename in the working directory.
	DefaultConfigYAML = ".tf-sim.yaml"
	// DefaultConfigYML is the alternate default configuration filename in the working directory.
	DefaultConfigYML = ".tf-sim.yml"

	// MaxConfigFileBytes is the maximum allowed config file size (2 MiB).
	MaxConfigFileBytes = 2 << 20
)

// StringList unmarshals either a single YAML string scalar or a YAML sequence of strings.
type StringList []string

// UnmarshalYAML implements yaml.Unmarshaler to accept either a scalar string or a sequence of strings.
func (s *StringList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.Tag == "!!null" {
			*s = nil
			return nil
		}
		var single string
		if err := value.Decode(&single); err != nil {
			return fmt.Errorf("expected string or list of strings: %w", err)
		}
		if strings.TrimSpace(single) == "" {
			*s = []string{}
			return nil
		}
		*s = []string{single}
		return nil
	case yaml.SequenceNode:
		var list []string
		if err := value.Decode(&list); err != nil {
			return fmt.Errorf("expected list of strings: %w", err)
		}
		if list == nil {
			list = []string{}
		}
		*s = list
		return nil
	default:
		return fmt.Errorf("expected string or list of strings")
	}
}

// Config represents the .tf-sim.yaml configuration schema with top-level shared defaults
// and optional per-command override blocks.
type Config struct {
	Policy         *StringList `yaml:"policy"`
	Pack           *StringList `yaml:"pack"`
	Format         *string     `yaml:"format"`
	FailOnSeverity *string     `yaml:"fail-on-severity"`
	IncludeNoOp    *bool       `yaml:"include-no-op"`
	Exceptions     *string     `yaml:"exceptions"`
	Schema         *string     `yaml:"schema"`

	Verify    *VerifyConfig    `yaml:"verify"`
	Eval      *EvalConfig      `yaml:"eval"`
	Backtest  *BacktestConfig  `yaml:"backtest"`
	Remediate *RemediateConfig `yaml:"remediate"`
	Scrub     *ScrubConfig     `yaml:"scrub"`
	Serve     *ServeConfig     `yaml:"serve"`
}

// VerifyConfig holds command-specific settings for `tf-sim verify`.
type VerifyConfig struct {
	Policy       *StringList `yaml:"policy"`
	Pack         *StringList `yaml:"pack"`
	Schema       *string     `yaml:"schema"`
	PassFixtures *StringList `yaml:"pass-fixtures"`
	FailFixtures *StringList `yaml:"fail-fixtures"`
	Format       *string     `yaml:"format"`
}

// EvalConfig holds command-specific settings for `tf-sim eval`.
type EvalConfig struct {
	Policy         *StringList `yaml:"policy"`
	Pack           *StringList `yaml:"pack"`
	Plan           *string     `yaml:"plan"`
	Repo           *string     `yaml:"repo"`
	Format         *string     `yaml:"format"`
	IncludeNoOp    *bool       `yaml:"include-no-op"`
	FailOnSeverity *string     `yaml:"fail-on-severity"`
	Exceptions     *string     `yaml:"exceptions"`
}

// BacktestConfig holds command-specific settings for `tf-sim backtest`.
type BacktestConfig struct {
	Policy         *StringList `yaml:"policy"`
	Pack           *StringList `yaml:"pack"`
	PlansDir       *string     `yaml:"plans-dir"`
	Concurrency    *int        `yaml:"concurrency"`
	Format         *string     `yaml:"format"`
	IncludeNoOp    *bool       `yaml:"include-no-op"`
	FailOnSeverity *string     `yaml:"fail-on-severity"`
	Exceptions     *string     `yaml:"exceptions"`
}

// RemediateConfig holds command-specific settings for `tf-sim remediate`.
type RemediateConfig struct {
	Policy         *StringList `yaml:"policy"`
	Pack           *StringList `yaml:"pack"`
	Plan           *string     `yaml:"plan"`
	TfDir          *string     `yaml:"tf-dir"`
	RepoRoot       *string     `yaml:"repo-root"`
	Repo           *string     `yaml:"repo"`
	Write          *bool       `yaml:"write"`
	IncludeSkipped *bool       `yaml:"include-skipped"`
	IncludeNoOp    *bool       `yaml:"include-no-op"`
	Exceptions     *string     `yaml:"exceptions"`
	Format         *string     `yaml:"format"`
}

// ScrubConfig holds command-specific settings for `tf-sim scrub`.
type ScrubConfig struct {
	Plan      *string     `yaml:"plan"`
	Out       *string     `yaml:"out"`
	RedactKey *StringList `yaml:"redact-key"`
	Pretty    *bool       `yaml:"pretty"`
}

// ServeConfig holds command-specific settings for `tf-sim serve` (and alias `ui`).
type ServeConfig struct {
	Addr         *string     `yaml:"addr"`
	Workspace    *string     `yaml:"workspace"`
	Policy       *string     `yaml:"policy"`
	Schema       *string     `yaml:"schema"`
	Corpus       *string     `yaml:"corpus"`
	PlansDir     *string     `yaml:"plans-dir"`
	Repos        *string     `yaml:"repos"`
	ReposDir     *string     `yaml:"repos-dir"`
	Workers      *int        `yaml:"workers"`
	AllowWrite   *bool       `yaml:"allow-write"`
	AllowedHosts *StringList `yaml:"allowed-hosts"`
}

// DiscoverPath looks for .tf-sim.yaml or .tf-sim.yml directly inside dir (without parent traversal).
// Uses os.Lstat so symlinks (including dangling ones) are detected rather than silently ignored.
// Returns an actionable error if both files exist.
// Returns ("", nil) if neither file exists.
func DiscoverPath(dir string) (string, error) {
	yamlPath := filepath.Join(dir, DefaultConfigYAML)
	ymlPath := filepath.Join(dir, DefaultConfigYML)

	yamlExists, err := pathExistsLstat(yamlPath)
	if err != nil {
		return "", fmt.Errorf("checking config file %q: %w", yamlPath, err)
	}
	ymlExists, err := pathExistsLstat(ymlPath)
	if err != nil {
		return "", fmt.Errorf("checking config file %q: %w", ymlPath, err)
	}

	if yamlExists && ymlExists {
		return "", fmt.Errorf("both %q and %q exist in %q: keep only one config file or specify --config", DefaultConfigYAML, DefaultConfigYML, dir)
	}
	if yamlExists {
		return yamlPath, nil
	}
	if ymlExists {
		return ymlPath, nil
	}
	return "", nil
}

func pathExistsLstat(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// LoadFile reads and strictly parses a .tf-sim.yaml configuration file from disk.
// Enforces regular non-symlink file checks, os.SameFile verification, and a 2 MiB size limit.
func LoadFile(filePath string) (*Config, error) {
	cleaned := strings.TrimSpace(filePath)
	if cleaned == "" {
		return nil, fmt.Errorf("config file path cannot be empty")
	}

	lfi, err := os.Lstat(cleaned)
	if err != nil {
		return nil, fmt.Errorf("stat config path %q: %w", cleaned, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("config path %q is a symlink", cleaned)
	}
	if lfi.IsDir() {
		return nil, fmt.Errorf("config path %q is a directory", cleaned)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("config path %q is not a regular file", cleaned)
	}

	f, err := os.Open(cleaned)
	if err != nil {
		return nil, fmt.Errorf("open config file %q: %w", cleaned, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened config file %q: %w", cleaned, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("config path %q is not a regular file", cleaned)
	}
	if !os.SameFile(lfi, fi) {
		return nil, fmt.Errorf("config path %q changed during open", cleaned)
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxConfigFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", cleaned, err)
	}
	if len(data) > MaxConfigFileBytes {
		return nil, fmt.Errorf("config file %q exceeds maximum allowed size of %d bytes", cleaned, MaxConfigFileBytes)
	}

	cfg, err := ParseBytes(data)
	if err != nil {
		return nil, fmt.Errorf("config file %q: %w", cleaned, err)
	}
	return cfg, nil
}

// ParseBytes parses raw YAML configuration bytes using strict unknown-field rejection
// and single-document validation. Empty or comment-only YAML returns an empty Config.
func ParseBytes(data []byte) (*Config, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return &Config{}, nil
	}

	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return &Config{}, nil
		}
		return nil, fmt.Errorf("parsing config YAML: %w", err)
	}

	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("parsing config YAML: multiple YAML documents are not supported")
	}

	return &cfg, nil
}
