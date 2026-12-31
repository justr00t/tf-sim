package parser

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
	"github.com/justr00t/tf-sim/internal/model"
)

const planFileBufferSize = 64 * 1024

type rawResourceChange struct {
	Address       string     `json:"address"`
	ModuleAddress string     `json:"module_address"`
	Type          string     `json:"type"`
	Name          string     `json:"name"`
	ProviderName  string     `json:"provider_name"`
	Change        *rawChange `json:"change"`
}

type rawChange struct {
	Actions      []string        `json:"actions"`
	Before       json.RawMessage `json:"before"`
	After        json.RawMessage `json:"after"`
	AfterUnknown json.RawMessage `json:"after_unknown"`
}

// Ensure Parser strictly implements model.PlanParser
var _ model.PlanParser = (*Parser)(nil)

// Parser handles streaming parsing of Terraform JSON plans and provider schemas.
type Parser struct {
	includeNoOp bool
	includeRead bool
}

// Option configures Parser behavior.
type Option func(*Parser)

// WithIncludeNoOp configures the parser to retain no-op resource changes.
func WithIncludeNoOp(include bool) Option {
	return func(p *Parser) {
		p.includeNoOp = include
	}
}

// WithIncludeRead configures the parser to retain read (data source) resource changes.
func WithIncludeRead(include bool) Option {
	return func(p *Parser) {
		p.includeRead = include
	}
}

// NewParser creates a new Parser with the provided options.
func NewParser(opts ...Option) *Parser {
	p := &Parser{
		includeNoOp: false,
		includeRead: false,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// ParsePlanFile opens the specified plan file and parses it into a PlanSnapshot.
func (p *Parser) ParsePlanFile(ctx context.Context, path string, repoName string) (*model.PlanSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat plan file %s: %w", path, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("path is a directory, not a file: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open plan file %s: %w", path, err)
	}
	defer f.Close()

	return p.ParsePlanReader(ctx, bufio.NewReaderSize(f, planFileBufferSize), repoName, path)
}

// ParsePlanReader streams and parses a Terraform JSON plan from an io.Reader.
func (p *Parser) ParsePlanReader(ctx context.Context, r io.Reader, repoName, sourcePath string) (*model.PlanSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(r)

	// The root of a terraform plan JSON is an object: '{'
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("read initial plan token: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("expected object delimiter '{', got %v", tok)
	}

	var tfVer string
	var skipBuf json.RawMessage
	resourceChanges := make([]model.ResourceChange, 0)

	for dec.More() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("read object key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("expected string key, got %v", keyTok)
		}

		switch key {
		case "terraform_version":
			if err := dec.Decode(&tfVer); err != nil {
				return nil, fmt.Errorf("decode terraform_version: %w", err)
			}
		case "resource_changes":
			arrTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("read resource_changes array token: %w", err)
			}
			arrDelim, ok := arrTok.(json.Delim)
			if !ok || arrDelim != '[' {
				return nil, fmt.Errorf("expected array delimiter '[', got %v", arrTok)
			}

			for dec.More() {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				default:
				}

				var rc rawResourceChange
				if err := dec.Decode(&rc); err != nil {
					return nil, fmt.Errorf("decode resource_change: %w", err)
				}

				if rc.Change == nil || !p.shouldIncludeActions(rc.Change.Actions) {
					continue
				}

				actions := rc.Change.Actions
				if actions == nil {
					actions = []string{}
				}

				before, err := decodeObjectMap(rc.Change.Before)
				if err != nil {
					return nil, fmt.Errorf("decode resource_change before: %w", err)
				}
				after, err := decodeObjectMap(rc.Change.After)
				if err != nil {
					return nil, fmt.Errorf("decode resource_change after: %w", err)
				}
				afterUnknown, err := decodeAfterUnknown(rc.Change.AfterUnknown)
				if err != nil {
					return nil, fmt.Errorf("decode resource_change after_unknown: %w", err)
				}

				change := model.ResourceChange{
					Address:       rc.Address,
					ModuleAddress: rc.ModuleAddress,
					Type:          rc.Type,
					Name:          rc.Name,
					ProviderName:  rc.ProviderName,
					Actions:       actions,
					Before:        before,
					After:         after,
					AfterUnknown:  afterUnknown,
				}
				resourceChanges = append(resourceChanges, change)
			}

			closingArrTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("read closing resource_changes delimiter: %w", err)
			}
			if d, ok := closingArrTok.(json.Delim); !ok || d != ']' {
				return nil, fmt.Errorf("expected closing array delimiter ']', got %v", closingArrTok)
			}

		default:
			if err := skipValue(dec, &skipBuf); err != nil {
				return nil, fmt.Errorf("skip value for key %q: %w", key, err)
			}
		}
	}

	closingObjTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("read closing object delimiter: %w", err)
	}
	if d, ok := closingObjTok.(json.Delim); !ok || d != '}' {
		return nil, fmt.Errorf("expected closing object delimiter '}', got %v", closingObjTok)
	}

	var snapshotID string
	base := ""
	if sourcePath != "" {
		base = strings.TrimSuffix(filepath.Base(sourcePath), filepath.Ext(sourcePath))
	}
	if repoName != "" && base != "" {
		snapshotID = fmt.Sprintf("%s-%s", repoName, base)
	} else if repoName != "" {
		snapshotID = repoName
	} else if base != "" {
		snapshotID = base
	} else {
		snapshotID = "snapshot"
	}

	return &model.PlanSnapshot{
		SnapshotID:      snapshotID,
		RepoName:        repoName,
		TerraformVer:    tfVer,
		SourcePath:      sourcePath,
		ResourceChanges: resourceChanges,
	}, nil
}

const maxAfterUnknownDepth = 512

func normalizeAfterUnknown(v any) any {
	norm, ok := walkNormalizeAfterUnknown(v, 0)
	if !ok {
		return nil
	}
	return norm
}

func walkNormalizeAfterUnknown(v any, depth int) (any, bool) {
	if depth > maxAfterUnknownDepth {
		return nil, false
	}
	switch val := v.(type) {
	case nil:
		return nil, true
	case bool:
		return val, true
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, child := range val {
			if normChild, ok := walkNormalizeAfterUnknown(child, depth+1); ok {
				out[k] = normChild
			}
		}
		return out, true
	case []any:
		out := make([]any, 0, len(val))
		for _, elem := range val {
			if normElem, ok := walkNormalizeAfterUnknown(elem, depth+1); ok {
				out = append(out, normElem)
			}
		}
		return out, true
	default:
		return nil, false
	}
}

func (p *Parser) shouldIncludeActions(actions []string) bool {
	if len(actions) == 1 {
		switch actions[0] {
		case string(tfjson.ActionNoop):
			return p.includeNoOp
		case string(tfjson.ActionRead):
			return p.includeRead
		}
	}
	return true
}

func decodeObjectMap(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, nil
	}
	var m map[string]any
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func decodeAfterUnknown(raw json.RawMessage) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if bytes.Equal(trimmed, []byte("true")) {
		return true, nil
	}
	if bytes.Equal(trimmed, []byte("false")) {
		return false, nil
	}
	var v any
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return nil, err
	}
	return normalizeAfterUnknown(v), nil
}

// skipValue discards the next complete JSON value from the stream using a reusable
// json.RawMessage buffer so JSON syntax is validated without boxing each primitive token.
func skipValue(dec *json.Decoder, buf *json.RawMessage) error {
	*buf = (*buf)[:0]
	return dec.Decode(buf)
}
