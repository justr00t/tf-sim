package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	// MaxDataFileBytes is the per-file size cap for external OPA data files (2 MiB).
	MaxDataFileBytes int64 = 2 << 20
	// MaxTotalDataBytes is the cumulative payload cap across all loaded external OPA data files (16 MiB).
	MaxTotalDataBytes int64 = 16 << 20
)

// LoadData loads external JSON (.json) and YAML (.yaml, .yml) data files from the
// provided file and directory paths, recursively walking directories in deterministic
// lexical order, and merges them into a single OPA-compatible root map[string]any tree.
//
// Security and correctness guardrails:
//   - Rejects symlinks both on top-level paths and while walking directories.
//   - Enforces per-file (MaxDataFileBytes) and total (MaxTotalDataBytes) byte caps.
//   - Fails closed on malformed JSON/YAML, non-object top-level documents, multi-document YAML,
//     non-finite floats (NaN/Inf), and key collisions across distinct files.
func LoadData(paths []string) (map[string]any, error) {
	return loadDataWithLimits(paths, MaxDataFileBytes, MaxTotalDataBytes)
}

func loadDataWithLimits(paths []string, maxFileBytes, maxTotalBytes int64) (map[string]any, error) {
	cleanedPaths := make([]string, 0, len(paths))
	for _, p := range paths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			cleanedPaths = append(cleanedPaths, trimmed)
		}
	}
	if len(cleanedPaths) == 0 {
		return nil, nil
	}

	seen := make(map[string]bool)
	var orderedFiles []string
	for _, rawPath := range cleanedPaths {
		discovered, err := discoverDataFiles(rawPath)
		if err != nil {
			return nil, err
		}
		for _, f := range discovered {
			dedupKey := canonicalFileKey(f)
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true
			orderedFiles = append(orderedFiles, f)
		}
	}

	if len(orderedFiles) == 0 {
		return nil, fmt.Errorf("no .json, .yaml, or .yml data files loaded")
	}

	merged := make(map[string]any)
	origins := make(map[string]string)
	var totalBytes int64

	for _, filePath := range orderedFiles {
		raw, err := readDataFileCapped(filePath, maxFileBytes)
		if err != nil {
			return nil, err
		}
		totalBytes += int64(len(raw))
		if totalBytes > maxTotalBytes {
			return nil, fmt.Errorf("external data payload exceeds maximum total size of %d bytes while loading %q", maxTotalBytes, filePath)
		}

		doc, err := parseDataDocument(raw, filePath)
		if err != nil {
			return nil, err
		}

		if err := mergeDataMaps(merged, doc, "", filePath, origins); err != nil {
			return nil, err
		}
	}

	return merged, nil
}

func isSupportedDataExt(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".json", ".yaml", ".yml":
		return true
	default:
		return false
	}
}

func discoverDataFiles(rawPath string) ([]string, error) {
	lfi, err := os.Lstat(rawPath)
	if err != nil {
		return nil, fmt.Errorf("stat data path %q: %w", rawPath, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("data path %q is a symlink", rawPath)
	}

	if !lfi.IsDir() {
		if !lfi.Mode().IsRegular() {
			return nil, fmt.Errorf("data path %q is not a regular file", rawPath)
		}
		if !isSupportedDataExt(rawPath) {
			return nil, fmt.Errorf("unsupported data file extension %q for %q: expected .json, .yaml, or .yml", filepath.Ext(rawPath), rawPath)
		}
		return []string{rawPath}, nil
	}

	var dataFiles []string
	err = filepath.WalkDir(rawPath, func(walkPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("data path %q is a symlink", walkPath)
		}
		if !d.IsDir() && isSupportedDataExt(walkPath) {
			dataFiles = append(dataFiles, walkPath)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking data directory %q: %w", rawPath, err)
	}

	if len(dataFiles) == 0 {
		return nil, fmt.Errorf("data directory %q contains no .json, .yaml, or .yml files", rawPath)
	}

	slices.Sort(dataFiles)
	return dataFiles, nil
}

func readDataFileCapped(filePath string, maxFileBytes int64) ([]byte, error) {
	lfi, err := os.Lstat(filePath)
	if err != nil {
		return nil, fmt.Errorf("stat data file %q: %w", filePath, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("data path %q is a symlink", filePath)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("data path %q is not a regular file", filePath)
	}

	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open data file %q: %w", filePath, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened data file %q: %w", filePath, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("data path %q is not a regular file", filePath)
	}
	if !os.SameFile(lfi, fi) {
		return nil, fmt.Errorf("data path %q changed during open", filePath)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read data file %q: %w", filePath, err)
	}
	if int64(len(data)) > maxFileBytes {
		return nil, fmt.Errorf("data file %q exceeds maximum allowed size of %d bytes", filePath, maxFileBytes)
	}
	return data, nil
}

func parseDataDocument(raw []byte, filePath string) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("data file %q is empty", filePath)
	}

	ext := strings.ToLower(filepath.Ext(filePath))
	var parsed any

	if ext == ".json" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err != nil {
			return nil, fmt.Errorf("parsing JSON data file %q: %w", filePath, err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("parsing JSON data file %q: unexpected trailing content", filePath)
		}
	} else {
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		if err := dec.Decode(&parsed); err != nil {
			return nil, fmt.Errorf("parsing YAML data file %q: %w", filePath, err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("parsing YAML data file %q: multiple YAML documents are not supported", filePath)
		}
	}

	normalized, err := normalizeDataValue(parsed, filePath)
	if err != nil {
		return nil, err
	}

	obj, ok := normalized.(map[string]any)
	if !ok || obj == nil {
		return nil, fmt.Errorf("data file %q must contain a top-level JSON/YAML object", filePath)
	}
	return obj, nil
}

func normalizeDataValue(v any, filePath string) (any, error) {
	switch val := v.(type) {
	case nil, bool, string, json.Number, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return val, nil
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return nil, fmt.Errorf("data file %q contains non-finite float value %v", filePath, val)
		}
		return val, nil
	case float32:
		if math.IsNaN(float64(val)) || math.IsInf(float64(val), 0) {
			return nil, fmt.Errorf("data file %q contains non-finite float value %v", filePath, val)
		}
		return float64(val), nil
	case time.Time:
		if val.Nanosecond() != 0 {
			return val.Format(time.RFC3339Nano), nil
		}
		return val.Format(time.RFC3339), nil
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			normElem, err := normalizeDataValue(elem, filePath)
			if err != nil {
				return nil, err
			}
			out[i] = normElem
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			normElem, err := normalizeDataValue(elem, filePath)
			if err != nil {
				return nil, err
			}
			out[k] = normElem
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(val))
		for rawK, elem := range val {
			k := fmt.Sprint(rawK)
			if _, exists := out[k]; exists {
				return nil, fmt.Errorf("data file %q contains duplicate stringified map key %q", filePath, k)
			}
			normElem, err := normalizeDataValue(elem, filePath)
			if err != nil {
				return nil, err
			}
			out[k] = normElem
		}
		return out, nil
	default:
		return nil, fmt.Errorf("data file %q contains unsupported value type %T", filePath, v)
	}
}

func mergeDataMaps(dst, src map[string]any, prefix, srcFile string, origins map[string]string) error {
	keys := make([]string, 0, len(src))
	for k := range src {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		fullPath := k
		if prefix != "" {
			fullPath = prefix + "." + k
		}
		srcVal := src[k]

		existing, exists := dst[k]
		if !exists {
			dst[k] = srcVal
			recordOrigins(srcVal, fullPath, srcFile, origins)
			continue
		}

		existingMap, existingIsMap := existing.(map[string]any)
		srcMap, srcIsMap := srcVal.(map[string]any)
		if existingIsMap && srcIsMap {
			if err := mergeDataMaps(existingMap, srcMap, fullPath, srcFile, origins); err != nil {
				return err
			}
			continue
		}

		prevFile := origins[fullPath]
		return fmt.Errorf("data key conflict at %q between %q and %q", fullPath, prevFile, srcFile)
	}

	return nil
}

func recordOrigins(v any, fullPath, srcFile string, origins map[string]string) {
	if _, exists := origins[fullPath]; !exists {
		origins[fullPath] = srcFile
	}
	if m, ok := v.(map[string]any); ok {
		for k, child := range m {
			recordOrigins(child, fullPath+"."+k, srcFile, origins)
		}
	}
}
