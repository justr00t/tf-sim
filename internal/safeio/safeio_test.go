package safeio_test

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justr00t/tf-sim/internal/safeio"
)

func TestReadRegularFileCapped(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	sampleContent := []byte("hello safeio\n")
	samplePath := filepath.Join(tmpDir, "sample.txt")
	if err := os.WriteFile(samplePath, sampleContent, 0o600); err != nil {
		t.Fatal(err)
	}

	emptyPath := filepath.Join(tmpDir, "empty.txt")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name        string
		path        string
		label       string
		maxBytes    int64
		wantData    []byte
		wantErrSubs []string
		wantErrIs   error
	}{
		{
			name:     "ValidRead",
			path:     samplePath,
			label:    "config",
			maxBytes: 1024,
			wantData: sampleContent,
		},
		{
			name:     "ValidReadWithSurroundingWhitespacePath",
			path:     "  " + samplePath + "  ",
			label:    "config",
			maxBytes: 1024,
			wantData: sampleContent,
		},
		{
			name:     "ExactMaxBytesBoundary",
			path:     samplePath,
			label:    "data",
			maxBytes: int64(len(sampleContent)),
			wantData: sampleContent,
		},
		{
			name:     "ZeroMaxBytesWithEmptyFile",
			path:     emptyPath,
			label:    "data",
			maxBytes: 0,
			wantData: []byte{},
		},
		{
			name:        "MaxBytesPlusOneRejected",
			path:        samplePath,
			label:       "exceptions",
			maxBytes:    int64(len(sampleContent) - 1),
			wantErrSubs: []string{"exceptions file", "exceeds maximum allowed size of 12 bytes"},
		},
		{
			name:     "MaxInt64OverflowGuard",
			path:     samplePath,
			label:    "data",
			maxBytes: math.MaxInt64,
			wantData: sampleContent,
		},
		{
			name:        "EmptyPath",
			path:        "   ",
			label:       "config",
			maxBytes:    1024,
			wantErrSubs: []string{"config file path cannot be empty"},
		},
		{
			name:        "EmptyLabelDefaultsToFile",
			path:        "   ",
			label:       "  ",
			maxBytes:    1024,
			wantErrSubs: []string{"file file path cannot be empty"},
		},
		{
			name:        "InvalidNegativeMaxBytes",
			path:        samplePath,
			label:       "config",
			maxBytes:    -1,
			wantErrSubs: []string{"invalid config max file size -1"},
		},
		{
			name:        "MissingFile",
			path:        filepath.Join(tmpDir, "missing.yaml"),
			label:       "config",
			maxBytes:    1024,
			wantErrSubs: []string{"stat config path"},
			wantErrIs:   os.ErrNotExist,
		},
		{
			name:        "DirectoryRejected",
			path:        tmpDir,
			label:       "data",
			maxBytes:    1024,
			wantErrSubs: []string{"data path", "is a directory"},
		},
		{
			name:        "DirectoryRejectedWithEmptyLabel",
			path:        tmpDir,
			label:       "",
			maxBytes:    1024,
			wantErrSubs: []string{"file path", "is a directory"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := safeio.ReadRegularFileCapped(tc.path, tc.label, tc.maxBytes)
			if len(tc.wantErrSubs) > 0 || tc.wantErrIs != nil {
				if err == nil {
					t.Fatalf("expected error, got nil (data=%q)", got)
				}
				for _, sub := range tc.wantErrSubs {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
					t.Errorf("errors.Is(%v, %v) = false", err, tc.wantErrIs)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(got, tc.wantData) {
				t.Errorf("got %q, want %q", got, tc.wantData)
			}
		})
	}

	t.Run("SymlinkRejected", func(t *testing.T) {
		t.Parallel()
		linkPath := filepath.Join(tmpDir, "link.txt")
		if err := os.Symlink(samplePath, linkPath); err != nil {
			t.Skipf("os.Symlink not permitted in environment: %v", err)
		}
		_, err := safeio.ReadRegularFileCapped(linkPath, "config", 1024)
		if err == nil {
			t.Fatal("expected error for symlink path, got nil")
		}
		if !strings.Contains(err.Error(), "config path") || !strings.Contains(err.Error(), "is a symlink") {
			t.Errorf("unexpected symlink error: %v", err)
		}
	})
}
