package safeio

import (
	"fmt"
	"io"
	"math"
	"os"
	"strings"
)

// ReadRegularFileCapped safely reads a regular, non-symlink file from disk up to maxBytes.
// It rejects empty paths, negative size limits, symlinks, directories, and non-regular files,
// verifies os.SameFile between os.Lstat and the opened file descriptor, and enforces maxBytes
// using io.LimitReader.
func ReadRegularFileCapped(path, label string, maxBytes int64) ([]byte, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		label = "file"
	}

	cleaned := strings.TrimSpace(path)
	if cleaned == "" {
		return nil, fmt.Errorf("%s file path cannot be empty", label)
	}
	if maxBytes < 0 {
		return nil, fmt.Errorf("invalid %s max file size %d: must be non-negative", label, maxBytes)
	}

	lfi, err := os.Lstat(cleaned)
	if err != nil {
		return nil, fmt.Errorf("stat %s path %q: %w", label, cleaned, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s path %q is a symlink", label, cleaned)
	}
	if lfi.IsDir() {
		return nil, fmt.Errorf("%s path %q is a directory", label, cleaned)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s path %q is not a regular file", label, cleaned)
	}

	f, err := os.Open(cleaned)
	if err != nil {
		return nil, fmt.Errorf("open %s file %q: %w", label, cleaned, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened %s file %q: %w", label, cleaned, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s path %q is not a regular file", label, cleaned)
	}
	if !os.SameFile(lfi, fi) {
		return nil, fmt.Errorf("%s path %q changed during open", label, cleaned)
	}

	readLimit := maxBytes
	if readLimit < math.MaxInt64 {
		readLimit++
	}

	data, err := io.ReadAll(io.LimitReader(f, readLimit))
	if err != nil {
		return nil, fmt.Errorf("read %s file %q: %w", label, cleaned, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s file %q exceeds maximum allowed size of %d bytes", label, cleaned, maxBytes)
	}
	return data, nil
}
