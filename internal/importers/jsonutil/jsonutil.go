// Package jsonutil provides the shared decode-and-sniff primitives JSON
// importers use to identify and parse an export document.
package jsonutil

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/ennote-io/ennote-cli/internal/importers"
)

// Decode reads the full export and unmarshals it into a generic JSON value
// (map[string]any, []any, or a scalar). Empty or whitespace-only input
// returns importers.ErrEmptyExport.
func Decode(r io.ReaderAt, size int64) (any, error) {
	if size <= 0 {
		return nil, importers.ErrEmptyExport
	}

	raw, err := io.ReadAll(io.NewSectionReader(r, 0, size))
	if err != nil {
		return nil, fmt.Errorf("failed to read JSON export: %w", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, importers.ErrEmptyExport
	}

	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid JSON export: %w", err)
	}
	return doc, nil
}

// TopLevelKeys returns the sorted top-level keys of doc if it is a JSON
// object, or nil if it is an array or scalar. Providers use nil as the signal
// that a document is not object-shaped.
func TopLevelKeys(doc any) []string {
	obj, ok := doc.(map[string]any)
	if !ok {
		return nil
	}

	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
