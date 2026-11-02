package generic

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/ennote-io/ennote-cli/internal/importers"
	"github.com/ennote-io/ennote-cli/internal/importers/jsonutil"
)

var _ importers.JSONProvider = (*JSONImporter)(nil)

// defaultJSONName is used when the export carries no usable file name.
const defaultJSONName = "JSON Import"

// JSONImporter is the terminal fallback for JSON exports no dedicated
// provider claims. It has no knowledge of any vendor schema: it flattens the
// whole document into a single KEYS_VALUES secret, one entry per top-level
// key, so that any JSON file produces something importable.
type JSONImporter struct{}

func NewJSONImporter() *JSONImporter {
	return &JSONImporter{}
}

// ProviderName identifies the resolved source format for CLI output.
func (p *JSONImporter) ProviderName() string {
	return "Generic JSON"
}

// SupportsVaultFilter reports false: a generic JSON document has no vault or
// folder concept.
func (p *JSONImporter) SupportsVaultFilter() bool {
	return false
}

// MatchKeys accepts any JSON object: this is the terminal fallback, so it
// only rejects documents that are not object-shaped (nil keys).
func (p *JSONImporter) MatchKeys(keys []string) bool {
	return keys != nil
}

// Parse decodes the whole document and flattens its top-level keys into one
// KEYS_VALUES secret. Nested objects and arrays are preserved as compact JSON
// text rather than being recursively flattened.
func (p *JSONImporter) Parse(r io.ReaderAt, size int64, opts importers.ImportOptions) (*importers.ImportResult, error) {
	doc, err := jsonutil.Decode(r, size)
	if err != nil {
		return nil, err
	}

	obj, ok := doc.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: top-level JSON must be an object", importers.ErrUnknownJSONFormat)
	}
	if len(obj) == 0 {
		return nil, importers.ErrEmptyExport
	}

	kv := make(map[string]string, len(obj))
	for k, v := range obj {
		kv[k] = importers.FlattenValue(v)
	}

	if !hasNonEmptyKey(kv) {
		return nil, importers.ErrEmptyExport
	}

	name := secretName(opts.FileName)
	payload, warnings, err := importers.BuildKeysValues(name, kv)
	if err != nil {
		return &importers.ImportResult{Warnings: warnings}, err
	}

	return &importers.ImportResult{
		Secrets: []importers.ImportedSecret{{
			Name:    name,
			Type:    importers.TypeKeysValues,
			Payload: payload,
		}},
		Warnings: warnings,
	}, nil
}

// secretName derives the resulting secret's title from the export file name,
// falling back to a fixed placeholder when none is available.
func secretName(fileName string) string {
	base := filepath.Base(strings.TrimSpace(fileName))
	ext := filepath.Ext(base)
	name := strings.TrimSuffix(base, ext)
	if name == "" || name == "." || name == string(filepath.Separator) {
		return defaultJSONName
	}
	return name
}

// hasNonEmptyKey reports whether kv holds at least one key BuildKeysValues
// would keep; an all-empty-key document has nothing left to import.
func hasNonEmptyKey(kv map[string]string) bool {
	for k := range kv {
		if strings.TrimSpace(k) != "" {
			return true
		}
	}
	return false
}
