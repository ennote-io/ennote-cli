// Package registry resolves an export file to a concrete importer.
package registry

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/ennote-io/ennote-cli/internal/importers"
	"github.com/ennote-io/ennote-cli/internal/importers/bitwarden"
	"github.com/ennote-io/ennote-cli/internal/importers/csvutil"
	"github.com/ennote-io/ennote-cli/internal/importers/generic"
	"github.com/ennote-io/ennote-cli/internal/importers/jsonutil"
	"github.com/ennote-io/ennote-cli/internal/importers/lastpass"
	"github.com/ennote-io/ennote-cli/internal/importers/onepassword"
)

// fileDetectors holds importers that identify their own container format, tried
// in order before any CSV header sniff. Append new container formats here.
var fileDetectors = []importers.FileDetector{onepassword.NewPUXImporter()}

// strictCSVProviders holds providers whose MatchHeaders requires a
// provider-specific header signature, tried in order before the fallback.
// Precedence comes from this list versus csvFallbackProvider, never from
// position within one slice.
var strictCSVProviders = []importers.Provider{
	onepassword.NewCSVImporter(),
	lastpass.NewCSVImporter(),
	bitwarden.NewCSVImporter(),
}

// strictJSONProviders holds providers whose MatchKeys requires a
// provider-specific top-level key signature, tried in order before the
// fallback. Empty for now: add a vendor's JSONProvider here when one is
// needed, ahead of jsonFallbackProvider.
var strictJSONProviders []importers.JSONProvider

// jsonFallbackProvider is the terminal JSON provider, tried only after every
// strict provider declines.
var jsonFallbackProvider importers.JSONProvider = generic.NewJSONImporter()

// csvFallbackProvider is the terminal CSV provider, tried only after every
// strict provider declines. Exactly one provider occupies this slot.
var csvFallbackProvider importers.Provider = generic.NewCSVImporter()

// GetImporter resolves the importer for an export in a single pass, reading the
// header at most once.
func GetImporter(format importers.Format, r io.ReaderAt, size int64, filePath string) (importers.Importer, error) {
	switch format {
	case importers.Format1PUX:
		return onepassword.NewPUXImporter(), nil
	case importers.FormatCSV:
		return SniffCSVProvider(r, size)
	case importers.FormatJSON:
		return SniffJSONProvider(r, size)
	case importers.FormatAuto, "":
		return detectImporter(r, size, filePath)
	default:
		return nil, fmt.Errorf("%w: %s", importers.ErrUnsupportedFormat, format)
	}
}

// SniffCSVProvider identifies the provider that owns a CSV export from its
// header row
func SniffCSVProvider(r io.ReaderAt, size int64) (importers.Provider, error) {
	headers, err := csvutil.ReadHeader(r, size)
	if err != nil {
		return nil, err
	}

	if provider := matchProvider(headers, strictCSVProviders, csvFallbackProvider); provider != nil {
		return provider, nil
	}

	return nil, fmt.Errorf("%w: headers %v match no known provider", importers.ErrUnknownCSVFormat, headers)
}

// SniffJSONProvider identifies the provider that owns a JSON export from its
// top-level keys.
func SniffJSONProvider(r io.ReaderAt, size int64) (importers.JSONProvider, error) {
	doc, err := jsonutil.Decode(r, size)
	if err != nil {
		return nil, err
	}
	keys := jsonutil.TopLevelKeys(doc)

	if provider := matchJSONProvider(keys, strictJSONProviders, jsonFallbackProvider); provider != nil {
		return provider, nil
	}

	return nil, fmt.Errorf("%w: keys %v match no known provider", importers.ErrUnknownJSONFormat, keys)
}

// matchJSONProvider resolves a JSON export's provider from its top-level keys:
// a strict provider always outranks the fallback.
func matchJSONProvider(keys []string, strict []importers.JSONProvider, fallback importers.JSONProvider) importers.JSONProvider {
	for _, provider := range strict {
		if provider.MatchKeys(keys) {
			return provider
		}
	}
	if fallback != nil && fallback.MatchKeys(keys) {
		return fallback
	}
	return nil
}

// looksLikeJSON reports whether the first non-whitespace byte past an
// optional UTF-8 BOM opens a JSON object or array. It is a cheap filter, not a
// validity check: SniffJSONProvider still fully decodes the document.
func looksLikeJSON(r io.ReaderAt, size int64) bool {
	const peekWindow = 64
	buf := make([]byte, min(size, peekWindow))
	if _, err := r.ReadAt(buf, 0); err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	buf = bytes.TrimPrefix(buf, []byte("\xEF\xBB\xBF"))
	trimmed := bytes.TrimLeft(buf, " \t\r\n")
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

// matchProvider applies the precedence rule: a strict provider always outranks
// the fallback.
func matchProvider(headers []string, strict []importers.Provider, fallback importers.Provider) importers.Provider {
	for _, provider := range strict {
		if provider.MatchHeaders(headers) {
			return provider
		}
	}
	if fallback != nil && fallback.MatchHeaders(headers) {
		return fallback
	}
	return nil
}

func detectImporter(r io.ReaderAt, size int64, filePath string) (importers.Importer, error) {
	name := filepath.Base(filePath)
	for _, detector := range fileDetectors {
		if detector.MatchFile(r, size, name) {
			return detector, nil
		}
	}

	// A document opening with '{' or '[' will never pass as a CSV header row,
	// so resolve or fail it as JSON directly rather than falling through to a
	// worse CSV error.
	if looksLikeJSON(r, size) {
		return SniffJSONProvider(r, size)
	}

	provider, err := SniffCSVProvider(r, size)
	if err == nil {
		return provider, nil
	}
	if errors.Is(err, importers.ErrEmptyExport) {
		return nil, err
	}

	return nil, fmt.Errorf("%w: could not auto-detect the format of %s", importers.ErrUnsupportedFormat, name)
}
