package generic

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ennote-io/ennote-cli/internal/importers"
)

func parseJSON(t *testing.T, data string, opts importers.ImportOptions) *importers.ImportResult {
	t.Helper()

	result, err := NewJSONImporter().Parse(strings.NewReader(data), int64(len(data)), opts)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	return result
}

func jsonPayloadStrings(t *testing.T, secret importers.ImportedSecret) map[string]string {
	t.Helper()

	var decoded map[string]map[string]string
	if err := json.Unmarshal(secret.Payload, &decoded); err != nil {
		t.Fatalf("payload of %q is not a flat string object (%s): %v", secret.Name, secret.Payload, err)
	}
	return decoded["keysValues"]
}

func TestJSONImporter_FlattensTopLevelKeys(t *testing.T) {
	data := `{"secrets": [{"name": "a"}, {"name": "b"}], "token": "abc123", "retries": 3, "active": true}`
	result := parseJSON(t, data, importers.ImportOptions{FileName: "config.json"})

	if len(result.Secrets) != 1 {
		t.Fatalf("expected exactly one secret, got %d", len(result.Secrets))
	}

	secret := result.Secrets[0]
	if secret.Name != "config" {
		t.Errorf("Name = %q, want %q (derived from file name)", secret.Name, "config")
	}
	if secret.Type != importers.TypeKeysValues {
		t.Errorf("Type = %q, want %q", secret.Type, importers.TypeKeysValues)
	}

	kv := jsonPayloadStrings(t, secret)
	if kv["token"] != "abc123" {
		t.Errorf("token = %q, want abc123", kv["token"])
	}
	if kv["retries"] != "3" {
		t.Errorf("retries = %q, want 3", kv["retries"])
	}
	if kv["active"] != "true" {
		t.Errorf("active = %q, want true", kv["active"])
	}
	// A nested composite value is preserved as compact JSON text, not
	// recursively flattened into further keys.
	if want := `[{"name":"a"},{"name":"b"}]`; kv["secrets"] != want {
		t.Errorf("secrets = %q, want %q", kv["secrets"], want)
	}
}

func TestJSONImporter_NameFallsBackWithoutFileName(t *testing.T) {
	result := parseJSON(t, `{"token": "abc"}`, importers.ImportOptions{})
	if result.Secrets[0].Name != defaultJSONName {
		t.Errorf("Name = %q, want %q", result.Secrets[0].Name, defaultJSONName)
	}
}

func TestJSONImporter_NameStripsExtensionOnly(t *testing.T) {
	result := parseJSON(t, `{"token": "abc"}`, importers.ImportOptions{FileName: "/tmp/export.data.json"})
	if result.Secrets[0].Name != "export.data" {
		t.Errorf("Name = %q, want %q", result.Secrets[0].Name, "export.data")
	}
}

func TestJSONImporter_EmptyObjectIsEmptyExport(t *testing.T) {
	_, err := NewJSONImporter().Parse(strings.NewReader("{}"), 2, importers.ImportOptions{})
	if !errors.Is(err, importers.ErrEmptyExport) {
		t.Fatalf("error = %v, want ErrEmptyExport", err)
	}
}

func TestJSONImporter_AllEmptyKeysIsEmptyExport(t *testing.T) {
	data := `{"": "orphan", "   ": "whitespace"}`
	_, err := NewJSONImporter().Parse(strings.NewReader(data), int64(len(data)), importers.ImportOptions{})
	if !errors.Is(err, importers.ErrEmptyExport) {
		t.Fatalf("error = %v, want ErrEmptyExport", err)
	}
}

func TestJSONImporter_RejectsNonObjectTopLevel(t *testing.T) {
	data := `[1, 2, 3]`
	_, err := NewJSONImporter().Parse(strings.NewReader(data), int64(len(data)), importers.ImportOptions{})
	if !errors.Is(err, importers.ErrUnknownJSONFormat) {
		t.Fatalf("error = %v, want ErrUnknownJSONFormat", err)
	}
}

func TestJSONImporter_MatchKeys(t *testing.T) {
	p := NewJSONImporter()
	if !p.MatchKeys([]string{"anything"}) {
		t.Error("MatchKeys should accept any object-shaped document")
	}
	if p.MatchKeys(nil) {
		t.Error("MatchKeys should reject non-object documents (nil keys)")
	}
}

func TestJSONImporter_SupportsVaultFilter(t *testing.T) {
	if NewJSONImporter().SupportsVaultFilter() {
		t.Error("generic JSON has no vault/folder concept")
	}
}
