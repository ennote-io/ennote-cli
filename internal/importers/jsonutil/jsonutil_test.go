package jsonutil

import (
	"errors"
	"strings"
	"testing"

	"github.com/ennote-io/ennote-cli/internal/importers"
)

func TestDecodeEmptyInput(t *testing.T) {
	for _, data := range []string{"", "   \n\t  "} {
		r := strings.NewReader(data)
		if _, err := Decode(r, int64(len(data))); !errors.Is(err, importers.ErrEmptyExport) {
			t.Fatalf("Decode(%q) error = %v, want ErrEmptyExport", data, err)
		}
	}
}

func TestDecodeZeroSize(t *testing.T) {
	r := strings.NewReader("")
	if _, err := Decode(r, 0); !errors.Is(err, importers.ErrEmptyExport) {
		t.Fatalf("error = %v, want ErrEmptyExport", err)
	}
}

func TestDecodeInvalidJSON(t *testing.T) {
	data := `{"name": "unterminated`
	r := strings.NewReader(data)
	if _, err := Decode(r, int64(len(data))); err == nil {
		t.Fatal("expected an error for malformed JSON")
	}
}

func TestDecodeObject(t *testing.T) {
	data := `{"name": "svc", "retries": 3}`
	r := strings.NewReader(data)

	doc, err := Decode(r, int64(len(data)))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	obj, ok := doc.(map[string]any)
	if !ok {
		t.Fatalf("decoded value is %T, want map[string]any", doc)
	}
	if obj["name"] != "svc" {
		t.Errorf("name = %v, want svc", obj["name"])
	}
}

func TestTopLevelKeysObject(t *testing.T) {
	keys := TopLevelKeys(map[string]any{"b": 1, "a": 2})
	want := []string{"a", "b"}
	if len(keys) != len(want) || keys[0] != want[0] || keys[1] != want[1] {
		t.Errorf("TopLevelKeys() = %v, want %v (sorted)", keys, want)
	}
}

func TestTopLevelKeysNonObject(t *testing.T) {
	for _, doc := range []any{[]any{1, 2}, "scalar", 42.0, nil} {
		if keys := TopLevelKeys(doc); keys != nil {
			t.Errorf("TopLevelKeys(%v) = %v, want nil", doc, keys)
		}
	}
}
