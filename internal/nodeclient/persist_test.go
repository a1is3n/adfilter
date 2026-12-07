package nodeclient

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/state"
)

func TestPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m := state.NewModel()
	m.Apply(&state.Delta{Version: 12, Full: true, Settings: &state.Settings{DefaultPolicy: 1},
		Policies: []filter.Policy{{ID: 1, Name: "Varsayılan"}}})
	if err := SaveModel(path, m); err != nil {
		t.Fatal(err)
	}
	got, savedAt, err := LoadModel(path)
	if err != nil || got.Version != 12 || got.Policies[1].Name != "Varsayılan" || savedAt.IsZero() {
		t.Fatalf("yükleme: %+v %v", got, err)
	}
	if _, _, err := LoadModel(filepath.Join(t.TempDir(), "yok")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("olmayan dosya: %v", err)
	}

	data, _ := os.ReadFile(path)
	for name, bad := range map[string][]byte{
		"içerik değişti": bytes.Replace(data, []byte("Varsay"), []byte("Kurcal"), 1),
		"yarım dosya":    data[:len(data)/2],
		"boş":            {},
	} {
		os.WriteFile(path, bad, 0o600)
		if _, _, err := LoadModel(path); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: ErrCorrupt bekleniyordu: %v", name, err)
		}
	}
}
