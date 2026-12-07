package nodeclient

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/a1is3n/adfilter/internal/state"
)

const persistFormat = 1

// envelope, diskteki snapshot dosyasıdır. Model alanı ham JSON olarak tutulur
// ve SHA256 özeti bu ham baytlar üzerinden hesaplanır (bozulma tespiti için;
// imza değildir).
type envelope struct {
	Format  int             `json:"format"`
	SavedAt time.Time       `json:"saved_at"`
	SHA256  string          `json:"sha256"`
	Model   json.RawMessage `json:"model"`
}

// ErrCorrupt, dosya okunabildiği ama doğrulanamadığında döner.
var ErrCorrupt = errors.New("snapshot dosyası bozuk")

// SaveModel modeli atomik olarak (geçici dosya + fsync + rename) yazar.
func SaveModel(path string, m *state.Model) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	data, err := json.Marshal(envelope{Format: persistFormat, SavedAt: time.Now().UTC(),
		SHA256: hex.EncodeToString(sum[:]), Model: raw})
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// LoadModel diskteki modeli okur ve özetini doğrular.
func LoadModel(path string) (*state.Model, time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if env.Format != persistFormat {
		return nil, time.Time{}, fmt.Errorf("%w: bilinmeyen biçim %d", ErrCorrupt, env.Format)
	}
	sum := sha256.Sum256(env.Model)
	if hex.EncodeToString(sum[:]) != env.SHA256 {
		return nil, time.Time{}, fmt.Errorf("%w: özet uyuşmuyor", ErrCorrupt)
	}
	m := state.NewModel()
	if err := json.Unmarshal(env.Model, m); err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return m, env.SavedAt, nil
}
