package nodeclient

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/a1is3n/adfilter/internal/state"
)

// listIndexFile, kategori adlarını diskteki liste özetlerine eşler. Kalıcı
// snapshot (state.json) okunamadığında da acil durum yapılandırmasının
// "cached" kategorileri bu dosya üzerinden diskteki listeleri bulur.
const listIndexFile = "index.json"

func (c *Client) listIndexPath() string { return filepath.Join(c.lists.Dir, listIndexFile) }

// saveListIndex m'deki ve diskte bulunan listelerin ad → özet eşlemesini yazar.
func (c *Client) saveListIndex(m *state.Model) error {
	idx := map[string]string{}
	for _, cat := range m.Categories {
		if cat.SHA256 != "" && c.lists.Has(cat.SHA256) {
			idx[strings.ToLower(cat.Name)] = cat.SHA256
		}
	}
	data, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	tmp := c.listIndexPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, c.listIndexPath())
}

// OpenCached kontrol düzleminden en son alınan ve diskte duran name
// kategorisinin listesini açar (config.CachedLists). Yoksa fs.ErrNotExist.
func (c *Client) OpenCached(name string) (io.ReadCloser, error) {
	data, err := os.ReadFile(c.listIndexPath())
	if err != nil {
		return nil, err
	}
	var idx map[string]string
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, fmt.Errorf("%s: %w", listIndexFile, err)
	}
	sha, ok := idx[strings.ToLower(name)]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return c.lists.OpenList(sha)
}
