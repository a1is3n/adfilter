// Package blob, kategori domain listelerini içerik özetiyle (SHA256) adreslenen
// gzip dosyaları olarak saklar. API'de kalıcı depo, DNS düğümünde indirilen
// listelerin cache'i olarak kullanılır.
//
// Liste içeriği kanoniktir: normalleştirilmiş, sıralı, tekrarsız, satır başına
// bir domain ve her satır "\n" ile biter. Özet bu düz metnin SHA256'sıdır;
// böylece düğüm indirdiği içeriği bağımsız olarak doğrulayabilir.
package blob

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/domain"
)

var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidSHA özetin biçimini doğrular (dosya yolu enjeksiyonuna karşı).
func ValidSHA(s string) bool { return shaRe.MatchString(s) }

// ErrNotFound istenen özet depoda yoksa döner.
var ErrNotFound = errors.New("liste bulunamadı")

// Store bir dizindeki listelerdir.
type Store struct {
	Dir string
}

// New dizini oluşturur.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &Store{Dir: dir}, nil
}

func (s *Store) path(sha string) string { return filepath.Join(s.Dir, sha+".gz") }

// Canonical, okuyucudaki liste girdilerini (düz, hosts, adblock biçimleri)
// normalleştirip sıralı ve tekrarsız domain dilimine çevirir.
func Canonical(r io.Reader) ([]string, error) {
	var out []string
	if err := domain.ReadList(r, func(d string) { out = append(out, d) }); err != nil {
		return nil, err
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Put kanonik domain listesini saklar; özet ve domain sayısını döner.
func (s *Store) Put(domains []string) (sha string, count int, err error) {
	h := sha256.New()
	for _, d := range domains {
		io.WriteString(h, d)
		h.Write([]byte{'\n'})
	}
	sha = hex.EncodeToString(h.Sum(nil))
	if _, err := os.Stat(s.path(sha)); err == nil {
		return sha, len(domains), nil
	}
	err = s.writeAtomic(sha, func(w io.Writer) error {
		bw := bufio.NewWriter(w)
		for _, d := range domains {
			bw.WriteString(d)
			bw.WriteByte('\n')
		}
		return bw.Flush()
	})
	return sha, len(domains), err
}

// PutCompressed, başka bir depodan gelen gzip içeriğini doğrulayarak saklar.
// İçeriğin özeti sha ile eşleşmezse hata döner ve hiçbir şey yazılmaz.
func (s *Store) PutCompressed(sha string, gz io.Reader) error {
	if !ValidSHA(sha) {
		return fmt.Errorf("geçersiz özet %q", sha)
	}
	return s.writeAtomic(sha, func(w io.Writer) error {
		zr, err := gzip.NewReader(gz)
		if err != nil {
			return err
		}
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(w, h), zr); err != nil {
			return err
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != sha {
			return fmt.Errorf("özet uyuşmuyor: beklenen %s, gelen %s", sha, got)
		}
		return nil
	})
}

// writeAtomic düz içeriği gzip'leyerek geçici dosyaya yazar, sonra yerine taşır.
func (s *Store) writeAtomic(sha string, fill func(w io.Writer) error) error {
	tmp, err := os.CreateTemp(s.Dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw := gzip.NewWriter(tmp)
	if err := fill(zw); err != nil {
		tmp.Close()
		return err
	}
	if err := zw.Close(); err != nil {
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
	return os.Rename(tmp.Name(), s.path(sha))
}

// Has özetin depoda olup olmadığını döner.
func (s *Store) Has(sha string) bool {
	if !ValidSHA(sha) {
		return false
	}
	_, err := os.Stat(s.path(sha))
	return err == nil
}

// OpenCompressed gzip dosyasını olduğu gibi açar (HTTP ile sunmak için).
func (s *Store) OpenCompressed(sha string) (*os.File, error) {
	if !ValidSHA(sha) {
		return nil, ErrNotFound
	}
	f, err := os.Open(s.path(sha))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	return f, err
}

// OpenList state.ListSource arayüzü içindir: düz liste içeriğini döner.
func (s *Store) OpenList(sha string) (io.ReadCloser, error) {
	f, err := s.OpenCompressed(sha)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &gzReadCloser{zr, f}, nil
}

type gzReadCloser struct {
	*gzip.Reader
	f *os.File
}

func (g *gzReadCloser) Close() error {
	g.Reader.Close()
	return g.f.Close()
}

// Prune keep kümesinde olmayan ve minAge'den eski listeleri siler; silinen
// sayıyı döner. minAge, liste değiştikten hemen sonra eski özeti isteyen
// düğümlerin yine hizmet alabilmesi içindir.
func (s *Store) Prune(keep map[string]bool, minAge time.Duration) (int, error) {
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range ents {
		sha, ok := strings.CutSuffix(e.Name(), ".gz")
		if !ok || !ValidSHA(sha) || keep[sha] {
			continue
		}
		if info, err := e.Info(); err != nil || time.Since(info.ModTime()) < minAge {
			continue
		}
		if err := os.Remove(filepath.Join(s.Dir, e.Name())); err == nil {
			n++
		}
	}
	return n, nil
}
