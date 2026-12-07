package querylog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// spool, ClickHouse'a gönderilemeyen gövdelerin disk tamponudur. Her gövde
// ayrı bir dosyadır; ad zaman damgası, satır sayısı ve tekilleştirme
// token'ını taşır:
//
//	01760600000123456789-10000-<token>.ndjson.gz
//
// Dizin tek doğruluk kaynağıdır (bellekte indeks tutulmaz): Corefile yeniden
// yüklenirken eski ve yeni loglayıcı kısa süre aynı dizini kullanabilir; aynı
// gövde iki kez gönderilirse token sayesinde ClickHouse'ta tekilleşir.
type spool struct {
	dir string
	max int64
	mu  sync.Mutex // aynı süreçteki put/evict yarışları için
}

const spoolExt = ".ndjson.gz"

type segment struct {
	name  string
	ts    int64
	rows  int
	token string
	size  int64
}

func openSpool(dir string, max int64) (*spool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &spool{dir: dir, max: max}
	// Yarım kalmış yazmalar (çökme) temizlenir.
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Minute {
				os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	return s, nil
}

func parseSegment(name string) (segment, bool) {
	base, ok := strings.CutSuffix(name, spoolExt)
	if !ok {
		return segment{}, false
	}
	parts := strings.SplitN(base, "-", 3)
	if len(parts) != 3 || parts[2] == "" {
		return segment{}, false
	}
	ts, err1 := strconv.ParseInt(parts[0], 10, 64)
	rows, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || rows < 0 {
		return segment{}, false
	}
	return segment{name: name, ts: ts, rows: rows, token: parts[2]}, true
}

// list gövdeleri en eskiden yeniye döner.
func (s *spool) list() ([]segment, error) {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []segment
	for _, e := range ents {
		seg, ok := parseSegment(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		if info, err := e.Info(); err == nil {
			seg.size = info.Size()
		} else {
			continue // bu arada silindi
		}
		out = append(out, seg)
	}
	slices.SortFunc(out, func(a, b segment) int {
		if a.ts != b.ts {
			if a.ts < b.ts {
				return -1
			}
			return 1
		}
		return strings.Compare(a.name, b.name)
	})
	return out, nil
}

func usage(segs []segment) (n int, bytes int64) {
	for _, s := range segs {
		bytes += s.size
	}
	return len(segs), bytes
}

// put gövdeyi tampona yazar, sonra tampon max'ı aşıyorsa en eski gövdeleri
// siler. Silinen gövdeler (tek başına max'tan büyükse yeni gövdenin kendisi)
// döner.
func (s *spool) put(token string, rows int, body []byte) (evicted []segment, segs []segment, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seg := segment{name: fmt.Sprintf("%020d-%d-%s%s", time.Now().UnixNano(), rows, token, spoolExt),
		rows: rows, token: token, size: int64(len(body))}
	if seg.size > s.max {
		segs, err = s.list()
		return []segment{seg}, segs, err
	}
	tmp := filepath.Join(s.dir, seg.name+".tmp")
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		os.Remove(tmp)
		return nil, nil, err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, seg.name)); err != nil {
		os.Remove(tmp)
		return nil, nil, err
	}
	if segs, err = s.list(); err != nil {
		return nil, nil, err
	}
	_, total := usage(segs)
	for len(segs) > 0 && total > s.max {
		old := segs[0]
		if err := s.remove(old); err != nil {
			return evicted, segs, err
		}
		evicted = append(evicted, old)
		total -= old.size
		segs = segs[1:]
	}
	return evicted, segs, nil
}

func (s *spool) read(seg segment) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.dir, seg.name))
}

// remove gövdeyi siler; zaten silinmişse hata değildir.
func (s *spool) remove(seg segment) error {
	err := os.Remove(filepath.Join(s.dir, seg.name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
