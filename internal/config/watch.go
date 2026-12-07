package config

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/a1is3n/adfilter/internal/engine"
)

// Watcher yapılandırma dosyasını ve başvurduğu kategori dosyalarını periyodik
// olarak kontrol eder; değişiklikte yeniden yükleyip Store'a atomik olarak koyar.
// Yeni dosya geçersizse eski snapshot ile devam edilir ve hata loglanır.
//
// fsnotify yerine yoklama kullanılır: Docker bind mount'larında ve atomik
// rename ile yazılan dosyalarda olay kaçırma riski yoktur.
type Watcher struct {
	Path     string
	Interval time.Duration
	Store    *engine.Store
	Logf     func(format string, args ...any)
	OnError  func(error) // opsiyonel; metrik için

	version atomic.Uint64
	lastSum [32]byte
}

// Init ilk yüklemeyi senkron yapar; hata dönerse başlatma başarısız sayılmalıdır.
func (w *Watcher) Init() error {
	if w.Interval <= 0 {
		w.Interval = 5 * time.Second
	}
	if w.Logf == nil {
		w.Logf = func(string, ...any) {}
	}
	return w.reload()
}

// Run ctx iptal edilene kadar dosyaları izler. Init'ten sonra çağrılmalıdır.
func (w *Watcher) Run(ctx context.Context) {
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := w.Check(); err != nil {
				w.Logf("adfilter: yapılandırma yüklenemedi, önceki sürümle devam ediliyor: %v", err)
				if w.OnError != nil {
					w.OnError(err)
				}
			}
		}
	}
}

// Check dosyalar değiştiyse yeniden yükler. Değişiklik olup olmadığını döner.
func (w *Watcher) Check() (bool, error) {
	sum, err := w.fingerprint()
	if err != nil {
		return false, err
	}
	if sum == w.lastSum {
		return false, nil
	}
	return true, w.reload()
}

func (w *Watcher) reload() error {
	sum, err := w.fingerprint()
	if err != nil {
		return err
	}
	snap, err := Load(w.Path)
	if err != nil {
		w.lastSum = sum // aynı bozuk içerik için her turda tekrar loglama
		return err
	}
	snap.Version = w.version.Add(1)
	w.Store.Swap(snap)
	w.lastSum = sum
	w.Logf("adfilter: yapılandırma yüklendi (sürüm %d, %d kategori domaini, %d politika, %d oturum)",
		snap.Version, snap.Categories.Len(), len(snap.Policies), len(snap.Sessions))
	return nil
}

// fingerprint yapılandırma içeriğinin özeti ile kategori dosyalarının boyut ve
// değişiklik zamanını birleştirir (büyük listeleri her turda okumamak için).
func (w *Watcher) fingerprint() ([32]byte, error) {
	data, err := os.ReadFile(w.Path)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write(data)
	if f, err := Parse(data); err == nil {
		base := filepath.Dir(w.Path)
		for _, c := range f.Categories {
			for _, p := range c.Files {
				if !filepath.IsAbs(p) {
					p = filepath.Join(base, p)
				}
				if st, err := os.Stat(p); err == nil {
					fmt.Fprintf(h, "\x00%s\x00%d\x00%d", p, st.Size(), st.ModTime().UnixNano())
				} else {
					fmt.Fprintf(h, "\x00%s\x00yok", p)
				}
			}
		}
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}
