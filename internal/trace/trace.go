// Package trace, bir isteğin aşamalarında geçen süreleri context üzerinden
// toplar (ör. heartbeat: Kerberos, LDAP bekleme/bağlantı/sorgular, politika,
// veritabanı). Context'te Trace yoksa kayıt fonksiyonları hiçbir şey yapmaz.
package trace

import (
	"context"
	"strings"
	"sync"
	"time"
)

type key struct{}

type span struct {
	name string
	d    time.Duration
}

// Trace eşzamanlı kullanım için güvenlidir.
type Trace struct {
	mu    sync.Mutex
	spans []span
}

// New ctx'e yeni bir Trace ekler.
func New(ctx context.Context) (context.Context, *Trace) {
	t := &Trace{}
	return context.WithValue(ctx, key{}, t), t
}

// Add ctx'teki Trace'e name aşamasının süresini ekler. Aynı ad birden çok kez
// eklenirse süreler toplanır.
func Add(ctx context.Context, name string, d time.Duration) {
	t, _ := ctx.Value(key{}).(*Trace)
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.spans {
		if t.spans[i].name == name {
			t.spans[i].d += d
			return
		}
	}
	t.spans = append(t.spans, span{name, d})
}

// Since t0'dan bu yana geçen süreyi ekler: defer trace.Since(ctx, "x", time.Now()).
func Since(ctx context.Context, name string, t0 time.Time) { Add(ctx, name, time.Since(t0)) }

// Get name aşamasının toplam süresini döner.
func (t *Trace) Get(name string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.spans {
		if s.name == name {
			return s.d
		}
	}
	return 0
}

// String aşamaları eklenme sırasıyla "ad=süre ad=süre" biçiminde döner.
func (t *Trace) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var b strings.Builder
	for i, s := range t.spans {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s.name + "=" + s.d.Round(100*time.Microsecond).String())
	}
	return b.String()
}
