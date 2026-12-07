// Package alerts, sistem durumunu periyodik olarak denetler ve sorunları
// e-postayla bildirir.
//
// Her uyarının bir anahtarı vardır (ör. "node_down:dns1"). Uyarı ilk
// görüldüğünde bir kez e-posta gönderilir; sürdüğü sürece tekrar gönderilmez.
// Denetimde artık görünmeyen uyarı düzelmiş sayılır ve "düzeldi" e-postası
// gider. Durum PostgreSQL'de (alerts) tutulur; API yeniden başlasa da aynı
// uyarı yeniden gönderilmez. Bir denetim hata verirse (ör. ClickHouse'a
// sorulamadı) o denetimin uyarıları düzelmiş sayılmaz.
//
// Tek seferlik olaylar (OneShot; ör. sona ermiş bir acil durum dönemi) bir
// kez bildirilir ve hemen kapatılır; "düzeldi" e-postası gönderilmez.
package alerts

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/a1is3n/adfilter/internal/store"
)

// Önem dereceleri.
const (
	Warning  = "warning"
	Critical = "critical"
	Info     = "info"
)

// Condition denetimin bulduğu, şu an süren bir sorundur.
type Condition struct {
	Key      string
	Kind     string
	Severity string
	Title    string
	Detail   string
	OneShot  bool
}

// Check bir denetimdir. Kinds, bu denetimin ürettiği uyarı türleridir; Run
// hata dönerse bu türlerdeki açık uyarılara dokunulmaz.
type Check struct {
	Name  string
	Kinds []string
	Run   func(ctx context.Context, now time.Time) ([]Condition, error)
}

// Notifier uyarı e-postasını gönderir. Bildirim kapalıysa ErrDisabled döner
// (uyarı gönderilmemiş sayılır; açıldığında süren uyarılar bildirilir).
type Notifier interface {
	NotifyAlert(ctx context.Context, a store.Alert, resolved bool) error
}

// ErrDisabled bildirimlerin kapalı olduğunu belirtir.
var ErrDisabled = errors.New("e-posta uyarıları kapalı")

// Engine uyarı denetleyicisidir.
type Engine struct {
	Store    *store.Store
	Notifier Notifier
	Checks   []Check
	Log      *slog.Logger
	Now      func() time.Time
	// MailRetry başarısız bir gönderimden sonra yeniden denemeden önceki
	// bekleme (varsayılan 5 dk); SMTP çalışmıyorken her turda denenmez.
	MailRetry time.Duration

	mu       sync.Mutex
	mailFail time.Time
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Run ctx bitene kadar her interval'da bir Tick çalıştırır.
func (e *Engine) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.Tick(ctx)
		}
	}
}

// Tick tüm denetimleri bir kez çalıştırır ve bildirimleri gönderir.
func (e *Engine) Tick(ctx context.Context) {
	now := e.now().Truncate(time.Microsecond) // PostgreSQL hassasiyeti
	cur := map[string]Condition{}
	failed := map[string]bool{}
	for _, c := range e.Checks {
		conds, err := c.Run(ctx, now)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			e.Log.Warn("uyarı denetimi çalışmadı", "check", c.Name, "err", err)
			for _, k := range c.Kinds {
				failed[k] = true
			}
			continue
		}
		for _, cd := range conds {
			if cd.Severity == "" {
				cd.Severity = Warning
			}
			cur[cd.Key] = cd
		}
	}

	for _, cd := range cur {
		if cd.OneShot {
			if _, err := e.Store.GetAlert(ctx, cd.Key); err == nil {
				continue // daha önce bildirildi
			} else if !errors.Is(err, store.ErrNotFound) {
				e.Log.Error("uyarı okunamadı", "key", cd.Key, "err", err)
				continue
			}
		}
		a, err := e.Store.UpsertAlert(ctx, cd.Key, cd.Kind, cd.Severity, cd.Title, cd.Detail, now)
		if err != nil {
			e.Log.Error("uyarı kaydedilemedi", "key", cd.Key, "err", err)
			continue
		}
		if a.FirstSeen.Equal(now) {
			e.Log.Warn("uyarı: "+cd.Title, "event", "alert_firing", "alert", cd.Key, "kind", cd.Kind,
				"severity", cd.Severity, "detail", cd.Detail)
		}
		if a.NotifiedAt == nil {
			e.notify(ctx, a, false, now)
		}
		if cd.OneShot {
			e.Store.ResolveAlert(ctx, cd.Key, now)
			e.Store.MarkAlertNotified(ctx, cd.Key, true, now) // "düzeldi" gönderilmez
		}
	}

	open, err := e.Store.OpenAlerts(ctx)
	if err != nil {
		e.Log.Error("açık uyarılar okunamadı", "err", err)
		return
	}
	for _, a := range open {
		if _, ok := cur[a.Key]; ok || failed[a.Kind] {
			continue
		}
		if a.ResolvedAt == nil {
			if err := e.Store.ResolveAlert(ctx, a.Key, now); err != nil {
				e.Log.Error("uyarı kapatılamadı", "key", a.Key, "err", err)
				continue
			}
			a.ResolvedAt = &now
			e.Log.Info("düzeldi: "+a.Title, "event", "alert_resolved", "alert", a.Key, "kind", a.Kind)
		}
		if a.NotifiedAt == nil {
			// Sorun bildirilmeden düzeldi (ör. e-posta kapalıydı): "düzeldi"
			// e-postası da gönderilmez.
			e.Store.MarkAlertNotified(ctx, a.Key, true, now)
			continue
		}
		e.notify(ctx, a, true, now)
	}
}

func (e *Engine) notify(ctx context.Context, a store.Alert, resolved bool, now time.Time) {
	if e.Notifier == nil {
		return
	}
	retry := e.MailRetry
	if retry <= 0 {
		retry = 5 * time.Minute
	}
	e.mu.Lock()
	wait := !e.mailFail.IsZero() && now.Sub(e.mailFail) < retry
	e.mu.Unlock()
	if wait {
		return
	}
	err := e.Notifier.NotifyAlert(ctx, a, resolved)
	switch {
	case errors.Is(err, ErrDisabled):
		return
	case err != nil:
		e.mu.Lock()
		e.mailFail = now
		e.mu.Unlock()
		e.Log.Error("uyarı e-postası gönderilemedi; yeniden denenecek", "event", "alert_mail_failed", "alert", a.Key,
			"retry", retry, "err", err)
		return
	}
	e.mu.Lock()
	e.mailFail = time.Time{}
	e.mu.Unlock()
	if err := e.Store.MarkAlertNotified(ctx, a.Key, resolved, now); err != nil {
		e.Log.Error("uyarı gönderimi kaydedilemedi", "key", a.Key, "err", err)
	}
}
