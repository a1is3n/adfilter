package apiserver

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// dbHealth PostgreSQL erişilebilirliğini izler. Ping, after boyunca art arda
// başarısız olunca veritabanı "erişilemez" sayılır: düğüm akışları kapatılır
// (düğümler bağlantı kopmuş gibi oturumlarını session_hold boyunca korur;
// aksi hâlde heartbeat'ler kaydedilemediği için oturumlar 15 dk'da düşerdi)
// ve kesinti, veritabanına bağımlı uyarı motoru çalışamadığından, doğrudan
// loga ve Graylog'a (event alert_firing, kind database_down) yazılır.
// Veritabanı dönünce alert_resolved loglanır ve biten kesinti uyarı
// motoruna tek seferlik uyarı (e-posta) olarak verilir.
type dbHealth struct {
	ping     func(context.Context) error
	after    time.Duration
	interval time.Duration
	log      *slog.Logger
	onDown   func() // erişilemez duruma geçişte (akışları kapatır)

	mu        sync.Mutex
	failSince time.Time // art arda başarısız ping'lerin ilki; sıfır => son ping başarılı
	downSince time.Time // sıfır => erişilebilir
	outage    dbOutage  // biten son kesinti (sıfır => yok)
}

// dbOutage biten bir veritabanı kesintisidir.
type dbOutage struct{ Start, End time.Time }

// outageReportFor biten kesintinin uyarı motoruna bu kadar süre bildirildiği
// penceredir (motor aynı anahtarı bir kez kaydeder; alerts tablosu
// budandığında yeniden bildirilmesin diye sınırlıdır).
const outageReportFor = time.Hour

func newDBHealth(pool *pgxpool.Pool, after time.Duration, log *slog.Logger) *dbHealth {
	if after <= 0 {
		after = 30 * time.Second
	}
	return &dbHealth{ping: pool.Ping, after: after, interval: min(after/3, 5*time.Second), log: log}
}

// run ctx bitene kadar interval'da bir ping atar.
func (h *dbHealth) run(ctx context.Context) {
	t := time.NewTicker(h.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, h.interval)
			err := h.ping(pctx)
			cancel()
			if ctx.Err() != nil {
				return
			}
			h.observe(err, time.Now())
		}
	}
}

// observe bir ping sonucunu işler.
func (h *dbHealth) observe(err error, now time.Time) {
	h.mu.Lock()
	if err == nil {
		h.failSince = time.Time{}
		if h.downSince.IsZero() {
			h.mu.Unlock()
			return
		}
		out := dbOutage{Start: h.downSince, End: now}
		h.outage, h.downSince = out, time.Time{}
		h.mu.Unlock()
		h.log.Info("düzeldi: PostgreSQL yeniden erişilebilir", "event", "alert_resolved", "alert", "database_down",
			"kind", "database_down", "duration", out.End.Sub(out.Start).Round(time.Second).String())
		return
	}
	if h.failSince.IsZero() {
		h.failSince = now
	}
	if !h.downSince.IsZero() || now.Before(h.failSince.Add(h.after)) {
		h.mu.Unlock()
		return
	}
	h.downSince = h.failSince
	onDown := h.onDown
	h.mu.Unlock()
	h.log.Error("uyarı: PostgreSQL'e ulaşılamıyor", "event", "alert_firing", "alert", "database_down",
		"kind", "database_down", "severity", "critical", "err", err.Error(),
		"detail", fmt.Sprintf("%s boyunca art arda başarısız. Heartbeat'ler kaydedilemiyor ve panel çalışmıyor; "+
			"düğüm akışları kapatılıyor, düğümler oturumlarını session_hold boyunca koruyup son snapshot ile çalışır.", h.after))
	if onDown != nil {
		onDown()
	}
}

// Down veritabanının şu an erişilemez sayıldığını döner.
func (h *dbHealth) Down() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.downSince.IsZero()
}

// lastOutage, now'dan en çok outageReportFor önce bitmiş son kesintiyi döner.
func (h *dbHealth) lastOutage(now time.Time) (dbOutage, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.outage.End.IsZero() || now.Sub(h.outage.End) > outageReportFor {
		return dbOutage{}, false
	}
	return h.outage, true
}
