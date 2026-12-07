package apiserver

import (
	"context"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/a1is3n/adfilter/internal/clickhouse"
	"github.com/a1is3n/adfilter/internal/logdb"
)

// logMaintainer ClickHouse şemasını kurar ve ayarlardaki saklama sürelerini
// tablolara uygular. ClickHouse'a ulaşılamazsa API çalışmaya devam eder
// (heartbeat ve yönetim etkilenmez); kurulum arka planda yeniden denenir.
type logMaintainer struct {
	db       *logdb.DB
	settings func(ctx context.Context) (raw, summary int, err error)
	log      *slog.Logger
	up       prometheus.Gauge

	retry    time.Duration // şema kurulamazsa yeniden deneme aralığı
	interval time.Duration // saklama süresi denetimi
}

func (a *App) setupLogs(cfg *Config, log *slog.Logger) (*logMaintainer, error) {
	ch := cfg.ClickHouse
	if ch.URL == "" {
		log.Warn("ClickHouse yapılandırılmamış (clickhouse.url); sorgu logu araması devre dışı")
		return nil, nil
	}
	c, err := clickhouse.New(clickhouse.Config{URL: ch.URL, User: ch.User, Password: ch.Password, CAFile: ch.CAFile,
		Timeout: ch.Timeout})
	if err != nil {
		return nil, err
	}
	a.LogDB = logdb.New(c)
	a.API.Logs = a.LogDB
	up := prometheus.NewGauge(prometheus.GaugeOpts{Name: "adfilter_clickhouse_up",
		Help: "1: ClickHouse şeması kurulu ve son bakım işlemi başarılı."})
	a.Metrics.MustRegister(up)
	interval := ch.RetentionCheck
	if interval <= 0 {
		interval = time.Minute
	}
	return &logMaintainer{db: a.LogDB, log: log, up: up, retry: min(30*time.Second, interval), interval: interval,
		settings: func(ctx context.Context) (int, int, error) {
			st, err := a.Store.GetSettings(ctx)
			if err != nil {
				return 0, 0, err
			}
			return st.LogRetention(), st.LogSummaryRetention(), nil
		}}, nil
}

func (m *logMaintainer) run(ctx context.Context) {
	wait := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}
	for failed := false; ; {
		applied, err := m.db.Migrate(ctx)
		if err == nil {
			if len(applied) > 0 {
				m.log.Info("ClickHouse migration'ları uygulandı", "files", applied)
			}
			if failed {
				m.log.Info("ClickHouse'a bağlanıldı")
			}
			break
		}
		if ctx.Err() != nil {
			return
		}
		m.up.Set(0)
		if !failed {
			m.log.Error("ClickHouse şeması kurulamadı; yeniden denenecek", "err", err)
			failed = true
		}
		if !wait(m.retry) {
			return
		}
	}
	lastErr := ""
	for {
		err := m.applyRetention(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			m.up.Set(0)
			if err.Error() != lastErr {
				m.log.Warn("log saklama süresi uygulanamadı", "err", err)
			}
			lastErr = err.Error()
		} else {
			m.up.Set(1)
			lastErr = ""
		}
		if !wait(m.interval) {
			return
		}
	}
}

func (m *logMaintainer) applyRetention(ctx context.Context) error {
	raw, summary, err := m.settings(ctx)
	if err != nil {
		return err
	}
	changed, err := m.db.SetRetention(ctx, raw, summary)
	if len(changed) > 0 {
		m.log.Info("log saklama süresi güncellendi", "tables", changed)
	}
	return err
}
