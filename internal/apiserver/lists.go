package apiserver

import (
	"context"
	"log/slog"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/a1is3n/adfilter/internal/updater"
)

// setupUpdater blocklist güncelleyicisini ve kayıp liste metriğini kurar.
// Güncelleyici kapalıysa (testler, internetsiz ortam) kaynaklar yalnızca
// panelden "şimdi güncelle" ile de güncellenemez; liste yüklemek için
// PUT /api/v1/categories/{id}/list kullanılır.
func (a *App) setupUpdater(ctx context.Context, cfg *Config, log *slog.Logger) error {
	missing := prometheus.NewGauge(prometheus.GaugeOpts{Name: "adfilter_category_lists_missing",
		Help: "API'nin blob deposunda açılamayan (kayıp veya bozuk) kategori listesi sayısı; bu kategoriler eşleşmez."})
	a.Metrics.MustRegister(missing)
	a.API.ListMissing = func(cat, sha string, err error) {
		log.Warn("kategori listesi açılamadı; kategori eşleşmiyor, kaynağı varsa yeniden indirilecek",
			"category", cat, "sha256", sha, "err", err)
		if a.Updater != nil {
			a.Updater.Trigger()
		}
	}
	a.API.ListsMissing = func(n int) { missing.Set(float64(n)) }

	uc := cfg.Updater
	if uc.Enabled == nil || !*uc.Enabled {
		log.Info("blocklist güncelleyicisi kapalı")
		return nil
	}
	u, err := updater.New(updater.Config{Proxy: uc.Proxy, AllowInsecure: uc.AllowInsecure, Timeout: uc.Timeout,
		MaxBytes: int64(uc.MaxListMB) << 20, ErrorRetry: uc.ErrorRetry}, a.Store, a.Blobs, log, a.Metrics)
	if err != nil {
		return err
	}
	a.Updater = u
	a.API.Updater = u
	a.goRun(func() { u.Run(ctx) })
	return nil
}
