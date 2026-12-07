package adfilter

import (
	"github.com/coredns/coredns/plugin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// CoreDNS'in prometheus plugin'i varsayılan registry'yi sunar.
var (
	emergencyMode = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace, Subsystem: "adfilter", Name: "emergency_mode",
		Help: "1: düğüm kontrol düzlemine ulaşamadığı ve geçerli snapshot olmadığı için acil durum yapılandırmasıyla çalışıyor.",
	})
	controlPlaneConnected = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace, Subsystem: "adfilter", Name: "control_plane_connected",
		Help: "1: kontrol düzlemi (adfilter-api) akışı bağlı.",
	})
	categoryListsMissing = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace, Subsystem: "adfilter", Name: "category_lists_missing",
		Help: "Yerelde açılamayan (indirilemeyen veya bozuk) kategori listesi sayısı; bu kategoriler eşleşmez.",
	})
	snapshotVersion = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace, Subsystem: "adfilter", Name: "snapshot_version",
		Help: "Uygulanan politika durumunun sürümü (acil durum ve statik YAML modunda 0).",
	})
)

func boolGauge(g prometheus.Gauge, v bool) {
	if v {
		g.Set(1)
	} else {
		g.Set(0)
	}
}
