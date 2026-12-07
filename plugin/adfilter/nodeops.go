package adfilter

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/coredns/coredns/plugin"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/a1is3n/adfilter/internal/gelf"
	"github.com/a1is3n/adfilter/internal/nodestatus"
	"github.com/a1is3n/adfilter/internal/querylog"
)

// nodeLogger eklentinin logudur: CoreDNS loguna yazar ve Graylog adresi
// ayarlıysa aynı mesajı GELF ile gönderir (ham DNS sorgu logları bu yoldan
// gitmez; yalnızca servis logları).
type nodeLogger struct{ p clog.P }

func (l nodeLogger) Infof(format string, args ...any) {
	l.p.Infof(format, args...)
	nodeGELFSend(gelf.LevelInfo, "log", fmt.Sprintf(format, args...), nil)
}

func (l nodeLogger) Warningf(format string, args ...any) {
	l.p.Warningf(format, args...)
	nodeGELFSend(gelf.LevelWarning, "log", fmt.Sprintf(format, args...), nil)
}

func (l nodeLogger) Errorf(format string, args ...any) {
	l.p.Errorf(format, args...)
	nodeGELFSend(gelf.LevelError, "log", fmt.Sprintf(format, args...), nil)
}

// eventf olay tipi belirtilmiş bir log satırıdır (Graylog'da _event).
func (l nodeLogger) eventf(level int, event string, fields map[string]any, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	switch level {
	case gelf.LevelError:
		l.p.Error(msg)
	case gelf.LevelWarning:
		l.p.Warning(msg)
	default:
		l.p.Info(msg)
	}
	nodeGELFSend(level, event, msg, fields)
}

// Graylog göndericisi süreç başına birdir (Corefile yeniden yüklense de).
var (
	gelfMetrics = func() *gelf.Metrics {
		m := gelf.NewMetrics(plugin.Namespace, "adfilter")
		prometheus.MustRegister(m.Collectors()...)
		return m
	}()
	gelfMu        sync.Mutex
	gelfWriter    *gelf.Writer
	gelfLocal     [2]string // Corefile'daki adres ve "tls"
	gelfRemote    [2]string // kontrol düzleminden gelen ayar
	gelfRemoteSet bool
)

// setupGELF göndericiyi (ilk çağrıda) oluşturur ve Corefile adresini uygular.
func setupGELF(o *options) {
	gelfMu.Lock()
	defer gelfMu.Unlock()
	host := o.nodeName
	if host == "" {
		host, _ = os.Hostname()
	}
	if gelfWriter == nil {
		var ca []byte
		if o.caFile != "" {
			ca, _ = os.ReadFile(o.caFile)
		}
		gelfWriter = gelf.New(gelf.Config{Service: "adfilter-dns", Host: host, CAPEM: ca, Metrics: gelfMetrics,
			Errorf: func(f string, a ...any) { log.p.Warningf(f, a...) }})
		go gelfWriter.Run(context.Background())
	}
	gelfWriter.SetHost(host)
	gelfLocal = [2]string{o.gelfAddress, boolStr(o.gelfTLS)}
	applyGELF()
}

// gelfFromSettings kontrol düzlemindeki Graylog ayarını uygular; boşsa
// Corefile'daki adres kullanılır.
func gelfFromSettings(addr string, useTLS bool) {
	gelfMu.Lock()
	defer gelfMu.Unlock()
	gelfRemote, gelfRemoteSet = [2]string{addr, boolStr(useTLS)}, true
	applyGELF()
}

func applyGELF() {
	if gelfWriter == nil {
		return
	}
	t := gelfLocal
	if gelfRemote[0] != "" {
		t = gelfRemote
	}
	// Adres henüz bilinmiyorsa (Corefile'da yok, ayarlar gelmedi) mesajlar
	// kuyrukta bekler; ayarlar gelince gönderilir veya atılır.
	if t[0] != "" || gelfRemoteSet {
		gelfWriter.Configure(t[0], t[1] == "1")
	}
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func nodeGELFSend(level int, event, msg string, fields map[string]any) {
	gelfMu.Lock()
	w := gelfWriter
	gelfMu.Unlock()
	if w == nil {
		return
	}
	f := map[string]any{"event": event}
	for k, v := range fields {
		f[k] = v
	}
	w.Send(gelf.Message{Level: level, Short: msg, Fields: f})
}

func gelfDropped() uint64 {
	gelfMu.Lock()
	defer gelfMu.Unlock()
	if gelfWriter == nil {
		return 0
	}
	return gelfWriter.Dropped()
}

// nodeReport durum raporunun parçalarını toplar.
type nodeReport struct {
	started time.Time

	mu       sync.Mutex
	episodes []nodestatus.Episode
	missing  int
	ql       *querylog.Logger
	version  func() uint64
	dns      func() []nodestatus.DNSServer
}

func (r *nodeReport) setDNSHealth(f func() []nodestatus.DNSServer) {
	r.mu.Lock()
	r.dns = f
	r.mu.Unlock()
}

var procStart = time.Now()

func (r *nodeReport) emergencyStart(loaded, missing []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.episodes = append(r.episodes, nodestatus.Episode{Start: time.Now(), Loaded: loaded, Missing: missing})
	if len(r.episodes) > 10 {
		r.episodes = r.episodes[len(r.episodes)-10:]
	}
}

// emergencyEnd süren acil durum dönemini kapatır; dönem varsa true.
func (r *nodeReport) emergencyEnd() (time.Duration, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.episodes); n > 0 && r.episodes[n-1].End.IsZero() {
		r.episodes[n-1].End = time.Now()
		return r.episodes[n-1].End.Sub(r.episodes[n-1].Start), true
	}
	return 0, false
}

func (r *nodeReport) setMissing(n int) {
	r.mu.Lock()
	r.missing = n
	r.mu.Unlock()
}

func (r *nodeReport) setLogger(ql *querylog.Logger) {
	r.mu.Lock()
	r.ql = ql
	r.mu.Unlock()
}

func (r *nodeReport) build() nodestatus.Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	rep := nodestatus.Report{StartedAt: r.started, Emergency: slices.Clone(r.episodes), MissingLists: r.missing,
		GELFDropped: gelfDropped()}
	if r.version != nil {
		rep.Version = r.version()
	}
	if r.ql != nil {
		st := r.ql.Status()
		rep.Log = &st
	}
	if r.dns != nil {
		rep.DNS = r.dns()
	}
	return rep
}

// controlPlaneDown, kontrol düzlemi bağlantısı ControlPlaneDownAfter'dan uzun
// süre kopuk kalırsa bir kez "control_plane_down" olayı (ERROR) üretir. API'nin
// olağan yeniden başlatmaları (birkaç saniye) olay üretmez; Graylog'da
// "API düştü" uyarısı bu olaya bağlanır.
type controlPlaneDown struct {
	mu  sync.Mutex
	gen int
}

// ControlPlaneDownAfter, control_plane_down olayının bekleme süresidir.
var ControlPlaneDownAfter = 2 * time.Minute

var cpDown controlPlaneDown

func (c *controlPlaneDown) update(ctx context.Context, up bool, api string) {
	c.mu.Lock()
	c.gen++
	gen := c.gen
	c.mu.Unlock()
	if up {
		return
	}
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(ControlPlaneDownAfter):
		}
		c.mu.Lock()
		still := c.gen == gen
		c.mu.Unlock()
		if still {
			log.eventf(gelf.LevelError, "control_plane_down", map[string]any{"api": api},
				"kontrol düzlemine (%s) %s'den uzun süredir ulaşılamıyor; son snapshot ile çalışılıyor", api, ControlPlaneDownAfter)
		}
	}()
}
