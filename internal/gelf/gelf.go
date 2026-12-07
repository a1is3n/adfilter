// Package gelf, servis loglarını ve audit kayıtlarını Graylog'a GELF 1.1
// (TCP, isteğe bağlı TLS) ile gönderir.
//
// Gönderim servisleri hiçbir zaman bekletmez: mesajlar sınırlı bir kuyruğa
// konur; kuyruk doluysa veya Graylog'a ulaşılamıyorsa mesaj düşürülür ve
// <ns>_gelf_dropped_total metriğinde sayılır. Bağlantı arka planda artan
// aralıklarla yeniden denenir. Ham DNS sorgu logları bu yoldan gönderilmez.
package gelf

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Syslog seviyeleri (GELF "level").
const (
	LevelError   = 3
	LevelWarning = 4
	LevelInfo    = 6
	LevelDebug   = 7
)

// Message bir GELF mesajıdır. Fields ek alanlardır (başlarına "_" eklenir).
type Message struct {
	Time  time.Time
	Level int
	Short string
	Full  string
	// Ortak alanlar: event (olay tipi), user, source_ip, component.
	Fields map[string]any
}

// Metrics gönderici sayaçlarıdır.
type Metrics struct {
	Sent      prometheus.Counter
	Dropped   *prometheus.CounterVec // reason: queue_full | unreachable | write_error
	Connected prometheus.Gauge
}

// NewMetrics <namespace>_<subsystem>_gelf_* metriklerini oluşturur.
func NewMetrics(namespace, subsystem string) *Metrics {
	return &Metrics{
		Sent: prometheus.NewCounter(prometheus.CounterOpts{Namespace: namespace, Subsystem: subsystem,
			Name: "gelf_sent_total", Help: "Graylog'a gönderilen log mesajları."}),
		Dropped: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: namespace, Subsystem: subsystem,
			Name: "gelf_dropped_total", Help: "Graylog'a gönderilemeyip düşürülen log mesajları."}, []string{"reason"}),
		Connected: prometheus.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Subsystem: subsystem,
			Name: "gelf_connected", Help: "Graylog bağlantısı açık (1) veya değil (0)."}),
	}
}

// Collectors kayıt için metrikleri döner.
func (m *Metrics) Collectors() []prometheus.Collector {
	return []prometheus.Collector{m.Sent, m.Dropped, m.Connected}
}

// Config göndericinin sabit ayarlarıdır; adres ve TLS sonradan Configure ile
// değişebilir (ayarlar panelden gelir).
type Config struct {
	Service string // _service alanı (adfilter-api, adfilter-dns)
	Host    string // GELF "host" alanı ve _node; boş => hostname
	// CAPEM TLS doğrulaması için sistem köklerine eklenen sertifikalardır (iç CA).
	CAPEM     []byte
	QueueSize int           // varsayılan 2000
	Timeout   time.Duration // bağlantı ve yazma zaman aşımı; varsayılan 5 sn
	Metrics   *Metrics
	// Errorf bağlantı hatalarını servis loguna yazar (Graylog'a gönderilmez).
	Errorf func(format string, args ...any)
}

type target struct {
	addr string
	tls  bool
}

// Writer GELF göndericisidir. Sıfır olmayan Config ile New'den alınır.
type Writer struct {
	cfg   Config
	queue chan Message
	roots *x509.CertPool

	mu      sync.Mutex
	target  target
	known   bool // Configure en az bir kez çağrıldı
	changed chan struct{}
	dropped uint64
}

// New göndericiyi oluşturur; Run çağrılana kadar mesajlar kuyrukta bekler
// (kuyruk dolarsa düşürülür).
func New(cfg Config) *Writer {
	if cfg.Host == "" {
		cfg.Host, _ = os.Hostname()
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 2000
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Metrics == nil {
		cfg.Metrics = NewMetrics("adfilter", "")
	}
	if cfg.Errorf == nil {
		cfg.Errorf = func(string, ...any) {}
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if len(cfg.CAPEM) > 0 {
		roots.AppendCertsFromPEM(cfg.CAPEM)
	}
	return &Writer{cfg: cfg, queue: make(chan Message, cfg.QueueSize), changed: make(chan struct{}, 1), roots: roots}
}

// Configure hedef adresi değiştirir; boş adres gönderimi kapatır. İlk
// Configure'a kadar mesajlar kuyrukta bekler (adres ayarlardan sonra gelir;
// açılış logları kaybolmasın).
func (w *Writer) Configure(addr string, useTLS bool) {
	t := target{strings.TrimSpace(addr), useTLS}
	w.mu.Lock()
	if w.known && w.target == t {
		w.mu.Unlock()
		return
	}
	w.target, w.known = t, true
	w.mu.Unlock()
	select {
	case w.changed <- struct{}{}:
	default:
	}
}

// SetHost GELF "host" ve _node alanını değiştirir (ör. Corefile'daki
// node_name yeniden yüklemede değişirse).
func (w *Writer) SetHost(h string) {
	if h == "" {
		return
	}
	w.mu.Lock()
	w.cfg.Host = h
	w.mu.Unlock()
}

// Enabled mesajların kabul edilip edilmediğini döner: hedef ayarlı veya
// henüz bilinmiyor (ilk Configure bekleniyor).
func (w *Writer) Enabled() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.known || w.target.addr != ""
}

// Dropped düşürülen mesaj sayısıdır (düğüm durum raporu için).
func (w *Writer) Dropped() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dropped
}

func (w *Writer) drop(reason string, n int) {
	if n <= 0 {
		return
	}
	w.cfg.Metrics.Dropped.WithLabelValues(reason).Add(float64(n))
	w.mu.Lock()
	w.dropped += uint64(n)
	w.mu.Unlock()
}

// Send mesajı kuyruğa koyar; hiçbir zaman beklemez. Gönderim kapalıysa
// mesaj sessizce atılır (sayılmaz).
func (w *Writer) Send(m Message) {
	if w == nil || !w.Enabled() {
		return
	}
	if m.Time.IsZero() {
		m.Time = time.Now()
	}
	select {
	case w.queue <- m:
	default:
		w.drop("queue_full", 1)
	}
}

// Run ctx bitene kadar mesajları gönderir.
func (w *Writer) Run(ctx context.Context) {
	var conn net.Conn
	var cur target
	backoff := time.Second
	var retryAt time.Time
	closeConn := func() {
		if conn != nil {
			conn.Close()
			conn = nil
		}
		w.cfg.Metrics.Connected.Set(0)
	}
	defer closeConn()
	for {
		w.mu.Lock()
		known := w.known
		w.mu.Unlock()
		if !known {
			select {
			case <-ctx.Done():
				return
			case <-w.changed:
			}
			continue
		}
		var m Message
		select {
		case <-ctx.Done():
			return
		case <-w.changed:
			closeConn()
			backoff, retryAt = time.Second, time.Time{}
			continue
		case m = <-w.queue:
		}
		w.mu.Lock()
		t := w.target
		w.mu.Unlock()
		if t.addr == "" {
			continue
		}
		if t != cur {
			closeConn()
			cur = t
		}
		if conn == nil {
			if time.Now().Before(retryAt) {
				w.drop("unreachable", 1)
				continue
			}
			c, err := w.dial(ctx, t)
			if err != nil {
				w.cfg.Errorf("Graylog'a (%s) bağlanılamadı, loglar %s boyunca düşürülecek: %v", t.addr, backoff, err)
				retryAt = time.Now().Add(backoff)
				backoff = min(backoff*2, 5*time.Minute)
				w.drop("unreachable", 1)
				continue
			}
			conn, backoff = c, time.Second
			w.cfg.Metrics.Connected.Set(1)
		}
		data, err := w.encode(m)
		if err != nil {
			w.drop("encode_error", 1)
			continue
		}
		conn.SetWriteDeadline(time.Now().Add(w.cfg.Timeout))
		if _, err := conn.Write(data); err != nil {
			w.cfg.Errorf("Graylog'a (%s) yazılamadı: %v", t.addr, err)
			closeConn()
			retryAt = time.Now().Add(backoff)
			w.drop("write_error", 1)
			continue
		}
		w.cfg.Metrics.Sent.Inc()
	}
}

func (w *Writer) dial(ctx context.Context, t target) (net.Conn, error) {
	d := &net.Dialer{Timeout: w.cfg.Timeout, KeepAlive: 30 * time.Second}
	if !t.tls {
		return d.DialContext(ctx, "tcp", t.addr)
	}
	host, _, _ := net.SplitHostPort(t.addr)
	td := &tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: host, RootCAs: w.roots, MinVersion: tls.VersionTLS12}}
	return td.DialContext(ctx, "tcp", t.addr)
}

var fieldRe = regexp.MustCompile(`[^\w.\-]`)

// encode mesajı null bayt ile sonlanan GELF JSON'una çevirir.
func (w *Writer) encode(m Message) ([]byte, error) {
	w.mu.Lock()
	host := w.cfg.Host
	w.mu.Unlock()
	doc := map[string]any{
		"version":       "1.1",
		"host":          host,
		"short_message": m.Short,
		"timestamp":     float64(m.Time.UnixMilli()) / 1000,
		"level":         m.Level,
		"_service":      w.cfg.Service,
		"_node":         host,
	}
	if m.Short == "" {
		doc["short_message"] = "-"
	}
	if m.Full != "" {
		doc["full_message"] = m.Full
	}
	for k, v := range m.Fields {
		k = fieldRe.ReplaceAllString(k, "_")
		switch k {
		case "", "id":
			k = "field_" + k
		case "node": // logun konusu olan DNS düğümü; _node gönderen sunucudur
			k = "dns_node"
		case "service", "host":
			k = "attr_" + k
		}
		switch v := v.(type) {
		case string, bool, int, int32, int64, uint32, uint64, float64:
			doc["_"+k] = v
		case error:
			doc["_"+k] = v.Error()
		case time.Duration:
			doc["_"+k] = v.String()
		case time.Time:
			doc["_"+k] = v.UTC().Format(time.RFC3339)
		default:
			// netip.Addr gibi metin biçimi olan türler tırnaksız gitsin;
			// json.Marshal yalnızca dilim, map ve struct için.
			if s, ok := textValue(v); ok {
				doc["_"+k] = s
			} else if b, err := json.Marshal(v); err == nil {
				doc["_"+k] = string(b)
			}
		}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append(b, 0), nil
}

// textValue, TextMarshaler veya Stringer olan değerin metnini döndürür.
// Nil işaretçi alıcısında panik olursa değer json.Marshal'a bırakılır.
func textValue(v any) (s string, ok bool) {
	defer func() {
		if recover() != nil {
			s, ok = "", false
		}
	}()
	switch v := v.(type) {
	case encoding.TextMarshaler:
		b, err := v.MarshalText()
		return string(b), err == nil
	case fmt.Stringer:
		return v.String(), true
	}
	return "", false
}

// ---- slog köprüsü ----

// Handler, kayıtları Next'e yazar ve aynı anda W'ye gönderir.
type Handler struct {
	Next  slog.Handler
	W     *Writer
	attrs map[string]any
	group string
}

// NewHandler next'i saran bir slog.Handler döner.
func NewHandler(next slog.Handler, w *Writer) *Handler {
	return &Handler{Next: next, W: w}
}

func (h *Handler) Enabled(ctx context.Context, l slog.Level) bool { return h.Next.Enabled(ctx, l) }

func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	err := h.Next.Handle(ctx, r)
	if h.W == nil || !h.W.Enabled() {
		return err
	}
	f := maps.Clone(h.attrs)
	if f == nil {
		f = map[string]any{}
	}
	r.Attrs(func(a slog.Attr) bool {
		addAttr(f, h.group, a)
		return true
	})
	Normalize(f)
	h.W.Send(Message{Time: r.Time, Level: slogLevel(r.Level), Short: r.Message, Fields: f})
	return err
}

func (h *Handler) WithAttrs(as []slog.Attr) slog.Handler {
	n := &Handler{Next: h.Next.WithAttrs(as), W: h.W, group: h.group, attrs: maps.Clone(h.attrs)}
	if n.attrs == nil {
		n.attrs = map[string]any{}
	}
	for _, a := range as {
		addAttr(n.attrs, h.group, a)
	}
	return n
}

func (h *Handler) WithGroup(name string) slog.Handler {
	g := name
	if h.group != "" {
		g = h.group + "_" + name
	}
	return &Handler{Next: h.Next.WithGroup(name), W: h.W, group: g, attrs: h.attrs}
}

func addAttr(f map[string]any, group string, a slog.Attr) {
	v := a.Value.Resolve()
	k := a.Key
	if group != "" {
		k = group + "_" + k
	}
	if v.Kind() == slog.KindGroup {
		for _, ga := range v.Group() {
			addAttr(f, k, ga)
		}
		return
	}
	f[k] = v.Any()
}

func slogLevel(l slog.Level) int {
	switch {
	case l >= slog.LevelError:
		return LevelError
	case l >= slog.LevelWarn:
		return LevelWarning
	case l >= slog.LevelInfo:
		return LevelInfo
	default:
		return LevelDebug
	}
}

// Normalize ortak alanları doldurur: user (user, actor veya Kerberos
// principal'ından) ve source_ip (ip, addr veya remote_addr; port atılır).
// Graylog'da her servis için aynı alan adlarıyla filtrelenebilsin diye.
func Normalize(f map[string]any) {
	if _, ok := f["user"]; !ok {
		for _, k := range []string{"actor", "username", "principal"} {
			if s, ok := f[k].(string); ok && s != "" {
				f["user"] = s
				break
			}
		}
	}
	if _, ok := f["source_ip"]; !ok {
		for _, k := range []string{"ip", "remote_addr", "client_ip", "addr"} {
			s, ok := f[k].(string)
			if !ok || s == "" {
				if st, ok2 := f[k].(interface{ String() string }); ok2 {
					s, ok = st.String(), true
				}
			}
			if !ok || s == "" {
				continue
			}
			if h, _, err := net.SplitHostPort(s); err == nil {
				s = h
			}
			if net.ParseIP(s) != nil {
				f["source_ip"] = s
				break
			}
		}
	}
}
