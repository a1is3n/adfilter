package querylog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/a1is3n/adfilter/internal/clickhouse"
)

// Sink gövdeleri ClickHouse'a yazar (*clickhouse.Client).
type Sink interface {
	Insert(ctx context.Context, table, token string, gz []byte) error
}

// Varsayılanlar.
const (
	DefaultQueueSize     = 100_000
	DefaultBatchSize     = 10_000
	DefaultFlushInterval = time.Second
	DefaultInsertTimeout = 10 * time.Second
	DefaultSpoolMax      = 1 << 30
)

// Düşürme sebepleri (metrik etiketi).
const (
	DropQueueFull   = "queue_full"  // bellek kuyruğu dolu
	DropSpoolFull   = "spool_full"  // disk tamponu doldu, en eski kayıtlar silindi
	DropSpoolError  = "spool_error" // disk tamponuna yazılamadı/okunamadı
	DropUnavailable = "unavailable" // ClickHouse'a ulaşılamadı ve disk tamponu kapalı
	DropRejected    = "rejected"    // ClickHouse veriyi reddetti (yeniden denenmez)
)

// Metrics loglayıcının Prometheus metrikleridir.
type Metrics struct {
	Sent          prometheus.Counter
	Dropped       *prometheus.CounterVec
	InsertErrors  prometheus.Counter
	Up            prometheus.Gauge
	QueueLength   prometheus.Gauge
	SpoolSegments prometheus.Gauge
	SpoolBytes    prometheus.Gauge
}

// NewMetrics kayıtsız metrikler oluşturur; çağıran Collectors ile kaydeder.
func NewMetrics(namespace, subsystem string) *Metrics {
	o := func(name, help string) prometheus.Opts {
		return prometheus.Opts{Namespace: namespace, Subsystem: subsystem, Name: name, Help: help}
	}
	return &Metrics{
		Sent: prometheus.NewCounter(prometheus.CounterOpts(o("log_sent_total",
			"ClickHouse'a yazılan sorgu logu sayısı."))),
		Dropped: prometheus.NewCounterVec(prometheus.CounterOpts(o("log_dropped_total",
			"Düşürülen sorgu logu sayısı (reason: queue_full, spool_full, spool_error, unavailable, rejected).")),
			[]string{"reason"}),
		InsertErrors: prometheus.NewCounter(prometheus.CounterOpts(o("log_insert_errors_total",
			"Başarısız ClickHouse yazma denemeleri."))),
		Up: prometheus.NewGauge(prometheus.GaugeOpts(o("log_clickhouse_up",
			"1: son ClickHouse yazması başarılı."))),
		QueueLength: prometheus.NewGauge(prometheus.GaugeOpts(o("log_queue_length",
			"Bellek kuyruğundaki kayıt sayısı."))),
		SpoolSegments: prometheus.NewGauge(prometheus.GaugeOpts(o("log_spool_segments",
			"Disk tamponunda bekleyen gövde sayısı."))),
		SpoolBytes: prometheus.NewGauge(prometheus.GaugeOpts(o("log_spool_bytes",
			"Disk tamponunun boyutu (bayt)."))),
	}
}

// Collectors kaydedilecek metrikleri döner.
func (m *Metrics) Collectors() []prometheus.Collector {
	return []prometheus.Collector{m.Sent, m.Dropped, m.InsertErrors, m.Up, m.QueueLength, m.SpoolSegments, m.SpoolBytes}
}

// Config loglayıcı ayarlarıdır.
type Config struct {
	Node string // dns_log.node
	Sink Sink

	QueueSize     int           // bellek kuyruğu (kayıt); varsayılan 100.000
	BatchSize     int           // gönderim başına en fazla kayıt; varsayılan 10.000
	FlushInterval time.Duration // varsayılan 1s
	InsertTimeout time.Duration // varsayılan 10s

	// SpoolDir boşsa disk tamponu kapalıdır: gönderilemeyen kayıtlar düşer.
	SpoolDir string
	SpoolMax int64 // bayt; varsayılan 1 GiB

	Metrics *Metrics // nil => kayıtsız metrikler
	Infof   func(format string, args ...any)
	Warnf   func(format string, args ...any)
}

// Logger sorgu loglarını toplar ve gönderir.
type Logger struct {
	cfg   Config
	m     *Metrics
	ch    chan Entry
	spool *spool

	// down: ClickHouse'a yazılamıyor veya tamponda bekleyen gövde var; yeni
	// gövdeler sıranın bozulmaması için doğrudan tampona yazılır.
	down atomic.Bool
	up   atomic.Int32 // son yazmanın sonucu (log geçişleri için): 0 bilinmiyor, 1 başarılı, 2 başarısız
	wake chan struct{}

	boot string
	seq  atomic.Uint64

	// Durum raporu (Status) için.
	dropped    atomic.Uint64
	spoolBytes atomic.Int64
	errMu      sync.Mutex
	lastErr    string
	lastErrAt  time.Time
	lastOKAt   time.Time
}

// Status loglayıcının anlık durumudur (düğüm durum raporu).
type Status struct {
	QueueLen     int       `json:"queue_len"`
	QueueCap     int       `json:"queue_cap"`
	SpoolEnabled bool      `json:"spool_enabled"`
	SpoolBytes   int64     `json:"spool_bytes"`
	SpoolMax     int64     `json:"spool_max"`
	Dropped      uint64    `json:"dropped"` // başlangıçtan beri, tüm nedenler
	Writing      bool      `json:"writing"` // son yazma başarılı (henüz yazılmadıysa da true)
	LastError    string    `json:"last_error,omitempty"`
	LastErrorAt  time.Time `json:"last_error_at,omitzero"`
	LastOKAt     time.Time `json:"last_ok_at,omitzero"`
}

// Status anlık durumu döner.
func (l *Logger) Status() Status {
	l.errMu.Lock()
	defer l.errMu.Unlock()
	return Status{QueueLen: len(l.ch), QueueCap: cap(l.ch), SpoolEnabled: l.spool != nil,
		SpoolBytes: l.spoolBytes.Load(), SpoolMax: l.cfg.SpoolMax, Dropped: l.dropped.Load(),
		Writing: l.up.Load() != 2 && !l.down.Load(), LastError: l.lastErr, LastErrorAt: l.lastErrAt, LastOKAt: l.lastOKAt}
}

func (l *Logger) drop(reason string, n int) {
	l.m.Dropped.WithLabelValues(reason).Add(float64(n))
	l.dropped.Add(uint64(n))
}

// New loglayıcıyı oluşturur; Run ile çalıştırılır.
func New(cfg Config) (*Logger, error) {
	if cfg.Sink == nil {
		return nil, errors.New("querylog: Sink gerekli")
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = DefaultQueueSize
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = DefaultBatchSize
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = DefaultFlushInterval
	}
	if cfg.InsertTimeout <= 0 {
		cfg.InsertTimeout = DefaultInsertTimeout
	}
	if cfg.SpoolMax <= 0 {
		cfg.SpoolMax = DefaultSpoolMax
	}
	if cfg.Metrics == nil {
		cfg.Metrics = NewMetrics("", "")
	}
	nop := func(string, ...any) {}
	if cfg.Infof == nil {
		cfg.Infof = nop
	}
	if cfg.Warnf == nil {
		cfg.Warnf = nop
	}
	b := make([]byte, 8)
	rand.Read(b)
	l := &Logger{cfg: cfg, m: cfg.Metrics, ch: make(chan Entry, cfg.QueueSize), wake: make(chan struct{}, 1),
		boot: hex.EncodeToString(b)}
	if cfg.SpoolDir != "" {
		var err error
		if l.spool, err = openSpool(cfg.SpoolDir, cfg.SpoolMax); err != nil {
			return nil, fmt.Errorf("disk tamponu %s: %w", cfg.SpoolDir, err)
		}
		segs, err := l.spool.list()
		if err != nil {
			return nil, fmt.Errorf("disk tamponu %s: %w", cfg.SpoolDir, err)
		}
		l.setSpool(segs)
		if len(segs) > 0 {
			n, size := usage(segs)
			cfg.Infof("disk tamponunda önceki çalışmadan %d gövde (%d bayt) var; ClickHouse'a gönderilecek", n, size)
			l.down.Store(true)
			l.signal()
		}
	}
	return l, nil
}

// Log kaydı kuyruğa ekler. Bloklamaz: kuyruk doluysa kayıt düşürülür.
func (l *Logger) Log(e Entry) {
	select {
	case l.ch <- e:
	default:
		l.drop(DropQueueFull, 1)
	}
}

// Run loglayıcıyı ctx bitene kadar çalıştırır. Kapanışta kuyrukta kalan
// kayıtlar gönderilir (ulaşılamazsa tampona yazılır).
func (l *Logger) Run(ctx context.Context) {
	var wg sync.WaitGroup
	if l.spool != nil {
		wg.Add(1)
		go func() { defer wg.Done(); l.drain(ctx) }()
	}
	l.batch(ctx)
	wg.Wait()
}

func (l *Logger) batch(ctx context.Context) {
	buf := make([]Entry, 0, l.cfg.BatchSize)
	t := time.NewTicker(l.cfg.FlushInterval)
	defer t.Stop()
	flush := func(fctx context.Context) {
		if len(buf) > 0 {
			l.flush(fctx, buf)
			buf = buf[:0]
		}
	}
	for {
		select {
		case e := <-l.ch:
			buf = append(buf, e)
			if len(buf) >= l.cfg.BatchSize {
				flush(ctx)
			}
		case <-t.C:
			flush(ctx)
			l.m.QueueLength.Set(float64(len(l.ch)))
		case <-ctx.Done():
			// Kalanlar yeni bir bağlamla gönderilir; ulaşılamazsa tampona.
			fctx, cancel := context.WithTimeout(context.Background(), l.cfg.InsertTimeout)
			defer cancel()
		rest:
			for {
				select {
				case e := <-l.ch:
					buf = append(buf, e)
					if len(buf) >= l.cfg.BatchSize {
						flush(fctx)
					}
				default:
					break rest
				}
			}
			flush(fctx)
			l.m.QueueLength.Set(0)
			return
		}
	}
}

func (l *Logger) token() string {
	return fmt.Sprintf("%s%08x", l.boot, l.seq.Add(1))
}

// flush bir grup kaydı gönderir veya tampona yazar.
func (l *Logger) flush(ctx context.Context, entries []Entry) {
	n := len(entries)
	gz, err := encode(l.cfg.Node, entries)
	if err != nil { // olmamalı: tüm alanlar JSON'a çevrilebilir
		l.cfg.Warnf("sorgu logları kodlanamadı: %v", err)
		l.drop(DropRejected, n)
		return
	}
	tok := l.token()
	if l.spool == nil || !l.down.Load() {
		ictx, cancel := context.WithTimeout(ctx, l.cfg.InsertTimeout)
		err := l.cfg.Sink.Insert(ictx, Table, tok, gz)
		cancel()
		if err == nil {
			l.sent(n)
			return
		}
		l.failed(err)
		switch {
		case clickhouse.Rejected(err):
			l.cfg.Warnf("ClickHouse %d sorgu logunu reddetti (yeniden denenmeyecek): %v", n, err)
			l.drop(DropRejected, n)
			return
		case l.spool == nil:
			l.drop(DropUnavailable, n)
			return
		}
		l.down.Store(true)
	}
	l.toSpool(tok, n, gz)
	l.signal()
}

func (l *Logger) toSpool(tok string, n int, gz []byte) {
	evicted, segs, err := l.spool.put(tok, n, gz)
	if err != nil {
		l.cfg.Warnf("disk tamponuna (%s) yazılamadı; %d sorgu logu düşürüldü: %v", l.cfg.SpoolDir, n, err)
		l.drop(DropSpoolError, n)
		return
	}
	if len(evicted) > 0 {
		rows := 0
		for _, s := range evicted {
			rows += s.rows
		}
		l.cfg.Warnf("disk tamponu doldu (en fazla %d bayt); en eski %d sorgu logu silindi", l.cfg.SpoolMax, rows)
		l.drop(DropSpoolFull, rows)
	}
	l.setSpool(segs)
}

func (l *Logger) setSpool(segs []segment) {
	n, size := usage(segs)
	l.m.SpoolSegments.Set(float64(n))
	l.m.SpoolBytes.Set(float64(size))
	l.spoolBytes.Store(size)
}

func (l *Logger) signal() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

func (l *Logger) sent(n int) {
	l.m.Sent.Add(float64(n))
	l.m.Up.Set(1)
	l.errMu.Lock()
	l.lastOKAt = time.Now()
	l.errMu.Unlock()
	if l.up.Swap(1) == 2 {
		l.cfg.Infof("ClickHouse'a yeniden yazılabiliyor")
	}
}

func (l *Logger) failed(err error) {
	l.m.InsertErrors.Inc()
	l.m.Up.Set(0)
	l.errMu.Lock()
	l.lastErr, l.lastErrAt = err.Error(), time.Now()
	l.errMu.Unlock()
	if l.up.Swap(2) != 2 {
		where := "kayıtlar düşürülüyor (disk tamponu kapalı)"
		if l.spool != nil {
			where = "kayıtlar disk tamponuna yazılıyor (" + l.cfg.SpoolDir + ")"
		}
		l.cfg.Warnf("ClickHouse'a sorgu logu yazılamıyor; %s: %v", where, err)
	}
}

// drain tampondaki gövdeleri en eskiden başlayarak gönderir. Başarısızlıkta
// 1 sn'den 30 sn'ye kadar artan aralıklarla yeniden dener.
func (l *Logger) drain(ctx context.Context) {
	const maxBackoff = 30 * time.Second
	backoff := time.Second
	var retryAt time.Time // başarısızlıktan sonra bu ana kadar yeni gövdeler beklenir
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	idle := time.NewTicker(30 * time.Second) // başka bir süreç örneğinin bıraktıkları
	defer idle.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.wake:
			if time.Now().Before(retryAt) {
				continue
			}
		case <-timer.C:
		case <-idle.C:
			if time.Now().Before(retryAt) {
				continue
			}
		}
		for ctx.Err() == nil {
			segs, err := l.spool.list()
			if err != nil {
				l.cfg.Warnf("disk tamponu okunamadı: %v", err)
				break
			}
			l.setSpool(segs)
			if len(segs) == 0 {
				l.down.Store(false)
				backoff = time.Second
				break
			}
			seg := segs[0]
			body, err := l.spool.read(seg)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					l.cfg.Warnf("disk tamponundaki %s okunamadı; siliniyor: %v", seg.name, err)
					l.drop(DropSpoolError, seg.rows)
					l.spool.remove(seg)
				}
				continue
			}
			ictx, cancel := context.WithTimeout(ctx, l.cfg.InsertTimeout)
			err = l.cfg.Sink.Insert(ictx, Table, seg.token, body)
			cancel()
			if err == nil {
				l.spool.remove(seg)
				l.sent(seg.rows)
				backoff = time.Second
				continue
			}
			if ctx.Err() != nil {
				return
			}
			l.failed(err)
			if clickhouse.Rejected(err) {
				l.cfg.Warnf("ClickHouse disk tamponundaki %d sorgu logunu reddetti; siliniyor: %v", seg.rows, err)
				l.drop(DropRejected, seg.rows)
				l.spool.remove(seg)
				continue
			}
			retryAt = time.Now().Add(backoff)
			timer.Reset(backoff)
			backoff = min(backoff*2, maxBackoff)
			break
		}
	}
}
