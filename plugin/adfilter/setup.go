package adfilter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/a1is3n/adfilter/internal/clickhouse"
	"github.com/a1is3n/adfilter/internal/config"
	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/gelf"
	"github.com/a1is3n/adfilter/internal/nodeclient"
	"github.com/a1is3n/adfilter/internal/querylog"
	"github.com/a1is3n/adfilter/internal/state"
)

const pluginName = "adfilter"

var log = nodeLogger{clog.NewWithPlugin(pluginName)}

func init() { plugin.Register(pluginName, setup) }

// InsertDirective, "adfilter"ı direktif listesinde "cache"in hemen önüne,
// "adforward"u "forward"un hemen önüne ekler. Böylece engelleme kararı
// istemciye göre her sorguda verilir, cache yalnızca upstream cevaplarını
// tutar ve paneldeki yönlendirmeler Corefile'daki forward'dan önce uygulanır.
// Liste zaten adfilter içeriyorsa olduğu gibi döner.
func InsertDirective(directives []string) []string {
	if slices.Contains(directives, pluginName) {
		return directives
	}
	i, j := slices.Index(directives, "cache"), slices.Index(directives, "forward")
	if i < 0 || j < i {
		panic("adfilter: direktif listesinde cache ve ondan sonra forward olmalı")
	}
	out := slices.Insert(slices.Clone(directives), j, forwardPluginName)
	return slices.Insert(out, i, pluginName)
}

// options Corefile'dan okunan ayarlardır. İki moddan biri kullanılır:
//
// Statik YAML:
//
//	adfilter [YAPILANDIRMA_YOLU] {
//	    config YAPILANDIRMA_YOLU
//	    reload 5s
//	}
//
// Kontrol düzlemi (adfilter-api):
//
//	adfilter {
//	    api filtre.example.internal:8443
//	    token_file /run/secrets/adfilter_node_token   # veya ADFILTER_NODE_TOKEN
//	    ca_file /etc/adfilter/ca.pem                   # opsiyonel; yoksa sistem kökleri
//	    state_dir /var/lib/adfilter
//	    node_name dns1                                 # opsiyonel; varsayılan hostname
//	    startup_timeout 30s                            # diskte snapshot yoksa ilk durum için bekleme
//	    max_age 24h                                    # diskteki snapshot bundan eskiyse uyar
//	    session_hold 8h                                # API yokken oturumları koru (off: kapalı)
//	    on_unavailable fail_open                       # fail_open (varsayılan) | fail_closed
//	    emergency_config /etc/adfilter/emergency.yaml  # fail_open için zorunlu
//	}
//
// Sorgu logları (iki modda da; log_url yoksa veya "off" ise kapalı):
//
//	log_url https://filtre.example.internal:9443               # ClickHouse HTTPS arayüzü
//	log_user adfilter_node                             # varsayılan; yalnızca INSERT yetkili
//	log_password_file /run/secrets/clickhouse_node_password
//	log_ca_file /etc/adfilter/ca.pem                   # varsayılan ca_file; yoksa sistem kökleri
//	log_queue 100000                                   # bellek kuyruğu (kayıt)
//	log_batch 10000                                    # gönderim başına en fazla kayıt
//	log_flush 1s                                       # gönderim aralığı
//	log_timeout 10s                                    # yazma zaman aşımı
//	log_spool_dir /var/lib/adfilter/logspool           # varsayılan state_dir/logspool; off => kapalı
//	log_spool_max 1GB                                  # disk tamponu üst sınırı
//
// Graylog (GELF TCP; iki modda da). Kontrol düzlemindeki ayar (panel) doluysa
// o kullanılır; buradaki adres acil durum modunda ve ayar boşken geçerlidir:
//
//	gelf_address graylog.example.internal:12201                # off => kapalı
//	gelf_tls true                                      # sunucu ca_file ve sistem kökleriyle doğrulanır
//
// Kontrol düzlemine startup_timeout içinde ulaşılamazsa ve diskte geçerli
// snapshot yoksa: fail_open'da düğüm emergency_config'teki statik YAML ile
// açılır (acil durum modu; ERROR logu ve coredns_adfilter_emergency_mode=1),
// fail_closed'da açılmaz. Acil durum yapılandırması her açılışta doğrulanır;
// gerçek durum geldiğinde acil durum modu kendiliğinden kapanır.
type options struct {
	configPath string
	reload     time.Duration

	api            string
	tokenFile      string
	caFile         string
	stateDir       string
	nodeName       string
	startupTimeout time.Duration
	maxAge         time.Duration
	sessionHold    time.Duration // 0 => nodeclient varsayılanı (8 saat), <0 => kapalı
	onUnavailable  string
	emergencyPath  string
	gelfAddress    string
	gelfTLS        bool

	log logOptions
}

type logOptions struct {
	url          string
	user         string
	passwordFile string
	caFile       string
	queue        int
	batch        int
	flush        time.Duration
	timeout      time.Duration
	spoolDir     string // "off" => kapalı
	spoolMax     int64
}

const (
	failOpen   = "fail_open"
	failClosed = "fail_closed"
)

func setup(c *caddy.Controller) error {
	o, err := parse(c)
	if err != nil {
		return plugin.Error(pluginName, err)
	}
	setupGELF(o)
	store := &engine.Store{}
	rep := &nodeReport{started: procStart}
	ctx, cancel := context.WithCancel(context.Background())
	c.OnShutdown(func() error {
		cancel()
		return nil
	})

	if o.api != "" {
		err = setupAPI(ctx, c, o, store, rep)
	} else {
		err = setupFile(ctx, c, o, store)
		emergencyMode.Set(0)
		controlPlaneConnected.Set(0)
		snapshotVersion.Set(0)
	}
	if err != nil {
		cancel()
		return plugin.Error(pluginName, err)
	}
	ql, err := setupLog(c, o)
	if err != nil {
		cancel()
		return plugin.Error(pluginName, err)
	}
	rep.setLogger(ql)
	sharedByConfig.Store(dnsserver.GetConfig(c), &shared{store: store, rep: rep})
	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		return &AdFilter{Next: next, Store: store, Now: time.Now, Log: ql}
	})
	return nil
}

// logMetrics Corefile yeniden yüklemelerinde aynı kalır (varsayılan registry).
var logMetrics = func() *querylog.Metrics {
	m := querylog.NewMetrics(plugin.Namespace, "adfilter")
	prometheus.MustRegister(m.Collectors()...)
	return m
}()

// setupLog sorgu loglayıcısını kurar; log_url yoksa nil döner. Loglayıcı
// sunucu başlarken çalışır, kapanışta kuyruktakileri gönderir (veya tampona yazar).
func setupLog(c *caddy.Controller, o *options) (*querylog.Logger, error) {
	lo := o.log
	if lo.url == "" || lo.url == "off" {
		return nil, nil
	}
	if lo.passwordFile == "" {
		return nil, errors.New("log_url için log_password_file gerekli")
	}
	pw, err := clickhouse.ReadPassword(lo.passwordFile)
	if err != nil {
		return nil, fmt.Errorf("log_password_file: %w", err)
	}
	ca := lo.caFile
	if ca == "" {
		ca = o.caFile
	}
	ch, err := clickhouse.New(clickhouse.Config{URL: lo.url, User: lo.user, Password: pw, CAFile: ca, Timeout: lo.timeout})
	if err != nil {
		return nil, err
	}
	node := o.nodeName
	if node == "" {
		node, _ = os.Hostname()
	}
	spoolDir := lo.spoolDir
	switch spoolDir {
	case "off":
		spoolDir = ""
	case "":
		spoolDir = filepath.Join(o.stateDir, "logspool")
	}
	ql, err := querylog.New(querylog.Config{
		Node: node, Sink: ch, QueueSize: lo.queue, BatchSize: lo.batch, FlushInterval: lo.flush,
		InsertTimeout: lo.timeout, SpoolDir: spoolDir, SpoolMax: lo.spoolMax, Metrics: logMetrics,
		Infof: log.Infof, Warnf: log.Warningf,
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.OnStartup(func() error {
		go func() { defer close(done); ql.Run(ctx) }()
		log.Infof("sorgu logları %s adresine yazılıyor (düğüm %s, disk tamponu %q)", lo.url, node, spoolDir)
		return nil
	})
	c.OnShutdown(func() error {
		cancel()
		select {
		case <-done:
		case <-time.After(lo.timeout + 5*time.Second):
			log.Warningf("sorgu loglayıcısı zamanında kapanmadı")
		}
		return nil
	})
	return ql, nil
}

func setupFile(ctx context.Context, c *caddy.Controller, o *options, store *engine.Store) error {
	w := &config.Watcher{Path: o.configPath, Interval: o.reload, Store: store, Logf: log.Infof}
	if err := w.Init(); err != nil {
		return fmt.Errorf("%s: %w", o.configPath, err)
	}
	c.OnStartup(func() error {
		go w.Run(ctx)
		return nil
	})
	return nil
}

func setupAPI(ctx context.Context, c *caddy.Controller, o *options, store *engine.Store, rep *nodeReport) error {
	token := os.Getenv("ADFILTER_NODE_TOKEN")
	if o.tokenFile != "" {
		b, err := os.ReadFile(o.tokenFile)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(b))
	}
	if token == "" {
		return errors.New("düğüm token'ı gerekli (token_file veya ADFILTER_NODE_TOKEN)")
	}

	// Acil durum yapılandırması kullanılmasa da her açılışta doğrulanır;
	// gerektiği an bozuk olduğu anlaşılmasın.
	var emergency *engine.Snapshot
	if o.emergencyPath != "" {
		snap, err := config.Load(o.emergencyPath)
		if err != nil {
			return fmt.Errorf("acil durum yapılandırması %s geçersiz: %w", o.emergencyPath, err)
		}
		emergency = snap
	}

	emergencyMode.Set(0)
	controlPlaneConnected.Set(0)
	cl, err := nodeclient.New(nodeclient.Config{
		Addr: o.api, Token: token, CAFile: o.caFile, StateDir: o.stateDir, NodeName: o.nodeName, MaxAge: o.maxAge,
		SessionHold: o.sessionHold,
		Infof:       log.Infof, Warnf: log.Warningf, Errorf: log.Errorf,
		OnSnapshot: func(v uint64) {
			snapshotVersion.Set(float64(v))
			emergencyMode.Set(0)
			if d, ok := rep.emergencyEnd(); ok {
				log.eventf(gelf.LevelWarning, "emergency_mode_end", map[string]any{"duration": d.Round(time.Second)},
					"acil durum modu sona erdi (%s sürdü); kontrol düzleminden sürüm %d uygulandı", d.Round(time.Second), v)
			}
		},
		OnConnection: func(up bool) {
			boolGauge(controlPlaneConnected, up)
			ev, msg, lvl := "control_plane_connected", "kontrol düzlemine bağlanıldı", gelf.LevelInfo
			if !up {
				ev, msg, lvl = "control_plane_lost", "kontrol düzlemi bağlantısı koptu", gelf.LevelWarning
			}
			nodeGELFSend(lvl, ev, msg, map[string]any{"api": o.api})
			cpDown.update(ctx, up, o.api)
		},
		OnMissingLists: func(n int) {
			categoryListsMissing.Set(float64(n))
			rep.setMissing(n)
		},
		OnSettings: func(s state.Settings) { gelfFromSettings(s.GELFAddress, s.GELFTLS) },
		Report:     rep.build,
	}, store)
	if err != nil {
		return err
	}
	rep.version = cl.Version
	if _, err := cl.LoadPersisted(); err != nil {
		// Bozuk dosya yok sayılır; API'den tam snapshot alınacak.
		log.Warningf("diskteki snapshot kullanılamıyor: %v", err)
	}
	go cl.Run(ctx)
	select {
	case <-cl.Ready():
		return nil
	case <-time.After(o.startupTimeout):
	}

	if o.onUnavailable == failClosed {
		return fmt.Errorf("%s içinde kontrol düzleminden durum alınamadı ve diskte geçerli snapshot yok (on_unavailable fail_closed)", o.startupTimeout)
	}
	// "cached" kategoriler diskteki son listelerle yeniden derlenir; olmayanlar
	// listesiz kalır (yalnızca yerleşik doh-bypass ve elle yazılanlar).
	var cache config.CacheResult
	if snap, cr, err := config.LoadWithCache(o.emergencyPath, cl); err != nil {
		log.Errorf("acil durum yapılandırması diskteki listelerle derlenemedi, listesiz kullanılıyor: %v", err)
	} else {
		emergency, cache = snap, cr
	}
	if !cl.UseFallback(emergency) {
		return nil // tam bu arada gerçek snapshot geldi
	}
	emergencyMode.Set(1)
	snapshotVersion.Set(0)
	categoryListsMissing.Set(float64(len(cache.Missing)))
	rep.setMissing(len(cache.Missing))
	rep.emergencyStart(cache.Loaded, cache.Missing)
	log.eventf(gelf.LevelError, "emergency_mode", map[string]any{"api": o.api, "lists_loaded": cache.Loaded,
		"lists_missing": cache.Missing}, "ACİL DURUM MODU: %s içinde kontrol düzlemine (%s) ulaşılamadı ve diskte geçerli snapshot yok; "+
		"acil durum yapılandırması %s uygulanıyor (diskteki listeler: %v; bulunamayanlar: %v). "+
		"Kontrol düzlemine bağlanılınca normal moda dönülecek.",
		o.startupTimeout, o.api, o.emergencyPath, cache.Loaded, cache.Missing)
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if !cl.InFallback() {
					return
				}
				log.eventf(gelf.LevelError, "emergency_mode", map[string]any{"api": o.api},
					"ACİL DURUM MODU sürüyor: kontrol düzlemine (%s) hâlâ ulaşılamıyor; %s uygulanıyor", o.api, o.emergencyPath)
			}
		}
	}()
	return nil
}

func parse(c *caddy.Controller) (*options, error) {
	o := &options{reload: 5 * time.Second, stateDir: "/var/lib/adfilter", startupTimeout: 30 * time.Second, maxAge: 24 * time.Hour,
		onUnavailable: failOpen, log: logOptions{user: "adfilter_node", queue: querylog.DefaultQueueSize,
			batch: querylog.DefaultBatchSize, flush: querylog.DefaultFlushInterval, timeout: querylog.DefaultInsertTimeout,
			spoolMax: querylog.DefaultSpoolMax}}
	n := 0
	for c.Next() {
		if n++; n > 1 {
			return nil, c.Err("adfilter bir sunucu bloğunda yalnızca bir kez kullanılabilir")
		}
		switch args := c.RemainingArgs(); len(args) {
		case 0:
		case 1:
			o.configPath = args[0]
		default:
			return nil, c.ArgErr()
		}
		for c.NextBlock() {
			key := c.Val()
			if !c.NextArg() {
				return nil, c.ArgErr()
			}
			val := c.Val()
			var err error
			switch key {
			case "config":
				o.configPath = val
			case "reload":
				o.reload, err = duration(val, 100*time.Millisecond)
			case "api":
				o.api = val
			case "token_file":
				o.tokenFile = val
			case "ca_file":
				o.caFile = val
			case "state_dir":
				o.stateDir = val
			case "node_name":
				o.nodeName = val
			case "startup_timeout":
				o.startupTimeout, err = duration(val, time.Second)
			case "max_age":
				o.maxAge, err = duration(val, time.Minute)
			case "session_hold":
				if val == "off" {
					o.sessionHold = -1
				} else {
					o.sessionHold, err = duration(val, time.Minute)
				}
			case "on_unavailable":
				if val != failOpen && val != failClosed {
					err = fmt.Errorf("%s veya %s olmalı", failOpen, failClosed)
				}
				o.onUnavailable = val
			case "emergency_config":
				o.emergencyPath = val
			case "gelf_address":
				if val != "off" {
					o.gelfAddress = val
				}
			case "gelf_tls":
				o.gelfTLS, err = strconv.ParseBool(val)
			case "log_url":
				o.log.url = val
			case "log_user":
				o.log.user = val
			case "log_password_file":
				o.log.passwordFile = val
			case "log_ca_file":
				o.log.caFile = val
			case "log_queue":
				o.log.queue, err = positive(val, 1000)
			case "log_batch":
				o.log.batch, err = positive(val, 1)
			case "log_flush":
				o.log.flush, err = duration(val, 100*time.Millisecond)
			case "log_timeout":
				o.log.timeout, err = duration(val, time.Second)
			case "log_spool_dir":
				o.log.spoolDir = val
			case "log_spool_max":
				o.log.spoolMax, err = parseSize(val)
			default:
				return nil, c.Errf("bilinmeyen ayar %q", key)
			}
			if err != nil {
				return nil, c.Errf("%s: %v", key, err)
			}
			if c.NextArg() {
				return nil, c.ArgErr()
			}
		}
	}
	switch {
	case o.configPath != "" && o.api != "":
		return nil, c.Err("config ve api birlikte kullanılamaz")
	case o.configPath == "" && o.api == "":
		return nil, c.Err("yapılandırma dosyası (config) veya kontrol düzlemi adresi (api) gerekli")
	case o.api == "" && o.emergencyPath != "":
		return nil, c.Err("emergency_config yalnızca api modunda kullanılır")
	case o.api != "" && o.onUnavailable == failOpen && o.emergencyPath == "":
		return nil, c.Err("on_unavailable fail_open için emergency_config gerekli (veya on_unavailable fail_closed)")
	}
	return o, nil
}

func positive(s string, min int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < min {
		return 0, fmt.Errorf("geçersiz sayı %q (en az %d)", s, min)
	}
	return n, nil
}

// parseSize "1GB", "512MB", "64KB" veya bayt sayısını okur (1 KB = 1024 bayt).
// En az 1 MB.
func parseSize(s string) (int64, error) {
	u := strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, x := range []struct {
		suffix string
		m      int64
	}{{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1}} {
		if v, ok := strings.CutSuffix(u, x.suffix); ok {
			u, mult = strings.TrimSpace(v), x.m
			break
		}
	}
	n, err := strconv.ParseInt(u, 10, 64)
	if err != nil || n <= 0 || n > (1<<62)/mult || n*mult < 1<<20 {
		return 0, fmt.Errorf("geçersiz boyut %q (ör. 1GB, 512MB; en az 1MB)", s)
	}
	return n * mult, nil
}

func duration(s string, min time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil || d < min {
		return 0, fmt.Errorf("geçersiz süre %q (en az %s)", s, min)
	}
	return d, nil
}
