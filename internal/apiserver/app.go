package apiserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"

	pb "github.com/a1is3n/adfilter/gen/adfilterv1"
	"github.com/a1is3n/adfilter/internal/addir"
	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/blob"
	"github.com/a1is3n/adfilter/internal/db"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/gelf"
	"github.com/a1is3n/adfilter/internal/heartbeat"
	"github.com/a1is3n/adfilter/internal/identity"
	"github.com/a1is3n/adfilter/internal/krb"
	"github.com/a1is3n/adfilter/internal/logdb"
	"github.com/a1is3n/adfilter/internal/nodestatus"
	"github.com/a1is3n/adfilter/internal/secretbox"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/stream"
	"github.com/a1is3n/adfilter/internal/updater"
	"github.com/a1is3n/adfilter/internal/webauth"
)

// App çalışan bir adfilter-api örneğidir.
type App struct {
	Store    *store.Store
	Hub      *stream.Hub
	Stream   *stream.Server
	Blobs    *blob.Store
	API      *api.Server
	CertFile string // düğümlerin ca_file'ı olarak kullanılabilecek sertifika
	Metrics  *prometheus.Registry
	// Heartbeat yapılandırılmışsa dolu (aksi hâlde nil).
	Directory  *addir.Dir
	Identities *identity.Resolver
	Acceptor   *krb.Acceptor // SPNEGO (heartbeat ve web SSO)
	// ClickHouse yapılandırılmışsa dolu.
	LogDB   *logdb.DB
	Web     *webauth.Manager
	Roles   *roleResolver
	Updater *updater.Updater
	// GELF servis loglarını ve audit kayıtlarını Graylog'a gönderir (adres ayarlardan).
	GELF *gelf.Writer
	// NodeStatus DNS düğümlerinin son durum raporlarıdır.
	NodeStatus *nodestatus.Registry

	APIAddr  net.Addr
	NodeAddr net.Addr
	HTTPAddr net.Addr // 80 (yönlendirme ve engelleme sayfası); kapalıysa nil

	log     *slog.Logger
	pool    *pgxpool.Pool
	db      *dbHealth
	certs   *certReloader
	ops     *ops
	cancel  context.CancelFunc
	servers []*http.Server
	wg      sync.WaitGroup
}

var systemActor = store.Actor{Name: "system"}

// Start süreci kurar ve sunucuları başlatır.
func Start(ctx context.Context, cfg *Config, log *slog.Logger) (*App, error) {
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	a := &App{pool: pool, Metrics: prometheus.NewRegistry(), NodeStatus: &nodestatus.Registry{}}
	// Servis logları ayrıca Graylog'a (GELF) gider; adres ayarlardan gelir
	// (gelfLoop). Ulaşılamazsa loglar düşürülür ve metrikte sayılır.
	gm := gelf.NewMetrics("adfilter", "")
	a.Metrics.MustRegister(gm.Collectors()...)
	var caPEM []byte
	for _, f := range []string{cfg.GELF.CAFile, cfg.LDAP.CAFile} {
		if f != "" {
			if b, err := os.ReadFile(f); err == nil {
				caPEM = append(caPEM, b...)
			}
		}
	}
	plain := log
	a.GELF = gelf.New(gelf.Config{Service: "adfilter-api", CAPEM: caPEM, Metrics: gm,
		Errorf: func(format string, args ...any) { plain.Warn(fmt.Sprintf(format, args...)) }})
	log = slog.New(gelf.NewHandler(log.Handler(), a.GELF))
	a.log = log
	ok := false
	defer func() {
		if !ok {
			a.Close()
		}
	}()

	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		return nil, fmt.Errorf("migration: %w", err)
	}
	if len(applied) > 0 {
		log.Info("migration'lar uygulandı", "files", applied)
	}
	a.Store = store.New(pool)
	a.Store.OnAudit = gelfAudit(a.GELF)
	// Düğüm Corefile'ı AD domainini ve 10.in-addr.arpa'yı AD DNS'e yönlendirir.
	a.Store.SystemForwardDomains = []string{"10.in-addr.arpa"}
	if r := strings.ToLower(cfg.Kerberos.Realm); r != "" {
		a.Store.SystemForwardDomains = append([]string{r}, a.Store.SystemForwardDomains...)
	}
	if cfg.SecretKeyFile != "" {
		if a.Store.Secrets, err = secretbox.LoadFile(cfg.SecretKeyFile); err != nil {
			return nil, fmt.Errorf("anahtar dosyası: %w", err)
		}
		if done, err := a.Store.EncryptLegacyNotify(ctx); err != nil {
			log.Warn("eski SMTP parolası şifrelenemedi", "err", err)
		} else if done {
			log.Info("düz metin saklanan SMTP parolası şifrelendi")
		}
	} else {
		log.Warn("anahtar dosyası yok (ADFILTER_SECRET_KEY_FILE); SMTP parolası saklanamaz, yalnızca kimlik doğrulamasız relay kullanılabilir")
	}
	if a.Blobs, err = blob.New(filepath.Join(cfg.DataDir, "lists")); err != nil {
		return nil, err
	}
	if err := SyncBuiltins(ctx, a.Store, a.Blobs); err != nil {
		return nil, fmt.Errorf("yerleşik kategoriler: %w", err)
	}

	tlsCfg, certFile, certs, err := loadTLS(cfg)
	if err != nil {
		return nil, fmt.Errorf("TLS: %w", err)
	}
	a.CertFile, a.certs = certFile, certs

	runCtx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.goRun(func() { a.GELF.Run(runCtx) })
	a.Hub = stream.NewHub(pool, log.With("component", "hub"))
	a.goRun(func() { a.Hub.Run(runCtx) })
	a.db = newDBHealth(pool, cfg.DatabaseDownAfter, log.With("component", "db"))
	a.db.onDown = a.Hub.DropAll
	a.goRun(func() { a.db.run(runCtx) })
	select {
	case <-a.Hub.Listening():
	case <-time.After(10 * time.Second):
		return nil, errors.New("PostgreSQL bildirimleri dinlenemedi")
	}

	if a.API, err = api.New(a.Store, a.Hub, a.Blobs, log.With("component", "api"), cfg.Admins); err != nil {
		return nil, err
	}
	a.API.PanelHosts = cfg.PanelHosts()
	if err := a.API.EnableRadius(cfg.Radius, a.Metrics); err != nil {
		return nil, err
	}
	a.Metrics.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	hb, err := a.setupHeartbeat(cfg, log)
	if err != nil {
		return nil, err
	}
	a.API.Public = hb.Register
	a.goRun(func() { hb.Run(runCtx) })
	a.setupWeb(runCtx, cfg, log.With("component", "web"))
	if err := a.setupUpdater(runCtx, cfg, log.With("component", "updater")); err != nil {
		return nil, err
	}
	lm, err := a.setupLogs(cfg, log.With("component", "clickhouse"))
	if err != nil {
		return nil, fmt.Errorf("clickhouse: %w", err)
	}
	if lm != nil {
		a.goRun(func() { lm.run(runCtx) })
		a.API.Stats = a.LogDB
	}
	a.setupOps(runCtx, cfg, log.With("component", "ops"))

	auth := stream.TokenAuth{Store: a.Store}
	a.Stream = &stream.Server{Store: a.Store, Hub: a.Hub, Log: log.With("component", "stream"), Keepalive: cfg.StreamKeepalive,
		Degraded: a.db.Down}
	g := grpc.NewServer(grpc.StreamInterceptor(stream.AuthInterceptor(auth, log.With("component", "stream"), a.db.Down)))
	pb.RegisterStateServiceServer(g, a.Stream)
	allow, _ := cfg.MetricsAllow() // LoadConfig doğruladı
	nodeHTTP := &stream.NodeHTTP{Auth: auth, Blobs: a.Blobs, Log: log.With("component", "node-http"), Status: a.NodeStatus,
		Metrics: &stream.MetricsGuard{Token: cfg.Metrics.Token, Allow: allow,
			Next: promhttp.HandlerFor(a.Metrics, promhttp.HandlerOpts{})}}
	if cfg.Metrics.Token == "" {
		log.Info("/metrics kapalı (metrics.token_file yok)")
	}

	apiSrv := &http.Server{Handler: a.API.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		TLSConfig: tlsCfg.Clone()}
	nodeSrv := &http.Server{Handler: stream.Combined(g, nodeHTTP.Handler()), ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: tlsCfg.Clone(),
		// Ölü düğüm bağlantılarını HTTP/2 PING ile tespit et.
		HTTP2: &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second}}
	if a.APIAddr, err = a.serve(apiSrv, cfg.Listen); err != nil {
		return nil, err
	}
	if cfg.HTTPListen != "" && cfg.HTTPListen != "off" {
		// 80 yalnızca yönlendirme ve engelleme sayfası sunar: kısa gövde ve yanıt
		// zaman aşımları yavaş bağlantıların goroutine tutmasını önler. API
		// sunucusuna (443) uygulanmaz: SSE canlı akışı ve büyük liste yüklemeleri var.
		httpSrv := &http.Server{Handler: a.API.HTTPHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute}
		ln, err := net.Listen("tcp", cfg.HTTPListen)
		if err != nil {
			return nil, err
		}
		a.HTTPAddr = ln.Addr()
		a.servers = append(a.servers, httpSrv)
		a.goRun(func() {
			if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.log.Error("sunucu durdu", "addr", cfg.HTTPListen, "err", err)
			}
		})
	}
	if a.NodeAddr, err = a.serve(nodeSrv, cfg.NodeListen); err != nil {
		return nil, err
	}
	a.goRun(func() { a.maintenance(runCtx, cfg) })
	a.goRun(func() { a.expireLists(runCtx, listExpiryInterval) })
	log.Info("adfilter-api başladı", "api", a.APIAddr.String(), "node_plane", a.NodeAddr.String(), "cert", certFile)
	ok = true
	return a, nil
}

// setupHeartbeat Kerberos, LDAP ve kimlik çözümleyiciyi kurar. Kerberos
// yapılandırılmamışsa uçlar 503 döner.
func (a *App) setupHeartbeat(cfg *Config, log *slog.Logger) (*heartbeat.Handler, error) {
	proxies, _ := cfg.TrustedProxies() // LoadConfig doğruladı
	hcfg := heartbeat.Config{TrustedProxies: proxies, RateLimit: cfg.Heartbeat.RateLimit,
		FailureLimit: cfg.Heartbeat.AuthFailureLimit, FailureWindow: cfg.Heartbeat.AuthFailureWindow,
		TouchInterval: cfg.Heartbeat.TouchInterval, WorkTimeout: cfg.Heartbeat.WorkTimeout, SlowLog: cfg.Heartbeat.SlowLog}
	hlog := log.With("component", "heartbeat")
	var auth heartbeat.Authenticator
	var ids heartbeat.Identities
	if !cfg.HeartbeatEnabled() {
		hlog.Warn("Kerberos yapılandırılmamış (kerberos.keytab_file); heartbeat devre dışı")
		return heartbeat.New(hcfg, nil, nil, a.Store, a.API, a.Hub, hlog, a.Metrics), nil
	}
	k := cfg.Kerberos
	kt, dropped, err := krb.LoadKeytab(k.KeytabFile, k.Realm, k.SPN, k.ServiceAccount)
	if err != nil {
		return nil, err
	}
	if len(dropped) > 0 {
		hlog.Warn("keytab'daki AES dışı anahtarlar yok sayıldı", "entries", dropped)
	}
	dir, err := a.newDirectory(cfg, kt)
	if err != nil {
		return nil, err
	}
	a.Directory = dir
	a.Identities = identity.New(dir, a.Store, identity.Config{GroupTTL: cfg.LDAP.GroupCacheTTL,
		SIDTTL: cfg.LDAP.SIDCacheTTL, StaleMax: cfg.LDAP.StaleMax}, log.With("component", "directory"), a.Metrics)
	a.Acceptor = krb.NewAcceptor(kt, k.SPN, k.Realm, k.MaxClockSkew)
	auth, ids = a.Acceptor, a.Identities
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := dir.Ping(ctx); err != nil {
			hlog.Warn("LDAP dizinine şu an ulaşılamıyor; ilk heartbeat'lerde yeniden denenecek", "url", cfg.LDAP.URL, "err", err)
		} else {
			hlog.Info("LDAP dizinine bağlanıldı", "url", cfg.LDAP.URL, "spn", k.SPN)
		}
	}()
	return heartbeat.New(hcfg, auth, ids, a.Store, a.API, a.Hub, hlog, a.Metrics), nil
}

func (a *App) newDirectory(cfg *Config, kt *keytab.Keytab) (*addir.Dir, error) {
	k := cfg.Kerberos
	kdcs := k.KDCs
	if len(kdcs) == 0 {
		u, err := url.Parse(cfg.LDAP.URL)
		if err != nil {
			return nil, fmt.Errorf("ldap.url: %w", err)
		}
		kdcs = []string{u.Hostname()}
	}
	kcfg, err := krb.NewConfig(k.Realm, kdcs)
	if err != nil {
		return nil, err
	}
	dc := addir.Config{URL: cfg.LDAP.URL, BaseDN: cfg.LDAP.BaseDN, Timeout: cfg.LDAP.Timeout,
		Krb: krb.NewClient(k.ServiceAccount, k.Realm, kt, kcfg)}
	if cfg.LDAP.CAFile != "" {
		if dc.RootCAs, err = addir.LoadCAFile(cfg.LDAP.CAFile); err != nil {
			return nil, fmt.Errorf("ldap.ca_file: %w", err)
		}
	}
	return addir.New(dc)
}

func (a *App) goRun(fn func()) {
	a.wg.Add(1)
	go func() { defer a.wg.Done(); fn() }()
}

func (a *App) serve(srv *http.Server, addr string) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	a.servers = append(a.servers, srv)
	a.goRun(func() {
		// ServeTLS, srv.TLSConfig'e h2'yi ekleyip HTTP/2'yi yapılandırır (gRPC için gerekli).
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.log.Error("sunucu durdu", "addr", addr, "err", err)
		}
	})
	return ln.Addr(), nil
}

// Close sunucuları durdurur. Süren istekler için kısa süre beklenir, sonra
// bağlantılar (uzun ömürlü gRPC akışları dahil) zorla kapatılır.
func (a *App) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, s := range a.servers {
		if err := s.Shutdown(ctx); err != nil {
			s.Close()
		}
	}
	if a.cancel != nil {
		a.cancel()
	}
	a.wg.Wait()
	if a.Directory != nil {
		a.Directory.Close()
	}
	a.pool.Close()
}

// listExpiryInterval süreli liste girdilerinin denetim aralığıdır.
const listExpiryInterval = 30 * time.Second

// expireLists süresi dolan liste girdilerini snapshot'tan düşürür; her biri
// audit'e ve Graylog'a (list_entry_changed, action=expire) yazılır.
func (a *App) expireLists(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		es, err := a.Store.ExpireListEntries(ctx)
		if err != nil && ctx.Err() == nil {
			a.log.Warn("süresi dolan liste girdileri işlenemedi", "err", err)
		}
		for i := range es {
			api.LogListChange(a.log, "expire", systemActor.Name, nil, &es[i])
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// maintenance periyodik temizlik işleri: değişiklik günlüğü budama, süresi çok
// geçmiş oturumların silinmesi, kullanılmayan liste dosyalarının temizliği.
func (a *App) maintenance(ctx context.Context, cfg *Config) {
	run := func() {
		now := time.Now()
		if n, err := a.Store.PruneChanges(ctx, now.Add(-cfg.ChangesRetention)); err != nil {
			a.log.Warn("değişiklik günlüğü budanamadı", "err", err)
		} else if n > 0 {
			a.log.Info("değişiklik günlüğü budandı", "rows", n)
		}
		if cfg.AuditRetentionDays > 0 {
			if n, err := a.Store.PruneAudit(ctx, now.AddDate(0, 0, -cfg.AuditRetentionDays)); err != nil {
				a.log.Warn("denetim kaydı budanamadı", "err", err)
			} else if n > 0 {
				a.log.Info("saklama süresi dolan denetim kayıtları silindi", "rows", n, "days", cfg.AuditRetentionDays)
			}
		}
		if st, err := a.Store.GetSettings(ctx); err == nil {
			if n, err := a.Store.ExpireSessions(ctx, now.Add(-2*st.SessionTTLDuration())); err != nil {
				a.log.Warn("eski oturumlar silinemedi", "err", err)
			} else if n > 0 {
				a.log.Info("süresi geçmiş oturumlar silindi", "count", n)
			}
			// RADIUS kişileri raporlarda ad gösterimi için log saklama
			// süresi boyunca tutulur.
			days := max(st.LogRetention(), st.LogSummaryRetention())
			if n, err := a.Store.PrunePeople(ctx, now.AddDate(0, 0, -days)); err != nil {
				a.log.Warn("eski RADIUS kişileri silinemedi", "err", err)
			} else if n > 0 {
				a.log.Info("eski RADIUS kişileri silindi", "count", n)
			}
		}
		if cfg.HeartbeatEnabled() {
			staleMax := cfg.LDAP.StaleMax
			if staleMax <= 0 {
				staleMax = 24 * time.Hour
			}
			if _, err := a.Store.PruneDirectoryUsers(ctx, now.Add(-staleMax)); err != nil {
				a.log.Warn("eski dizin kayıtları silinemedi", "err", err)
			}
		}
		if n, err := a.Store.PruneWebSessions(ctx, now, now.Add(-cfg.Web.IdleTimeout)); err != nil {
			a.log.Warn("süresi dolmuş web oturumları silinemedi", "err", err)
		} else if n > 0 {
			a.log.Info("süresi dolmuş web oturumları silindi", "count", n)
		}
		keep, err := a.Store.CategoryHashes(ctx)
		pending, err2 := a.Store.PendingHashes(ctx)
		if err == nil && err2 == nil {
			for _, h := range pending { // onay bekleyen listeler korunur
				keep[h] = true
			}
			if n, _ := a.Blobs.Prune(keep, 24*time.Hour); n > 0 {
				a.log.Info("kullanılmayan liste dosyaları silindi", "count", n)
			}
		}
	}
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

// SyncBuiltins yerleşik kategorileri (doh-bypass) veritabanı ve blob deposuyla
// eşitler. Liste değişmediyse hiçbir şey yazılmaz.
func SyncBuiltins(ctx context.Context, st *store.Store, blobs *blob.Store) error {
	for _, name := range slices.Sorted(maps.Keys(filter.BuiltinCategories)) {
		ds, err := blob.Canonical(strings.NewReader(strings.Join(filter.BuiltinCategories[name], "\n")))
		if err != nil {
			return err
		}
		sha, n, err := blobs.Put(ds)
		if err != nil {
			return err
		}
		c, err := st.GetCategoryByName(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			c, err = st.CreateCategory(ctx, systemActor, name, "Yerleşik: bilinen DoH/DoT sağlayıcıları", true)
		}
		if err != nil {
			return err
		}
		if _, err := st.SetCategoryList(ctx, systemActor, c.ID, sha, n); err != nil {
			return err
		}
	}
	return nil
}
