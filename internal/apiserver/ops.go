package apiserver

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jcmturner/gokrb5/v8/keytab"

	"github.com/a1is3n/adfilter/internal/addir"
	"github.com/a1is3n/adfilter/internal/alerts"
	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/gelf"
	"github.com/a1is3n/adfilter/internal/logdb"
	"github.com/a1is3n/adfilter/internal/mail"
	"github.com/a1is3n/adfilter/internal/nodestatus"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/report"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/store"
)

// ops sistem durumu, e-posta uyarıları, zamanlanmış rapor ve Graylog
// göndericisinin ayarlarını yönetir.
type ops struct {
	a       *App
	cfg     *Config
	log     *slog.Logger
	started time.Time
	sender  *mail.Sender

	mu       sync.Mutex
	ldapFail time.Time // art arda başarısız dizin denetimlerinin ilki
	chFail   time.Time
	adKVNO   int
	adKVNOAt time.Time
	verSeen  uint64    // son denetimde görülen durum sürümü
	verSince time.Time // verSeen'in ilk görüldüğü an (düğüm gecikmesi buradan ölçülür)
}

func (a *App) setupOps(ctx context.Context, cfg *Config, log *slog.Logger) {
	cfg.Alerts.defaults() // Config doğrudan verildiyse (testler)
	o := &ops{a: a, cfg: cfg, log: log, started: time.Now(), sender: &mail.Sender{RootCAs: a.extraRoots(cfg)}}
	a.ops = o
	a.API.Ops = o
	eng := &alerts.Engine{Store: a.Store, Notifier: o, Log: log.With("component", "alerts"),
		Checks: []alerts.Check{{Name: "sistem", Kinds: alertKinds, Run: o.check}}}
	a.goRun(func() {
		// Düğümler yeniden bağlansın ve raporlarını göndersin diye ilk tur gecikir.
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(cfg.Alerts.CheckInterval, time.Minute)):
		}
		eng.Tick(ctx)
		eng.Run(ctx, cfg.Alerts.CheckInterval)
	})
	a.goRun(func() { o.reportLoop(ctx) })
	a.goRun(func() { o.gelfLoop(ctx) })
}

// extraRoots sistem kökleri + iç CA (SMTP ve Graylog TLS doğrulaması için).
func (a *App) extraRoots(cfg *Config) *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, f := range []string{cfg.GELF.CAFile, cfg.LDAP.CAFile, cfg.ClickHouse.CAFile} {
		if f == "" {
			continue
		}
		if b, err := os.ReadFile(f); err == nil {
			pool.AppendCertsFromPEM(b)
		}
	}
	return pool
}

// gelfLoop ayarlardaki Graylog adresini göndericiye uygular.
func (o *ops) gelfLoop(ctx context.Context) {
	if o.a.GELF == nil {
		return
	}
	var cur string
	for {
		if st, err := o.a.Store.GetSettings(ctx); err == nil {
			key := fmt.Sprintf("%s|%v", st.GELFAddress, st.GELFTLS)
			if key != cur {
				cur = key
				o.a.GELF.Configure(st.GELFAddress, st.GELFTLS)
				if st.GELFAddress != "" {
					o.log.Info("Graylog göndericisi ayarlandı", "address", st.GELFAddress, "tls", st.GELFTLS)
				} else {
					o.log.Info("Graylog göndericisi kapalı")
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// ---- sistem durumu ----

// StatusDoc sistem durumu sayfasının içeriğidir (GET /api/v1/status).
type StatusDoc struct {
	GeneratedAt  time.Time `json:"generated_at"`
	StartedAt    time.Time `json:"started_at"`
	StateVersion uint64    `json:"state_version"`
	// ActiveSessions aktif oturum sayısıdır (kullanıcı adları değil; onlar
	// yalnızca logs yetkisiyle GET /api/v1/sessions'tan).
	ActiveSessions int              `json:"active_sessions"`
	Nodes          []NodeStatus     `json:"nodes"`
	Directory      *DirectoryStatus `json:"directory"` // nil => AD yapılandırılmamış
	Sources        []store.Source   `json:"sources"`
	ClickHouse     ClickHouseStatus `json:"clickhouse"`
	Certificates   []CertStatus     `json:"certificates"`
	GELF           GELFStatus       `json:"gelf"`
	Alerts         []store.Alert    `json:"alerts"`
}

// NodeStatus bir DNS düğümünün bağlantı ve rapor durumudur.
type NodeStatus struct {
	ID          int32             `json:"id"`
	Name        string            `json:"name"`
	Connected   bool              `json:"connected"`
	Streams     int               `json:"streams"`
	LastSeenAt  *time.Time        `json:"last_seen_at"`
	LastAddr    string            `json:"last_addr"`
	LastVersion int64             `json:"last_version"`
	Report      *nodestatus.Entry `json:"report"`       // son durum raporu (yoksa nil)
	ReportStale bool              `json:"report_stale"` // rapor 3 aralıktan eski
}

// DirectoryStatus LDAP ve Kerberos durumudur.
type DirectoryStatus struct {
	addir.Health
	OK              bool   `json:"ok"`
	Error           string `json:"error,omitempty"`
	KeytabKVNO      int    `json:"keytab_kvno"`
	ADKVNO          int    `json:"ad_kvno"` // 0 => okunamadı
	KeytabError     string `json:"keytab_error,omitempty"`
	DecryptFailures int    `json:"decrypt_failures_10m"`
}

// ClickHouseStatus API'nin ClickHouse bağlantısıdır.
type ClickHouseStatus struct {
	Configured bool   `json:"configured"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	// Bellek kullanımı ve sunucu sınırı (bayt); okunamazsa MemoryError dolar.
	MemoryUsed  int64  `json:"memory_used,omitempty"`
	MemoryLimit int64  `json:"memory_limit,omitempty"`
	MemoryError string `json:"memory_error,omitempty"`
}

// CertStatus bir sertifikanın bitiş tarihidir.
type CertStatus struct {
	Name     string    `json:"name"`
	Subject  string    `json:"subject"`
	NotAfter time.Time `json:"not_after,omitzero"`
	DaysLeft int       `json:"days_left"`
	Error    string    `json:"error,omitempty"`
}

// GELFStatus Graylog göndericisinin durumudur.
type GELFStatus struct {
	Address string `json:"address"`
	TLS     bool   `json:"tls"`
	Dropped uint64 `json:"dropped"`
}

// Status sistem durumunu derler.
func (o *ops) Status(ctx context.Context) (any, error) { return o.collect(ctx) }

func (o *ops) collect(ctx context.Context) (*StatusDoc, error) {
	a := o.a
	now := time.Now()
	doc := &StatusDoc{GeneratedAt: now, StartedAt: o.started, Nodes: []NodeStatus{}, Certificates: []CertStatus{}}
	var err error
	if doc.StateVersion, err = a.Store.Version(ctx); err != nil {
		return nil, err
	}
	sessions, err := a.Store.ListSessions(ctx, now)
	if err != nil {
		return nil, err
	}
	doc.ActiveSessions = len(sessions)
	toks, err := a.Store.ListNodeTokens(ctx)
	if err != nil {
		return nil, err
	}
	conn := a.Hub.Connected()
	reports := a.NodeStatus.All()
	for _, t := range toks {
		if t.RevokedAt != nil {
			continue
		}
		ns := NodeStatus{ID: t.ID, Name: t.Name, Streams: conn[t.ID], Connected: conn[t.ID] > 0, LastSeenAt: t.LastSeenAt,
			LastAddr: t.LastAddr, LastVersion: t.LastVersion}
		if r, ok := reports[t.ID]; ok {
			ns.Report = &r
			ns.ReportStale = now.Sub(r.ReceivedAt) > 3*nodestatus.Interval
		}
		doc.Nodes = append(doc.Nodes, ns)
	}
	if doc.Sources, err = a.Store.ListSources(ctx); err != nil {
		return nil, err
	}
	if doc.Alerts, err = a.Store.OpenAlerts(ctx); err != nil {
		return nil, err
	}
	doc.Alerts = slices.DeleteFunc(doc.Alerts, func(x store.Alert) bool { return x.ResolvedAt != nil })

	if a.Directory != nil {
		doc.Directory = o.directory(ctx)
	}
	doc.ClickHouse.Configured = a.LogDB != nil
	if a.LogDB != nil {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := a.LogDB.Ping(pctx); err != nil {
			doc.ClickHouse.Error = err.Error()
		} else {
			doc.ClickHouse.OK = true
			ch := &doc.ClickHouse
			if ch.MemoryUsed, ch.MemoryLimit, err = a.LogDB.Memory(pctx); err != nil {
				ch.MemoryError = err.Error()
			}
		}
		cancel()
	}
	doc.Certificates = o.certificates(doc.Directory, now)
	if st, err := a.Store.GetSettings(ctx); err == nil {
		doc.GELF.Address, doc.GELF.TLS = st.GELFAddress, st.GELFTLS
	}
	if a.GELF != nil {
		doc.GELF.Dropped = a.GELF.Dropped()
	}
	return doc, nil
}

func (o *ops) directory(ctx context.Context) *DirectoryStatus {
	a := o.a
	d := &DirectoryStatus{}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := a.Directory.Ping(pctx); err != nil {
		d.Error = err.Error()
	} else {
		d.OK = true
	}
	d.Health = a.Directory.Health()
	if a.Acceptor != nil {
		d.KeytabKVNO = a.Acceptor.KVNO()
		d.DecryptFailures = a.Acceptor.DecryptFailures(10 * time.Minute)
	}
	if err := checkKeytab(o.cfg.Kerberos.KeytabFile); err != nil {
		d.KeytabError = err.Error()
	}
	// AD'deki anahtar sürümü 10 dk'da bir okunur.
	o.mu.Lock()
	stale := time.Since(o.adKVNOAt) > 10*time.Minute
	o.mu.Unlock()
	if stale && d.OK {
		if n, err := a.Directory.KeyVersion(pctx, o.cfg.Kerberos.ServiceAccount); err == nil {
			o.mu.Lock()
			o.adKVNO, o.adKVNOAt = n, time.Now()
			o.mu.Unlock()
		}
	}
	o.mu.Lock()
	d.ADKVNO = o.adKVNO
	o.mu.Unlock()
	return d
}

// checkKeytab keytab dosyasının hâlâ okunabilir ve geçerli olduğunu denetler
// (silinmiş veya bozulmuş dosya bir sonraki yeniden başlatmada API'yi açmaz).
func checkKeytab(path string) error {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	kt := keytab.New()
	if err := kt.Unmarshal(b); err != nil {
		return fmt.Errorf("keytab okunamadı: %w", err)
	}
	if len(kt.Entries) == 0 {
		return errors.New("keytab boş")
	}
	return nil
}

func (o *ops) certificates(dir *DirectoryStatus, now time.Time) []CertStatus {
	var out []CertStatus
	add := func(name string, c *x509.Certificate, err error) {
		cs := CertStatus{Name: name}
		if err != nil {
			cs.Error = err.Error()
		} else if c != nil {
			cs.Subject, cs.NotAfter = c.Subject.CommonName, c.NotAfter
			if cs.Subject == "" && len(c.DNSNames) > 0 {
				cs.Subject = c.DNSNames[0]
			}
			cs.DaysLeft = int(c.NotAfter.Sub(now).Hours() / 24)
		}
		out = append(out, cs)
	}
	if o.a.certs != nil {
		add("Filtre sertifikası (panel, düğüm düzlemi, ClickHouse)", o.a.certs.Leaf(), nil)
	}
	if f := o.cfg.LDAP.CAFile; f != "" {
		c, err := firstCert(f)
		add("İç CA kökü", c, err)
	}
	if dir != nil && !dir.CertNotAfter.IsZero() {
		out = append(out, CertStatus{Name: "DC LDAPS sertifikası", Subject: hostOf(dir.URL), NotAfter: dir.CertNotAfter,
			DaysLeft: int(dir.CertNotAfter.Sub(now).Hours() / 24)})
	}
	return out
}

func hostOf(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "ldaps://"), "ldap://")
	h, _, _ := strings.Cut(u, "/")
	return h
}

func firstCert(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("PEM sertifika yok")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// ---- uyarı denetimleri ----

var alertKinds = []string{"node_down", "node_lagging", "build_failed", "build_skipped", "database_down", "emergency", "ldap_down",
	"list_failing", "list_pending", "clickhouse", "clickhouse_memory", "clickhouse_node", "dns_upstream", "spool", "cert", "keytab"}

// maxSkippedAlerts bir denetimde bildirilen en fazla atlanmış kayıt sayısıdır.
const maxSkippedAlerts = 20

func (o *ops) check(ctx context.Context, now time.Time) ([]alerts.Condition, error) {
	doc, err := o.collect(ctx)
	if err != nil {
		return nil, err
	}
	ac := o.cfg.Alerts
	var out []alerts.Condition
	add := func(c alerts.Condition) { out = append(out, c) }
	loc := o.location(ctx)
	tf := func(t time.Time) string { return t.In(loc).Format("02.01.2006 15:04:05") }

	o.mu.Lock()
	if doc.StateVersion != o.verSeen || o.verSince.IsZero() {
		o.verSeen, o.verSince = doc.StateVersion, now
	}
	verSince := o.verSince
	o.mu.Unlock()

	// Biten PostgreSQL kesintisi: kesinti sırasında uyarı motoru çalışamaz
	// (durum veritabanında); olay o sırada doğrudan Graylog'a gitti
	// (dbHealth), e-posta dönüşte tek seferlik gider.
	if out, ok := o.a.db.lastOutage(now); ok {
		add(alerts.Condition{Key: fmt.Sprintf("database_down:%d", out.Start.Unix()), Kind: "database_down",
			Severity: alerts.Critical, OneShot: true,
			Title: fmt.Sprintf("PostgreSQL %s erişilemedi", out.End.Sub(out.Start).Round(time.Second)),
			Detail: fmt.Sprintf("Başlangıç: %s, bitiş: %s. Kesinti boyunca heartbeat'ler kaydedilemedi ve panel "+
				"çalışmadı; düğüm akışları kapatıldı, düğümler oturumlarını koruyup (session_hold) son snapshot ile "+
				"çalıştı. Dönüşte korunan oturumlar en fazla 10 dk daha tutulur. Bu dönemde düğüm kuralları ve "+
				"oturum değişiklikleri işlenmedi; kayıtlı olmayan heartbeat'ler istemcilerin sonraki heartbeat'iyle gelir.",
				tf(out.Start), tf(out.End))})
	}

	for _, n := range doc.Nodes {
		if !n.Connected && n.LastSeenAt != nil {
			since := *n.LastSeenAt
			if since.Before(o.started) {
				since = o.started // API yeni başladı: düğümlere bağlanma süresi tanı
			}
			if now.Sub(since) > ac.NodeDownAfter {
				add(alerts.Condition{Key: "node_down:" + n.Name, Kind: "node_down", Severity: alerts.Critical,
					Title: fmt.Sprintf("DNS düğümü %s kontrol düzlemine bağlı değil", n.Name),
					Detail: fmt.Sprintf("Son görülme: %s (%s). Düğüm son snapshot ile çalışmaya devam eder; snapshot yoksa "+
						"acil durum yapılandırmasıyla açılır. Kural ve oturum değişiklikleri bu düğüme ulaşmaz.",
						tf(*n.LastSeenAt), n.LastAddr)})
			}
		}
		if n.Report == nil {
			continue
		}
		r := n.Report.Report
		for _, ep := range r.Emergency {
			end := "sürüyor"
			if !ep.End.IsZero() {
				end = tf(ep.End)
			}
			add(alerts.Condition{Key: fmt.Sprintf("emergency:%s:%d", n.Name, ep.Start.Unix()), Kind: "emergency",
				Severity: alerts.Critical, OneShot: true,
				Title: fmt.Sprintf("DNS düğümü %s acil durum modunda çalıştı", n.Name),
				Detail: fmt.Sprintf("Başlangıç: %s, bitiş: %s. Düğüm açılırken kontrol düzlemine ulaşamadı ve diskte geçerli "+
					"snapshot yoktu; acil durum yapılandırması uygulandı (diskten yüklenen listeler: %s; bulunamayanlar: %s).",
					tf(ep.Start), end, listOrNone(ep.Loaded), listOrNone(ep.Missing))})
		}
		// Düğüm bağlı ama uyguladığı sürüm geride: yeni sürümü derleyememiş
		// (düğüm logu) ya da akış takılmış olabilir. Güncel sürüm en az
		// NodeLagAfter boyunca değişmemişse bildirilir. Rapor sürümü 0 acil
		// durum modudur ve ayrıca bildirilir.
		if n.Connected && !n.ReportStale && r.Version != 0 && r.Version < doc.StateVersion && now.Sub(verSince) >= ac.NodeLagAfter {
			add(alerts.Condition{Key: "node_lagging:" + n.Name, Kind: "node_lagging", Severity: alerts.Critical,
				Title: fmt.Sprintf("DNS düğümü %s güncel durumun gerisinde (sürüm %d, güncel %d)", n.Name, r.Version, doc.StateVersion),
				Detail: fmt.Sprintf("Güncel sürüm %d %s'den beri geçerli; düğümün uyguladığı sürüm %d, API'nin gönderdiği son sürüm %d. "+
					"Düğüm yeni sürümü derleyememiş olabilir (düğüm logunda \"derlenemedi\"); kural ve oturum değişiklikleri bu düğümde "+
					"geçerli değil, eski snapshot'taki oturumlar süreleri dolunca varsayılan politikaya iner.",
					doc.StateVersion, tf(verSince), r.Version, n.LastVersion)})
		}
		if !n.ReportStale {
			for _, d := range r.DNS {
				if !d.Down {
					continue
				}
				what := "dış DNS sunucusu " + d.Addr
				if d.Domain != "" {
					what = fmt.Sprintf("%s yönlendirmesinin sunucusu %s", d.Domain, d.Addr)
				}
				add(alerts.Condition{Key: "dns_upstream:" + n.Name + ":" + d.Domain + ":" + d.Addr, Kind: "dns_upstream",
					Severity: alerts.Warning, Title: fmt.Sprintf("DNS düğümü %s: %s yanıt vermiyor", n.Name, what),
					Detail: "Düğüm sunucuya art arda ulaşamadı; sağlık denetimi sürüyor. Koşullu yönlendirmenin bütün " +
						"sunucuları düşükse o domain SERVFAIL döner; dış DNS sunucularının hepsi düşükse düğüm " +
						"Corefile'daki UPSTREAM sunucularını kullanır."})
			}
		}
		if n.ReportStale || r.Log == nil {
			continue
		}
		l := r.Log
		if !l.Writing && !l.LastErrorAt.IsZero() && now.Sub(l.LastErrorAt) < 3*nodestatus.Interval {
			add(alerts.Condition{Key: "clickhouse_node:" + n.Name, Kind: "clickhouse_node", Severity: alerts.Warning,
				Title: fmt.Sprintf("DNS düğümü %s ClickHouse'a sorgu logu yazamıyor", n.Name),
				Detail: fmt.Sprintf("Son hata (%s): %s. Kayıtlar disk tamponunda bekliyor (%s / %s).",
					tf(l.LastErrorAt), l.LastError, bytesText(l.SpoolBytes), bytesText(l.SpoolMax))})
		}
		if l.SpoolEnabled && l.SpoolMax > 0 && float64(l.SpoolBytes) >= ac.SpoolWarnRatio*float64(l.SpoolMax) {
			add(alerts.Condition{Key: "spool:" + n.Name, Kind: "spool", Severity: alerts.Critical,
				Title: fmt.Sprintf("DNS düğümü %s disk tamponu doluyor (%%%d)", n.Name, int(100*float64(l.SpoolBytes)/float64(l.SpoolMax))),
				Detail: fmt.Sprintf("Tampon %s / %s. Dolduğunda en eski sorgu logları silinir (şu ana kadar düşürülen: %d).",
					bytesText(l.SpoolBytes), bytesText(l.SpoolMax), l.Dropped)})
		}
	}

	if d := doc.Directory; d != nil {
		o.mu.Lock()
		if d.OK {
			o.ldapFail = time.Time{}
		} else if o.ldapFail.IsZero() {
			o.ldapFail = now
		}
		failSince := o.ldapFail
		o.mu.Unlock()
		if !failSince.IsZero() && now.Sub(failSince) >= ac.LDAPDownAfter {
			add(alerts.Condition{Key: "ldap_down", Kind: "ldap_down", Severity: alerts.Critical,
				Title: "Dizine (LDAP) ulaşılamıyor",
				Detail: fmt.Sprintf("%s adresine %s'den beri ulaşılamıyor: %s. Yeni oturumların grupları çözülemez "+
					"(son bilinen gruplar en fazla stale_max boyunca kullanılır); web girişi yapılamaz.",
					d.URL, tf(failSince), d.Error)})
		}
		if d.KeytabError != "" {
			add(alerts.Condition{Key: "keytab:file", Kind: "keytab", Severity: alerts.Critical, Title: "Keytab dosyası okunamıyor",
				Detail: d.KeytabError + ". API şu an bellekteki anahtarla çalışıyor; yeniden başlatılırsa heartbeat ve SSO çalışmaz."})
		}
		if d.ADKVNO > 0 && d.KeytabKVNO > 0 && d.ADKVNO != d.KeytabKVNO {
			add(alerts.Condition{Key: "keytab:kvno", Kind: "keytab", Severity: alerts.Critical,
				Title: "Keytab anahtar sürümü AD ile uyuşmuyor",
				Detail: fmt.Sprintf("Keytab KVNO %d, AD'de %s hesabının KVNO'su %d. Servis hesabının parolası değişmiş olabilir; "+
					"keytab yeniden alınmazsa heartbeat ve SSO başarısız olur.", d.KeytabKVNO, o.cfg.Kerberos.ServiceAccount, d.ADKVNO)})
		}
		if d.DecryptFailures >= 5 {
			add(alerts.Condition{Key: "keytab:decrypt", Kind: "keytab", Severity: alerts.Critical,
				Title: "Kerberos biletleri keytab ile çözülemiyor",
				Detail: fmt.Sprintf("Son 10 dakikada %d heartbeat/SSO bileti çözülemedi (keytab ile AD'deki anahtar uyuşmuyor).",
					d.DecryptFailures)})
		}
	}

	for _, s := range doc.Sources {
		if !s.Enabled {
			continue
		}
		if s.FailCount >= ac.ListFailures {
			add(alerts.Condition{Key: "list_failing:" + s.Category, Kind: "list_failing", Severity: alerts.Warning,
				Title:  fmt.Sprintf("%s listesi art arda %d kez güncellenemedi", s.Category, s.FailCount),
				Detail: fmt.Sprintf("Kaynak: %s. Son hata: %s. Önceki liste kullanılmaya devam ediliyor.", s.URL, s.LastError)})
		}
		if s.Status == "pending" {
			add(alerts.Condition{Key: "list_pending:" + s.Category, Kind: "list_pending", Severity: alerts.Warning,
				Title: fmt.Sprintf("%s listesi onay bekliyor", s.Category),
				Detail: fmt.Sprintf("%s. Yeni liste %d domain, uygulanan liste %d domain. Panelde Kategoriler ve kaynaklar "+
					"sayfasından inceleyip \"Yine de uygula\" diyebilirsiniz.", s.PendingReason, s.PendingCount, s.DomainCount)})
		}
	}

	if ch := doc.ClickHouse; ch.Configured {
		o.mu.Lock()
		if ch.OK {
			o.chFail = time.Time{}
		} else if o.chFail.IsZero() {
			o.chFail = now
		}
		failSince := o.chFail
		o.mu.Unlock()
		if !failSince.IsZero() && now.Sub(failSince) >= 2*time.Minute {
			add(alerts.Condition{Key: "clickhouse:api", Kind: "clickhouse", Severity: alerts.Critical,
				Title:  "ClickHouse'a ulaşılamıyor",
				Detail: fmt.Sprintf("%s'den beri: %s. Sorgu logu araması, dashboard ve raporlar çalışmaz; DNS düğümleri logları disk tamponunda biriktirir.", tf(failSince), ch.Error)})
		}
		if ch.MemoryLimit > 0 && float64(ch.MemoryUsed) >= ac.ClickHouseMemWarnRatio*float64(ch.MemoryLimit) {
			add(alerts.Condition{Key: "clickhouse_memory", Kind: "clickhouse_memory", Severity: alerts.Warning,
				Title: fmt.Sprintf("ClickHouse bellek sınırına yaklaştı (%%%d)", int(100*float64(ch.MemoryUsed)/float64(ch.MemoryLimit))),
				Detail: fmt.Sprintf("Kullanım %s / %s. Sınır aşılırsa sorgular, insert'ler ve merge'ler reddedilir "+
					"(MEMORY_LIMIT_EXCEEDED); düğümler logları disk tamponunda biriktirir. Düşmüyorsa ClickHouse "+
					"konteynerini yeniden başlatın.", bytesText(ch.MemoryUsed), bytesText(ch.MemoryLimit))})
		}
	}

	for _, c := range doc.Certificates {
		key := "cert:" + c.Name
		switch {
		case c.Error != "":
			add(alerts.Condition{Key: key, Kind: "cert", Severity: alerts.Critical, Title: c.Name + " okunamıyor", Detail: c.Error})
		case !c.NotAfter.IsZero() && c.DaysLeft < ac.CertWarnDays:
			sev := alerts.Warning
			if c.DaysLeft <= 3 {
				sev = alerts.Critical
			}
			title := fmt.Sprintf("%s %d gün içinde sona eriyor", c.Name, c.DaysLeft)
			if c.DaysLeft < 0 {
				title = c.Name + " süresi dolmuş"
			}
			add(alerts.Condition{Key: key, Kind: "cert", Severity: sev, Title: title,
				Detail: fmt.Sprintf("%s, bitiş: %s. Bkz. KURULUM.md 'İç CA (openssl)'.", c.Subject, tf(c.NotAfter))})
		}
	}

	bc, err := o.buildConditions(ctx, doc.StateVersion)
	if err != nil {
		return nil, err
	}
	out = append(out, bc...)
	return out, nil
}

func listOrNone(s []string) string {
	if len(s) == 0 {
		return "yok"
	}
	return strings.Join(s, ", ")
}

func bytesText(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KB", n/1024)
	}
}

func (o *ops) location(ctx context.Context) *time.Location {
	if st, err := o.a.Store.GetSettings(ctx); err == nil && st.Timezone != "" {
		if loc, err := time.LoadLocation(st.Timezone); err == nil {
			return loc
		}
	}
	loc, err := time.LoadLocation(policy.DefaultTimezone)
	if err != nil {
		return time.UTC
	}
	return loc
}

func (o *ops) panelURL() string {
	return "https://" + o.cfg.PanelHosts()[0] + "/"
}

// ---- e-posta ----

// NotifyAlert uyarı veya "düzeldi" e-postasını gönderir (alerts.Notifier).
func (o *ops) NotifyAlert(ctx context.Context, al store.Alert, resolved bool) error {
	n, err := o.a.Store.GetNotify(ctx)
	if err != nil {
		return err
	}
	if !n.AlertsEnabled || n.SMTP.Host == "" || len(n.AlertRecipients) == 0 {
		return alerts.ErrDisabled
	}
	if n.PasswordError != "" {
		return errors.New(n.PasswordError)
	}
	loc := o.location(ctx)
	sev := map[string]string{alerts.Critical: "KRİTİK", alerts.Warning: "UYARI", alerts.Info: "BİLGİ"}[al.Severity]
	subject := fmt.Sprintf("[adfilter] %s: %s", sev, al.Title)
	var b strings.Builder
	if resolved {
		subject = "[adfilter] DÜZELDİ: " + al.Title
		fmt.Fprintf(&b, "Sorun düzeldi.\n\n%s\n\nBaşlangıç: %s\nDüzelme:   %s\n", al.Title,
			al.FirstSeen.In(loc).Format("02.01.2006 15:04:05"), al.ResolvedAt.In(loc).Format("02.01.2006 15:04:05"))
	} else {
		fmt.Fprintf(&b, "%s\n\n%s\n\nİlk görülme: %s\n", al.Title, al.Detail, al.FirstSeen.In(loc).Format("02.01.2006 15:04:05"))
		if al.Kind != "emergency" {
			b.WriteString("\nSorun sürdüğü sürece bu uyarı tekrar gönderilmez; düzeldiğinde ayrıca bildirilir.\n")
		}
	}
	fmt.Fprintf(&b, "\nSistem durumu: %sdurum\nUyarı anahtarı: %s\n", o.panelURL(), al.Key)
	return o.sender.Send(ctx, n.SMTP, mail.Message{To: n.AlertRecipients, Subject: subject, Text: b.String()})
}

// TestMail SMTP ayarlarını bir test e-postasıyla dener. to boşsa uyarı ve
// rapor alıcılarına gönderilir.
func (o *ops) TestMail(ctx context.Context, actor store.Actor, to []string) ([]string, error) {
	n, err := o.a.Store.GetNotify(ctx)
	if err != nil {
		return nil, err
	}
	if n.SMTP.Host == "" {
		return nil, &store.ValidationError{Msg: "SMTP sunucusu ayarlanmamış"}
	}
	if n.PasswordError != "" {
		return nil, &store.ValidationError{Msg: n.PasswordError}
	}
	if len(to) == 0 {
		to, _ = mail.ParseRecipients(append(slices.Clone(n.AlertRecipients), n.Report.Recipients...))
	}
	if len(to) == 0 {
		return nil, &store.ValidationError{Msg: "alıcı yok: uyarı veya rapor alıcısı girin"}
	}
	text := fmt.Sprintf("Bu bir test e-postasıdır.\n\nGönderen: %s (%s)\nSMTP: %s:%d (%s)\nPanel: %s\n",
		actor.Name, actor.RemoteAddr, n.SMTP.Host, n.SMTP.Port, n.SMTP.Security, o.panelURL())
	err = o.sender.Send(ctx, n.SMTP, mail.Message{To: to, Subject: "[adfilter] Test e-postası", Text: text})
	return to, err
}

// SendReport raporu hemen gönderir (son dönem; elle tetiklenen "şimdi gönder").
func (o *ops) SendReport(ctx context.Context, actor store.Actor) ([]string, error) {
	n, err := o.a.Store.GetNotify(ctx)
	if err != nil {
		return nil, err
	}
	loc := o.location(ctx)
	end := time.Now().In(loc)
	start := end.AddDate(0, 0, -7)
	if n.Report.Period == store.PeriodDaily {
		start = end.AddDate(0, 0, -1)
	}
	return n.Report.Recipients, o.sendReport(ctx, n, logdb.Range{From: start, To: end, TZ: loc}, actor)
}

func (o *ops) sendReport(ctx context.Context, n *store.NotifyDoc, r logdb.Range, actor store.Actor) error {
	if o.a.LogDB == nil {
		return &store.ValidationError{Msg: "ClickHouse yapılandırılmamış; rapor üretilemez"}
	}
	if n.SMTP.Host == "" || len(n.Report.Recipients) == 0 {
		return &store.ValidationError{Msg: "SMTP sunucusu ve rapor alıcıları ayarlanmalı"}
	}
	if n.PasswordError != "" {
		return &store.ValidationError{Msg: n.PasswordError}
	}
	title := "Haftalık DNS filtre raporu"
	if n.Report.Period == store.PeriodDaily {
		title = "Günlük DNS filtre raporu"
	}
	text, atts, err := report.Summary(ctx, o.a.LogDB, r, report.SummaryOptions{Title: title, TopN: n.Report.TopN, Names: api.PeopleNames(o.a.Store),
		IncludeUsers: n.Report.IncludeUsers, PanelURL: o.panelURL()})
	if err != nil {
		return fmt.Errorf("rapor üretilemedi: %w", err)
	}
	subject := fmt.Sprintf("[adfilter] %s (%s - %s)", title, r.From.In(r.TZ).Format("02.01.2006"),
		r.To.Add(-time.Second).In(r.TZ).Format("02.01.2006"))
	if err := o.sender.Send(ctx, n.SMTP, mail.Message{To: n.Report.Recipients, Subject: subject, Text: text, Attachments: atts}); err != nil {
		return err
	}
	o.a.Store.RecordAudit(ctx, actor, "report_sent", store.EntityNotify, "report", map[string]any{
		"from": r.From.UTC(), "to": r.To.UTC(), "recipients": n.Report.Recipients, "include_users": n.Report.IncludeUsers})
	return nil
}

// reportDue zamanlanmış raporun now'dan önceki son gönderim anını ve
// kapsadığı dönemin başlangıcını döner.
func reportDue(r store.ReportSchedule, now time.Time, loc *time.Location) (due, start time.Time) {
	t := now.In(loc)
	due = time.Date(t.Year(), t.Month(), t.Day(), r.Hour, 0, 0, 0, loc)
	if r.Period == store.PeriodDaily {
		if due.After(t) {
			due = due.AddDate(0, 0, -1)
		}
		return due, due.AddDate(0, 0, -1)
	}
	back := (int(t.Weekday()) - r.Weekday + 7) % 7
	due = due.AddDate(0, 0, -back)
	if due.After(t) {
		due = due.AddDate(0, 0, -7)
	}
	return due, due.AddDate(0, 0, -7)
}

// reportLoop zamanlanmış raporu dakikada bir denetler. Rapor açıldığında
// geçmiş dönem için hemen gönderilmez; ilk gönderim bir sonraki zamandadır.
func (o *ops) reportLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	var lastErr time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		n, err := o.a.Store.GetNotify(ctx)
		if err != nil || !n.Report.Enabled {
			continue
		}
		loc := o.location(ctx)
		due, start := reportDue(n.Report, time.Now(), loc)
		if n.ReportLastSent != nil && !n.ReportLastSent.Before(due) {
			continue
		}
		if n.ReportLastSent == nil {
			o.a.Store.SetReportLastSent(ctx, due)
			continue
		}
		if time.Since(lastErr) < 15*time.Minute {
			continue
		}
		if err := o.sendReport(ctx, n, logdb.Range{From: start, To: due, TZ: loc}, systemActor); err != nil {
			lastErr = time.Now()
			o.log.Error("zamanlanmış rapor gönderilemedi; 15 dk sonra yeniden denenecek", "event", "report_failed", "err", err)
			continue
		}
		o.a.Store.SetReportLastSent(ctx, due)
		o.log.Info("zamanlanmış rapor gönderildi", "event", "report_sent", "from", start, "to", due,
			"include_users", n.Report.IncludeUsers)
	}
}

// gelfAudit audit kayıtlarını Graylog'a iletir.
func gelfAudit(w *gelf.Writer) func(store.AuditEvent) {
	return func(e store.AuditEvent) {
		f := map[string]any{"event": "audit", "action": e.Action, "entity": e.Entity, "entity_key": e.Key, "user": e.Actor}
		if e.RemoteAddr != "" {
			f["remote_addr"] = e.RemoteAddr
		}
		gelf.Normalize(f)
		short := "audit: " + e.Action + " " + e.Entity
		if e.Key != "" {
			short += " " + e.Key
		}
		w.Send(gelf.Message{Level: gelf.LevelInfo, Short: short, Fields: f})
	}
}

// buildConditions güncel durumu düğümlerin derleyicisiyle (listesiz) derler.
// Yapısal hata varsa hiçbir düğüm yeni sürümü uygulayamaz (build_failed);
// atlanan geçersiz kural ve oturumlar kayıt başına bildirilir (build_skipped).
func (o *ops) buildConditions(ctx context.Context, version uint64) ([]alerts.Condition, error) {
	m, err := o.a.Store.LoadModel(ctx)
	if err != nil {
		return nil, err
	}
	failed := func(err error) []alerts.Condition {
		return []alerts.Condition{{Key: "build_failed", Kind: "build_failed", Severity: alerts.Critical,
			Title: fmt.Sprintf("Durum sürümü %d derlenemedi", version),
			Detail: err.Error() + ". Düğümler önceki snapshot ile çalışıyor; yeni kural ve oturum değişiklikleri hiçbir düğüme " +
				"ulaşmaz, eski snapshot'taki oturumlar süreleri dolunca varsayılan politikaya iner. Son değişikliği geri alın."}}
	}
	b := state.NewIndexBuilder()
	for _, c := range m.Categories {
		if _, err := b.Category(c.Name); err != nil {
			return failed(err), nil
		}
	}
	_, skipped, err := state.BuildPartial(m.Input(b.Build(), time.Now()))
	if err != nil {
		return failed(err), nil
	}
	var out []alerts.Condition
	for _, s := range skipped[:min(len(skipped), maxSkippedAlerts)] {
		what := "kural " + s.Key
		if s.Kind == "session" {
			what = "oturum " + s.Key
		}
		out = append(out, alerts.Condition{Key: "build_skipped:" + s.Kind + ":" + s.Key, Kind: "build_skipped", Severity: alerts.Warning,
			Title:  fmt.Sprintf("Geçersiz %s atlandı", what),
			Detail: fmt.Sprintf("%v. Bu kayıt düğümlerde uygulanmıyor; kalan kurallar ve oturumlar dağıtıldı. Kaydı düzeltin veya silin.", s.Err)})
	}
	if len(skipped) > maxSkippedAlerts {
		o.log.Warn("atlanan geçersiz kayıt sayısı bildirim sınırını aşıyor", "skipped", len(skipped), "shown", maxSkippedAlerts)
	}
	return out, nil
}
