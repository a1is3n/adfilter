package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/alerts"
	"github.com/a1is3n/adfilter/internal/logdb"
	"github.com/a1is3n/adfilter/internal/mail"
	"github.com/a1is3n/adfilter/internal/mail/mailtest"
	"github.com/a1is3n/adfilter/internal/nodestatus"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/querylog"
	"github.com/a1is3n/adfilter/internal/secretbox"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testch"
)

// auditActions token kullanımı dışındaki son audit kayıtlarının eylemleridir.
func auditActions(t *testing.T, e *env) []store.AuditEntry {
	t.Helper()
	var out, res []store.AuditEntry
	e.do("GET", "/api/v1/audit?limit=100", nil).json(t, &out)
	for _, a := range out {
		if a.Action != "token_use" {
			res = append(res, a)
		}
	}
	return res
}

// Dashboard ve raporlar: izleyici toplamları ve kategori dağılımını görür;
// kullanıcı adı içeren veriler yalnızca logs yetkisine döner ve audit'e yazılır.
func TestDashboardAndReports(t *testing.T) {
	ch := testch.Get(t)
	ctx := context.Background()
	if _, err := logdb.New(ch.API(t)).Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	e := startAppWith(t, func(c *Config) {
		withLogTokens(c)
		c.ClickHouse = ClickHouseConfig{URL: ch.URL, User: "adfilter_api", Password: ch.APIPassword, CAFile: ch.CAFile,
			Timeout: 10 * time.Second, RetentionCheck: time.Hour}
	})
	// Diğer testlerle karışmasın diye gelecekte rastgele bir gün.
	day := time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, rand.IntN(3000))
	l, err := querylog.New(querylog.Config{Node: testch.UniqueNode("ops"), Sink: ch.Node(t), FlushInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	lctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); l.Run(lctx) }()
	for i, u := range []string{"ahmet", "ahmet", "veli"} {
		l.Log(querylog.Entry{TS: day.Add(time.Duration(i) * time.Minute), ClientIP: mustAddr("10.1.2.3"), Username: u,
			Group: "Muhasebe", QName: "=bet.example", QType: "A", Blocked: true, Category: "gambling", RCode: "NXDOMAIN"})
	}
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	q := "?" + url.Values{"from": {day.Format(time.RFC3339)}, "to": {day.Add(time.Hour).Format(time.RFC3339)}}.Encode()

	var dash map[string]json.RawMessage
	eventually(t, "dashboard", func() bool {
		r := e.do("GET", "/api/v1/dashboard"+q, nil)
		if r.code != 200 {
			t.Fatalf("dashboard: %d %s", r.code, r.body)
		}
		r.json(t, &dash)
		return strings.Contains(string(dash["totals"]), `"total":3`)
	})
	if _, ok := dash["top_users"]; ok {
		t.Error("manage yetkisi kullanıcı adlarını görmemeli")
	}
	if !strings.Contains(string(dash["categories"]), `"gambling"`) || !strings.Contains(string(dash["top_blocked"]), "bet.example") {
		t.Errorf("dashboard: %s %s", dash["categories"], dash["top_blocked"])
	}
	r := e.do("GET", "/api/v1/dashboard"+q, nil, bearer(bothToken)...)
	r.json(t, &dash)
	if !strings.Contains(string(dash["top_users"]), `"ahmet"`) {
		t.Errorf("logs yetkisi en aktif kullanıcıları görmeli: %s", r.body)
	}
	if a := auditActions(t, e); a[0].Action != "view_users" || a[0].Actor != "kvkk" {
		t.Errorf("audit: %+v", a[0])
	}

	// Kullanıcı raporu logs ister; reddedilen deneme ve indirme audit'e yazılır.
	if r := e.do("GET", "/api/v1/reports/users"+q+"&format=csv", nil); r.code != http.StatusForbidden {
		t.Errorf("manage ile kullanıcı raporu: %d", r.code)
	}
	if a := auditActions(t, e); a[0].Action != "denied" || a[0].EntityKey != "report_users" {
		t.Errorf("audit: %+v", a[0])
	}
	r = e.do("GET", "/api/v1/reports/users"+q+"&format=csv", nil, bearer(bothToken)...)
	body := string(r.body)
	if r.code != 200 || !strings.HasPrefix(body, "\uFEFFKullanıcı;Ad Soyad;Grup;") || !strings.Contains(body, "ahmet;;Muhasebe;2;2;100,00;1;gambling") ||
		!strings.Contains(r.header.Get("Content-Disposition"), "adfilter-users-") {
		t.Errorf("kullanıcı raporu: %d %q", r.code, body)
	}
	if a := auditActions(t, e); a[0].Action != "report" || a[0].EntityKey != "users" || a[0].Actor != "kvkk" {
		t.Errorf("audit: %+v", a[0])
	}
	r = e.do("GET", "/api/v1/reports/domains"+q+"&format=csv", nil)
	if r.code != 200 || !strings.Contains(string(r.body), "'=bet.example;gambling;3;2;1") {
		t.Errorf("domain raporu: %d %q", r.code, r.body)
	}
	for _, bad := range []string{"/api/v1/reports/yok", "/api/v1/reports/groups?range=1y", "/api/v1/reports/groups?format=xls"} {
		if r := e.do("GET", bad, nil); r.code != http.StatusNotFound && r.code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, r.code)
		}
	}
}

// Bildirim ayarları: SMTP parolası hiç dönmez ve audit'e yazılmaz, boş
// gönderilince korunur; kullanıcı raporunun açılması ayrıca audit'e yazılır;
// test e-postası gönderilir.
func TestNotifySettings(t *testing.T) {
	e := startApp(t)
	smtp := mailtest.Start(t, false)
	var n struct {
		store.NotifySettings
		PasswordSet bool  `json:"smtp_password_set"`
		Version     int32 `json:"version"`
	}
	e.do("GET", "/api/v1/notify", nil).json(t, &n)
	if n.SMTP.Port != 587 || n.SMTP.Security != mail.SecurityStartTLS || n.Report.Period != store.PeriodWeekly || n.PasswordSet {
		t.Fatalf("varsayılanlar: %+v", n)
	}
	in := map[string]any{
		"smtp": map[string]any{"host": "smtp.example.com", "port": 587, "security": "starttls", "username": "svc_mail",
			"from": "adfilter@example.com"},
		"smtp_password": "Gizli-Parola-1", "alerts_enabled": true, "alert_recipients": []string{"it@example.com; ahmet@example.com"},
		"report": map[string]any{"enabled": true, "recipients": []string{"yonetim@example.com"}, "weekday": 1, "hour": 8},
	}
	r := e.do("PUT", "/api/v1/notify", in)
	if r.code != 200 || strings.Contains(string(r.body), "Gizli") {
		t.Fatalf("PUT: %d %s", r.code, r.body)
	}
	r.json(t, &n)
	if !n.PasswordSet || len(n.AlertRecipients) != 2 {
		t.Errorf("kayıt: %+v", n)
	}
	// Parola gönderilmezse korunur; kullanıcı raporunu açmak ayrı audit kaydıdır.
	delete(in, "smtp_password")
	in["report"].(map[string]any)["include_users"] = true
	// Kullanıcı raporu kullanıcı adı taşır: açmak logs yetkisi ister (manage yetmez).
	if r := e.do("PUT", "/api/v1/notify", in); r.code != http.StatusForbidden {
		t.Fatalf("logs yetkisi olmadan kullanıcı raporu açılmamalı: %d %s", r.code, r.body)
	}
	if d, _ := e.app.Store.GetNotify(context.Background()); d.Report.IncludeUsers {
		t.Fatal("reddedilen istek kaydedilmemeli")
	}
	if r := e.do("PUT", "/api/v1/notify", in, bearer(fullToken)...); r.code != 200 {
		t.Fatalf("PUT: %d %s", r.code, r.body)
	}
	d, _ := e.app.Store.GetNotify(context.Background())
	if d.SMTP.Password != "Gizli-Parola-1" || !d.Report.IncludeUsers {
		t.Errorf("parola korunmalı: %+v", d.SMTP)
	}
	// Veritabanında parola düz metin durmaz (yalnızca şifreli).
	var raw string
	if err := e.app.Store.Pool().QueryRow(context.Background(), "SELECT data::text FROM notify_settings").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "Gizli") || !strings.Contains(raw, `"smtp_password_enc": "v1:`) {
		t.Errorf("veritabanındaki kayıt: %s", raw)
	}
	// Açıkken alıcıyı değiştirmek de logs ister; aynı alıcılarla kayıt serbesttir.
	in["report"].(map[string]any)["recipients"] = []string{"baskasi@example.com"}
	if r := e.do("PUT", "/api/v1/notify", in); r.code != http.StatusForbidden {
		t.Fatalf("kullanıcı raporu açıkken alıcı logs yetkisi olmadan değişmemeli: %d %s", r.code, r.body)
	}
	in["report"].(map[string]any)["recipients"] = []string{"Yonetim@example.com"}
	if r := e.do("PUT", "/api/v1/notify", in); r.code != 200 {
		t.Fatalf("aynı alıcılarla kayıt: %d %s", r.code, r.body)
	}
	acts := auditActions(t, e)
	for len(acts) > 0 && acts[0].Action != "user_report_enabled" {
		acts = acts[1:] // sonraki kayıt ve ret satırları
	}
	if len(acts) < 2 {
		t.Fatal("user_report_enabled audit kaydı yok")
	}
	if acts[0].Action != "user_report_enabled" || acts[1].Action != "update" || acts[1].Entity != store.EntityNotify {
		t.Errorf("audit: %+v %+v", acts[0], acts[1])
	}
	for _, a := range acts {
		if strings.Contains(string(a.Before)+string(a.After), "Gizli") {
			t.Errorf("parola audit'e yazılmamalı: %s", a.After)
		}
	}
	// Anahtar değişirse parola çözülemez; e-posta gönderilmez, hata görünür.
	good := e.app.Store.Secrets
	other, _ := secretbox.New(bytes.Repeat([]byte{9}, 32))
	e.app.Store.Secrets = other
	r = e.do("GET", "/api/v1/notify", nil)
	if !strings.Contains(string(r.body), "anahtar dosyası değişmiş") {
		t.Errorf("yanlış anahtar: %s", r.body)
	}
	if r := e.do("POST", "/api/v1/notify/test", nil); r.code != http.StatusBadRequest {
		t.Errorf("çözülemeyen parolayla test e-postası: %d %s", r.code, r.body)
	}
	e.app.Store.Secrets = good
	for _, bad := range []map[string]any{
		{"alerts_enabled": true, "smtp": in["smtp"]},
		{"smtp": map[string]any{"host": "x", "port": 25, "security": "none", "username": "u", "from": "a@b.tr"}},
		{"smtp": in["smtp"], "alert_recipients": []string{"yanlış"}},
		{"smtp": in["smtp"], "report": map[string]any{"hour": 24}},
		// kullanıcı adı varsa parola gerekir
		{"smtp": in["smtp"], "smtp_password": ""},
	} {
		if r := e.do("PUT", "/api/v1/notify", bad); r.code != http.StatusBadRequest {
			t.Errorf("geçersiz kabul edildi %v: %d", bad, r.code)
		}
	}

	// Test e-postası: IP bazlı relay (kimlik doğrulamasız, parola boş)
	in["smtp"] = map[string]any{"host": smtp.Host, "port": smtp.Port, "security": "none", "from": "adfilter@example.com"}
	in["smtp_password"] = ""
	if r := e.do("PUT", "/api/v1/notify", in); r.code != 200 {
		t.Fatalf("PUT: %d %s", r.code, r.body)
	}
	r = e.do("POST", "/api/v1/notify/test", map[string]any{"to": []string{"deneme@example.com"}})
	if r.code != 200 {
		t.Fatalf("test e-postası: %d %s", r.code, r.body)
	}
	if m := smtp.Wait(t, 5*time.Second); len(m.To) != 1 || m.To[0] != "deneme@example.com" || m.Auth != "" {
		t.Errorf("test e-postası: %+v", m)
	}
	if a := auditActions(t, e); a[0].Action != "test_mail" {
		t.Errorf("audit: %+v", a[0])
	}
	// ClickHouse yoksa rapor gönderilemez (400).
	if r := e.do("POST", "/api/v1/notify/report", nil); r.code != http.StatusBadRequest {
		t.Errorf("ClickHouse'suz rapor: %d %s", r.code, r.body)
	}
}

func TestReportDue(t *testing.T) {
	ist, _ := time.LoadLocation("Europe/Istanbul")
	at := func(s string) time.Time { tm, _ := time.ParseInLocation("2006-01-02 15:04", s, ist); return tm }
	weekly := store.ReportSchedule{Period: store.PeriodWeekly, Weekday: 1, Hour: 8} // Pazartesi 08:00
	for _, c := range []struct{ now, due string }{
		{"2026-10-19 08:00", "2026-10-19 08:00"}, // Pazartesi tam saat
		{"2026-10-19 07:59", "2026-10-12 08:00"},
		{"2026-10-16 12:00", "2026-10-12 08:00"}, // Cuma
	} {
		due, start := reportDue(weekly, at(c.now), ist)
		if !due.Equal(at(c.due)) || !start.Equal(at(c.due).AddDate(0, 0, -7)) {
			t.Errorf("haftalık %s: %s %s", c.now, due, start)
		}
	}
	daily := store.ReportSchedule{Period: store.PeriodDaily, Hour: 7}
	if due, start := reportDue(daily, at("2026-10-16 06:00"), ist); !due.Equal(at("2026-10-15 07:00")) || !start.Equal(at("2026-10-14 07:00")) {
		t.Errorf("günlük: %s %s", due, start)
	}
}

// /metrics izin listesindeki adresten ve token ile erişilir.
func TestMetricsGuard(t *testing.T) {
	e := startAppWith(t, func(c *Config) { c.Metrics.Allow = []string{"10.0.0.0/8"} })
	req, _ := http.NewRequest("GET", "https://"+e.app.NodeAddr.String()+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+metricsToken)
	res, err := e.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("izin listesi dışı: %d", res.StatusCode)
	}
	e2 := startAppWith(t, func(c *Config) { c.Metrics.Token = "" })
	res, err = e2.http.Get("https://" + e2.app.NodeAddr.String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("token yokken /metrics kapalı olmalı: %d", res.StatusCode)
	}
}

// ClickHouse bellek uyarısı: kullanım system tablolarından okunur ve oran
// eşiği aşınca uyarı üretilir.
func TestClickHouseMemoryAlert(t *testing.T) {
	ch := testch.Get(t)
	e := startAppWith(t, func(c *Config) {
		c.ClickHouse = ClickHouseConfig{URL: ch.URL, User: "adfilter_api", Password: ch.APIPassword, CAFile: ch.CAFile,
			Timeout: 10 * time.Second, RetentionCheck: time.Hour}
		c.Alerts.ClickHouseMemWarnRatio = 0.000001
	})
	ctx := context.Background()
	doc, err := e.app.ops.collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if c := doc.ClickHouse; c.MemoryError != "" || c.MemoryUsed <= 0 || float64(c.MemoryUsed) >= 0.85*float64(c.MemoryLimit) {
		t.Fatalf("bellek: %+v", c)
	}
	conds, err := e.app.ops.check(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(conds, func(c alerts.Condition) bool { return c.Kind == "clickhouse_memory" }) {
		t.Errorf("eşik aşıldı, uyarı yok: %+v", conds)
	}
}

// Doğrulanmadan yazılmış bir oturum snapshot'ı düşürmez: düğüm kalanını
// uygular ve atlananı loglar, API kayıt başına uyarı üretir.
func TestBuildSkippedAlert(t *testing.T) {
	e := startApp(t)
	ctx := context.Background()
	if _, err := e.app.Store.Pool().Exec(ctx, "INSERT INTO sessions (ip, username, last_seen) VALUES ('10.0.0.66', '@misafir', now())"); err != nil {
		t.Fatal(err)
	}
	n := e.startNode(e.newToken("dns1"), t.TempDir(), false)
	waitVersion(t, n, e.version()) // tam snapshot geçersiz oturumu da içerir
	if !n.hasLog("geçersiz kayıt atlandı") || !n.hasLog("10.0.0.66") {
		t.Error("düğüm atlanan kaydı loglamalı")
	}
	if _, err := e.app.Store.UpsertSession(ctx, policy.Session{IP: netip.MustParseAddr("10.0.0.5"), Username: "ahmet", LastSeen: time.Now()}, "heartbeat"); err != nil {
		t.Fatal(err)
	}
	waitVersion(t, n, e.version())
	snap := n.store.Load()
	if _, ok := snap.Sessions[netip.MustParseAddr("10.0.0.5")]; !ok {
		t.Error("geçerli oturum düğüme ulaşmalı")
	}
	if _, ok := snap.Sessions[netip.MustParseAddr("10.0.0.66")]; ok {
		t.Error("geçersiz oturum düğümde olmamalı")
	}
	conds, err := e.app.ops.check(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(conds, func(c alerts.Condition) bool {
		return c.Kind == "build_skipped" && c.Key == "build_skipped:session:10.0.0.66" && strings.Contains(c.Detail, "kullanıcı adı boş")
	}) {
		t.Errorf("build_skipped uyarısı yok: %+v", conds)
	}
	if slices.ContainsFunc(conds, func(c alerts.Condition) bool { return c.Kind == "build_failed" || c.Kind == "node_lagging" }) {
		t.Errorf("beklenmeyen uyarı: %+v", conds)
	}
}

// Bağlı düğümün uyguladığı sürüm güncel sürümün gerisinde kalınca uyarı.
func TestNodeLaggingAlert(t *testing.T) {
	e := startApp(t)
	ctx := context.Background()
	n := e.startNode(e.newToken("dns1"), t.TempDir(), false)
	waitVersion(t, n, e.version())
	now := time.Now()
	if _, err := e.app.ops.check(ctx, now); err != nil {
		t.Fatal(err)
	}
	// Test düğümü rapor göndermez; düğüm yeni sürümü derleyememiş gibi eski
	// sürümü bildiren bir rapor yerleştirilir.
	toks, err := e.app.Store.ListNodeTokens(ctx)
	if err != nil || len(toks) != 1 {
		t.Fatalf("token: %v %v", toks, err)
	}
	put := func(v uint64) {
		e.app.NodeStatus.Put(nodestatus.Entry{TokenID: toks[0].ID, Name: "dns1", ReceivedAt: now.Add(5 * time.Minute),
			Report: nodestatus.Report{Node: "test", Version: v}})
	}
	put(e.version() - 1)
	has := func(conds []alerts.Condition) bool {
		return slices.ContainsFunc(conds, func(c alerts.Condition) bool {
			return c.Kind == "node_lagging" && c.Key == "node_lagging:dns1" && strings.Contains(c.Detail, "derleyememiş")
		})
	}
	if conds, err := e.app.ops.check(ctx, now.Add(time.Minute)); err != nil || has(conds) {
		t.Errorf("node_lag_after dolmadan uyarı verilmemeli: %+v %v", conds, err)
	}
	if conds, err := e.app.ops.check(ctx, now.Add(6*time.Minute)); err != nil || !has(conds) {
		t.Errorf("node_lagging uyarısı yok: %+v %v", conds, err)
	}
	put(e.version()) // düğüm yetişti
	if conds, err := e.app.ops.check(ctx, now.Add(6*time.Minute)); err != nil || has(conds) {
		t.Errorf("güncel düğüme uyarı verilmemeli: %+v %v", conds, err)
	}
}

func waitVersion(t *testing.T, n *node, v uint64) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if s := n.store.Load(); s != nil && s.Version >= v {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("düğüm %d sürümüne gelmedi", v)
}
