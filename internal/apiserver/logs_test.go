package apiserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/logdb"
	"github.com/a1is3n/adfilter/internal/querylog"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testch"
)

const (
	logsToken = "test-logs-token-0123456789abcdefgh"
	bothToken = "test-both-token-0123456789abcdefgh"
)

func withLogTokens(c *Config) {
	c.Admins = append(c.Admins,
		api.AdminToken{Name: "denetci", Token: logsToken, Permissions: []string{api.PermLogs}},
		api.AdminToken{Name: "kvkk", Token: bothToken, Permissions: []string{api.PermManage, api.PermLogs}})
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func bearer(tok string) []string { return []string{"Authorization", "Bearer " + tok} }

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// lastAudit token kullanım kayıtları dışındaki son audit kaydını döner.
func lastAudit(t *testing.T, e *env) store.AuditEntry {
	t.Helper()
	var out []store.AuditEntry
	e.do("GET", "/api/v1/audit?limit=50", nil, bearer(fullToken)...).json(t, &out)
	for _, a := range out {
		if a.Action != "token_use" {
			return a
		}
	}
	t.Fatal("audit log boş")
	return store.AuditEntry{}
}

// Ham sorgu logları ayrı yetki ister; yönetim yetkisi yetmez ve deneme
// audit log'a yazılır. Yalnızca log yetkisi olan token yönetim uçlarına giremez.
func TestLogsPermissions(t *testing.T) {
	e := startAppWith(t, withLogTokens)

	r := e.do("GET", "/api/v1/logs", nil)
	if r.code != http.StatusForbidden {
		t.Fatalf("manage token: %d %s", r.code, r.body)
	}
	a := lastAudit(t, e)
	if a.Actor != "ahmet" || a.Action != "denied" || a.Entity != api.EntityQueryLog || a.RemoteAddr == "" {
		t.Errorf("reddedilen erişim audit'te yok: %+v", a)
	}
	for _, path := range []string{"/api/v1/rules", "/api/v1/audit", "/api/v1/settings"} {
		if r := e.do("GET", path, nil, bearer(logsToken)...); r.code != http.StatusForbidden {
			t.Errorf("logs token %s: %d", path, r.code)
		}
	}
	// ClickHouse yapılandırılmamış.
	if r := e.do("GET", "/api/v1/logs", nil, bearer(logsToken)...); r.code != http.StatusServiceUnavailable {
		t.Errorf("ClickHouse yokken: %d %s", r.code, r.body)
	}
	if r := e.do("GET", "/api/v1/rules", nil, bearer(bothToken)...); r.code != 200 {
		t.Errorf("iki yetkili token: %d", r.code)
	}
	if r := e.do("GET", "/api/v1/logs", nil, bearer("yanlis-token-0123456789abcdefgh")...); r.code != http.StatusUnauthorized {
		t.Errorf("yanlış token: %d", r.code)
	}

	if _, err := api.New(nil, nil, nil, nil, []api.AdminToken{{Name: "x", Token: adminToken, Permissions: []string{"root"}}}); err == nil {
		t.Error("bilinmeyen yetki reddedilmeli")
	}
}

func TestLogQueryParams(t *testing.T) {
	e := startAppWith(t, func(c *Config) {
		withLogTokens(c)
		// Sunucu yok: parametre hataları ClickHouse'a gitmeden döner.
		c.ClickHouse = ClickHouseConfig{URL: "https://127.0.0.1:1", User: "adfilter_api", Password: "x", RetentionCheck: time.Hour}
	})
	for _, q := range []string{"from=dun", "to=2026-10-16", "limit=0", "limit=1001", "ip=10.1.2", "ip=10.0.0.0/33",
		"domain=..", "action=drop", "bilinmeyen=1", "policy=0", "policy=x", "rule=-1", "rule=4294967296", "from=2026-10-16T10:00:00Z&to=2026-10-16T09:00:00Z"} {
		if r := e.do("GET", "/api/v1/logs?"+q, nil, bearer(logsToken)...); r.code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", q, r.code, r.body)
		}
	}
	// Geçerli istek audit'e yazılır; ClickHouse'a ulaşılamazsa 502.
	if r := e.do("GET", "/api/v1/logs?user=EXAMPLE%5CAhmet&ip=10.1.2.0/24&policy=3&rule=7", nil, bearer(logsToken)...); r.code != http.StatusBadGateway {
		t.Errorf("ulaşılamayan ClickHouse: %d %s", r.code, r.body)
	}
	a := lastAudit(t, e)
	var f map[string]string
	json.Unmarshal(a.After, &f)
	if a.Actor != "denetci" || a.Action != "search" || f["user"] != "ahmet" || f["ip"] != "10.1.2.0/24" || f["limit"] != "100" ||
		f["policy"] != "3" || f["rule"] != "7" || f["from"] == "" || f["to"] == "" {
		t.Errorf("audit: %+v %v", a, f)
	}
}

// Uçtan uca: düğüm loglayıcısı ClickHouse'a yazar, API'de yetkili token arar,
// arama audit log'a yazılır; ayarlardaki saklama süresi tablolara uygulanır.
func TestLogsClickHouse(t *testing.T) {
	ch := testch.Get(t)
	testch.Lock(t)
	db := logdb.New(ch.API(t))
	ctx := context.Background()
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	orig, err := db.Retention(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.SetRetention(context.Background(), orig["dns_log"], orig["dns_hourly"]) }) // app.Close'dan sonra

	e := startAppWith(t, func(c *Config) {
		withLogTokens(c)
		c.ClickHouse = ClickHouseConfig{URL: ch.URL, User: "adfilter_api", Password: ch.APIPassword, CAFile: ch.CAFile,
			Timeout: 10 * time.Second, RetentionCheck: 100 * time.Millisecond}
	})

	node := testch.UniqueNode("api")
	l, err := querylog.New(querylog.Config{Node: node, Sink: ch.Node(t), FlushInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	lctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); l.Run(lctx) }()
	now := time.Now()
	l.Log(querylog.Entry{TS: now.Add(-time.Minute), ClientIP: mustAddr("10.1.2.3"), Username: "ahmet", QName: "ads.example.com",
		QType: "A", Blocked: true, Reason: "user", MatchKind: "category", Matched: "example.com", Category: "ads", RCode: "NXDOMAIN"})
	l.Log(querylog.Entry{TS: now.Add(-30 * time.Second), ClientIP: mustAddr("10.1.2.4"), Username: "veli", QName: "www.example.internal",
		QType: "A", Reason: "default", RCode: "NOERROR"})
	// RADIUS kişisi: panelde maskeli, tam T.C. ile aranabilir, CSV'de tam.
	// Düğüme özgü, 11 karakter; "x" onaltılık düğüm adında geçmez. Son 4'ü
	// rakam (son 4 hane araması).
	tc := "x" + node[len(node)-6:] + fmt.Sprintf("%04d", time.Now().UnixNano()%10000)
	if _, err := e.app.Store.UpsertRadiusSession(ctx, store.Actor{Name: "radius:test"}, store.RadiusSession{
		IP: mustAddr("10.99.0.5"), Username: tc, DisplayName: "Ayşe Yılmaz", Groups: []string{"radius:misafir"}}, now); err != nil {
		t.Fatal(err)
	}
	l.Log(querylog.Entry{TS: now.Add(-20 * time.Second), ClientIP: mustAddr("10.99.0.5"), Username: tc, QName: "www.example.org",
		QType: "A", Reason: "group", RCode: "NOERROR"})
	// Kişi araması için: tc ile aynı son 4 haneli ikinci kişi, farklı son 4'lü
	// üçüncü kişi.
	tc2, tc3 := "z"+tc[1:], "w"+tc[1:7]+"qqqq"
	for i, p := range []struct{ user, name string }{{tc2, "MEHMET DEMİR"}, {tc3, "Ilgın Çağlayan"}} {
		ip := mustAddr(fmt.Sprintf("10.99.0.%d", 6+i))
		if _, err := e.app.Store.UpsertRadiusSession(ctx, store.Actor{Name: "radius:test"}, store.RadiusSession{
			IP: ip, Username: p.user, DisplayName: p.name}, now); err != nil {
			t.Fatal(err)
		}
		l.Log(querylog.Entry{TS: now.Add(-10 * time.Second), ClientIP: ip, Username: p.user, QName: "www.example.net",
			QType: "A", Reason: "group", RCode: "NOERROR"})
	}
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	type result struct {
		Rows      []logdb.Row `json:"rows"`
		Truncated bool        `json:"truncated"`
	}
	path := "/api/v1/logs?" + url.Values{"node": {node}, "user": {"ahmet@EXAMPLE.INTERNAL"}}.Encode()
	var res result
	eventually(t, "log satırı", func() bool {
		r := e.do("GET", path, nil, bearer(logsToken)...)
		if r.code != 200 {
			t.Logf("%d %s", r.code, r.body)
			return false
		}
		r.json(t, &res)
		return len(res.Rows) == 1
	})
	row := res.Rows[0]
	if row.QName != "ads.example.com" || row.ClientIP != "10.1.2.3" || row.Action != "block" || row.Category != "ads" {
		t.Errorf("satır: %+v", row)
	}
	a := lastAudit(t, e)
	if a.Actor != "denetci" || a.Action != "search" || !strings.Contains(string(a.After), `"user":"ahmet"`) ||
		!strings.Contains(string(a.After), node) {
		t.Errorf("audit: %+v %s", a, a.After)
	}

	r0 := e.do("GET", "/api/v1/logs?"+url.Values{"node": {node}, "user": {tc}}.Encode(), nil, bearer(logsToken)...)
	var rr result
	r0.json(t, &rr)
	if r0.code != 200 || len(rr.Rows) != 1 || rr.Rows[0].Username != store.MaskUsername(tc) || rr.Rows[0].DisplayName != "Ayşe Yılmaz" ||
		rr.Rows[0].Person == 0 || strings.Contains(string(r0.body), tc) {
		t.Errorf("RADIUS kişisi maskeli olmalı: %d %s", r0.code, r0.body)
	}
	// RADIUS kişi araması: ad parçası, son 4, maskeli hâl, panel metni, kişi
	// numarası. Yanıtta ve audit'te tam kullanıcı adı yok.
	type pres struct {
		Rows            []logdb.Row `json:"rows"`
		Matched         *int        `json:"matched_people"`
		PeopleTruncated bool        `json:"people_truncated"`
	}
	find := func(params url.Values) (pres, string) {
		t.Helper()
		params.Set("node", node)
		r := e.do("GET", "/api/v1/logs?"+params.Encode(), nil, bearer(logsToken)...)
		var out pres
		r.json(t, &out)
		if r.code != 200 {
			t.Fatalf("%v: %d %s", params, r.code, r.body)
		}
		for _, u := range []string{tc, tc2, tc3} {
			if strings.Contains(string(r.body), u) {
				t.Errorf("%v: yanıtta tam kullanıcı adı: %s", params, r.body)
			}
		}
		names := []string{}
		for _, row := range out.Rows {
			names = append(names, row.DisplayName)
		}
		slices.Sort(names)
		return out, strings.Join(names, ",")
	}
	last4 := tc[len(tc)-4:]
	panel := "MEHMET DEMİR (" + store.MaskUsername(tc2) + ")"
	for _, c := range []struct {
		user    string
		names   string
		matched int
	}{
		{"mehmet", "MEHMET DEMİR", 1},
		{"Mehmet demir", "MEHMET DEMİR", 1},
		{"ILGIN", "Ilgın Çağlayan", 1},
		{"çağ", "Ilgın Çağlayan", 1},
		{"ayşe yılmaz", "Ayşe Yılmaz", 1},
		{last4, "Ayşe Yılmaz,MEHMET DEMİR", 2},
		{"*******" + last4, "Ayşe Yılmaz,MEHMET DEMİR", 2},
		{panel, "MEHMET DEMİR", 1},
	} {
		res, names := find(url.Values{"user": {c.user}})
		if names != c.names || res.Matched == nil || *res.Matched != c.matched || res.PeopleTruncated {
			t.Errorf("%q: %q matched=%v", c.user, names, res.Matched)
		}
		if a := lastAudit(t, e); !strings.Contains(string(a.After), `"user":`+jsonString(c.user)) ||
			strings.Contains(string(a.After), tc) || strings.Contains(string(a.After), tc2) {
			t.Errorf("%q: audit yazılan metni içermeli, tam adı içermemeli: %s", c.user, a.After)
		}
	}
	// Eşleşme yok: bugünkü davranış (tam ad, AD adı); matched_people yok.
	if res, names := find(url.Values{"user": {"zzz yok"}}); len(res.Rows) != 0 || res.Matched != nil {
		t.Errorf("eşleşmeyen ad: %q %v", names, res.Matched)
	}
	if res, _ := find(url.Values{"user": {`EXAMPLE\ahmet`}}); len(res.Rows) != 1 || res.Matched != nil {
		t.Errorf("AD adı: %+v", res)
	}
	// Hiçbir kişinin adında geçmeyen düz ad: bugünkü gibi kullanıcı adı.
	if res, _ := find(url.Values{"user": {"ahmet"}}); len(res.Rows) != 1 || res.Matched != nil {
		t.Errorf("ahmet (kişi yok): %+v", res)
	}
	// Satırdaki kişiye tıklama: person=<id>.
	pr, _ := find(url.Values{"user": {panel}})
	pid := pr.Rows[0].Person
	if res, names := find(url.Values{"person": {fmt.Sprint(pid)}, "live": {"1"}}); names != "MEHMET DEMİR" || res.Matched == nil || *res.Matched != 1 {
		t.Errorf("person: %q %v", names, res.Matched)
	}
	if a := lastAudit(t, e); !strings.Contains(string(a.After), fmt.Sprintf(`"person":"%d"`, pid)) || strings.Contains(string(a.After), tc2) {
		t.Errorf("person audit: %s", a.After)
	}
	if r := e.do("GET", "/api/v1/logs?person=999999", nil, bearer(logsToken)...); r.code != http.StatusNotFound {
		t.Errorf("bilinmeyen kişi: %d", r.code)
	}
	if r := e.do("GET", "/api/v1/logs?person=1&user=ahmet", nil, bearer(logsToken)...); r.code != http.StatusBadRequest {
		t.Errorf("user + person: %d", r.code)
	}
	if r := e.do("GET", "/api/v1/logs?user=a+b+c+d+e+f", nil, bearer(logsToken)...); r.code != http.StatusBadRequest {
		t.Errorf("6 kelime: %d", r.code)
	}
	if strings.Contains(e.logs.String(), tc2) {
		t.Error("API logunda tam kullanıcı adı")
	}

	// Kullanıcı raporu: ekranda maskeli, CSV'de tam ad ve "Ad Soyad" sütunu.
	eventually(t, "kullanıcı raporu", func() bool {
		r := e.do("GET", "/api/v1/reports/users?range=24h", nil, bearer(bothToken)...)
		return r.code == 200 && strings.Contains(string(r.body), `"display_name":"Ayşe Yılmaz"`) && !strings.Contains(string(r.body), tc)
	})
	if r := e.do("GET", "/api/v1/reports/users?range=24h&format=csv", nil, bearer(bothToken)...); r.code != 200 ||
		!strings.Contains(string(r.body), tc+";Ayşe Yılmaz;") || !strings.Contains(string(r.body), "Kullanıcı;Ad Soyad;Grup") {
		t.Errorf("CSV: %d %s", r.code, r.body)
	}

	// Saklama süresi ayarı tablolara uygulanır.
	var st store.SettingsDoc
	r := e.do("GET", "/api/v1/settings", nil)
	r.json(t, &st)
	in := st.Settings
	in.LogRetentionDays, in.LogSummaryRetentionDays = 45, 500
	if r := e.do("PUT", "/api/v1/settings", in); r.code != 200 {
		t.Fatalf("ayar: %d %s", r.code, r.body)
	}
	var last map[string]int
	var lastErr error
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("son okunan TTL: %v (hata: %v); başlangıçtaki: %v", last, lastErr, orig)
		}
	})
	// Her tablo ayrı bir ALTER; uzun süredir açık test ClickHouse'unda
	// tablo başına birkaç saniye sürebiliyor.
	eventuallyWithin(t, 30*time.Second, "TTL uygulandı ve loglandı", func() bool {
		last, lastErr = db.Retention(ctx)
		return lastErr == nil && last["dns_log"] == 45 && last["dns_hourly"] == 500 && last["dns_blocked_hourly"] == 500 &&
			strings.Contains(e.logs.String(), "log saklama süresi güncellendi")
	})
	in.LogRetentionDays = 5000
	if r := e.do("PUT", "/api/v1/settings", in); r.code != http.StatusBadRequest {
		t.Errorf("geçersiz saklama süresi: %d", r.code)
	}
}
