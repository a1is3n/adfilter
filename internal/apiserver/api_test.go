package apiserver

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/a1is3n/adfilter/internal/store"
)

func TestAuth(t *testing.T) {
	e := startApp(t)
	for _, h := range []string{"", "Bearer yanlis", "Basic " + adminToken, "Bearer " + adminToken + "x"} {
		r := e.do("GET", "/api/v1/policies", nil, "Authorization", h)
		if r.code != http.StatusUnauthorized || r.header.Get("WWW-Authenticate") == "" {
			t.Errorf("%q: 401 bekleniyordu, %d", h, r.code)
		}
	}
	if r := e.do("GET", "/healthz", nil, "Authorization", ""); r.code != 200 {
		t.Fatalf("healthz kimlik doğrulama istememeli: %d", r.code)
	}
	if r := e.do("GET", "/readyz", nil); r.code != 200 {
		t.Fatalf("readyz: %d", r.code)
	}
	if r := e.do("GET", "/api/v1/policies", nil); r.code != 200 || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("doğru token: %d", r.code)
	}
}

func TestSettingsETag(t *testing.T) {
	e := startApp(t)
	r := e.do("GET", "/api/v1/settings", nil)
	var st store.SettingsDoc
	r.json(t, &st)
	tag := r.header.Get("ETag")
	if tag != fmt.Sprintf(`"%d"`, st.Version) {
		t.Fatalf("ETag %q", tag)
	}
	in := st.Settings
	in.BlockPageIPv4 = "10.0.0.10"
	if r := e.do("PUT", "/api/v1/settings", in, "If-Match", `"999"`); r.code != http.StatusConflict {
		t.Fatalf("yanlış If-Match 409 olmalı: %d %s", r.code, r.body)
	}
	if r := e.do("PUT", "/api/v1/settings", in, "If-Match", "abc"); r.code != http.StatusBadRequest {
		t.Fatalf("bozuk If-Match 400 olmalı: %d", r.code)
	}
	r = e.do("PUT", "/api/v1/settings", in, "If-Match", tag)
	if r.code != 200 || r.header.Get("ETag") == tag {
		t.Fatalf("güncelleme: %d %s", r.code, r.body)
	}
	in.DefaultPolicy = 77
	if r := e.do("PUT", "/api/v1/settings", in); r.code != 400 || !strings.Contains(r.errMsg(), "varsayılan politika") {
		t.Fatalf("tanımsız varsayılan politika 400 olmalı: %d %s", r.code, r.body)
	}
	if r := e.do("PUT", "/api/v1/settings", map[string]any{"bilinmeyen": 1}); r.code != 400 {
		t.Fatalf("bilinmeyen alan 400 olmalı: %d", r.code)
	}
}

func TestCategoriesAndPolicies(t *testing.T) {
	e := startApp(t)

	// Yerleşik doh-bypass açılışta senkronize edilir ve değiştirilemez
	var cats []store.Category
	e.do("GET", "/api/v1/categories", nil).json(t, &cats)
	cats = slices.DeleteFunc(cats, func(c store.Category) bool { return !c.Builtin }) // varsayılan blocklist kategorileri
	if len(cats) != 1 || cats[0].Name != "doh-bypass" || !cats[0].Builtin || cats[0].DomainCount < 10 {
		t.Fatalf("yerleşik kategori: %+v", cats)
	}
	if r := e.do("PUT", fmt.Sprintf("/api/v1/categories/%d/list", cats[0].ID), "x.example\n"); r.code != http.StatusConflict {
		t.Fatalf("yerleşik liste değiştirilmemeli: %d", r.code)
	}
	if r := e.do("DELETE", fmt.Sprintf("/api/v1/categories/%d", cats[0].ID), nil); r.code != http.StatusConflict {
		t.Fatalf("yerleşik kategori silinmemeli: %d", r.code)
	}

	r := e.do("POST", "/api/v1/categories", map[string]string{"name": "Social", "description": "Sosyal"})
	var social store.Category
	r.json(t, &social)
	if r.code != 201 || social.Name != "social" || r.header.Get("Location") == "" {
		t.Fatalf("kategori oluşturma: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/categories", map[string]string{"name": "geçersiz ad"}); r.code != 400 {
		t.Fatalf("geçersiz kategori adı 400 olmalı: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/categories", map[string]string{"name": "social"}); r.code != 409 {
		t.Fatalf("aynı ad 409 olmalı: %d", r.code)
	}
	r = e.do("PUT", fmt.Sprintf("/api/v1/categories/%d/list", social.ID), "# yorum\nFacebook.com\n0.0.0.0 tiktok.com\n||x.com^\nfacebook.com\n")
	r.json(t, &social)
	if r.code != 200 || social.DomainCount != 3 || len(social.SHA256) != 64 {
		t.Fatalf("liste yükleme: %d %s", r.code, r.body)
	}
	if r := e.do("GET", fmt.Sprintf("/api/v1/categories/%d/list", social.ID), nil); string(r.body) != "facebook.com\ntiktok.com\nx.com\n" {
		t.Fatalf("kanonik liste: %q", r.body)
	}

	if r := e.do("POST", "/api/v1/policies", map[string]any{"name": "Personel", "whitelist": []string{"business.facebook.com"}}); r.code != 400 ||
		!strings.Contains(r.errMsg(), "Listeler") {
		t.Fatalf("politikada liste 400 olmalı: %d %s", r.code, r.body)
	}
	r = e.do("POST", "/api/v1/policies", map[string]any{"name": "Personel", "blocked_categories": []string{"social", "doh-bypass"}})
	var pol store.Policy
	r.json(t, &pol)
	if r.code != 201 || len(pol.BlockedCategories) != 2 {
		t.Fatalf("politika: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/lists", map[string]any{"kind": "allow", "domain": "business.facebook.com",
		"scope": "policies", "policy_ids": []uint32{pol.ID}}); r.code != 201 {
		t.Fatalf("liste girdisi: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/policies", map[string]any{"name": "X", "blocked_categories": []string{"yok"}}); r.code != 400 ||
		!strings.Contains(r.errMsg(), "bilinmeyen kategori") {
		t.Fatalf("bilinmeyen kategori 400 olmalı: %d %s", r.code, r.body)
	}
	if r := e.do("PUT", fmt.Sprintf("/api/v1/policies/%d", pol.ID), map[string]any{"name": "Personel2"}, "If-Match", `"99"`); r.code != 409 {
		t.Fatalf("eski sürüm 409 olmalı: %d", r.code)
	}
	if r := e.do("GET", "/api/v1/policies/999", nil); r.code != 404 {
		t.Fatalf("olmayan politika 404: %d", r.code)
	}
	if r := e.do("DELETE", fmt.Sprintf("/api/v1/categories/%d", social.ID), nil); r.code != 409 {
		t.Fatalf("kullanımdaki kategori 409: %d", r.code)
	}
	r = e.do("POST", "/api/v1/rules", map[string]any{"type": "subnet", "selector": "10.20.0.0/16", "policy_id": pol.ID})
	if r.code != 201 {
		t.Fatalf("kural: %d %s", r.code, r.body)
	}
	if r := e.do("DELETE", fmt.Sprintf("/api/v1/policies/%d", pol.ID), nil); r.code != 409 || !strings.Contains(r.errMsg(), "kurallarda") {
		t.Fatalf("kullanımdaki politika 409: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/rules", map[string]any{"type": "group", "selector": "IT", "policy_id": pol.ID, "locked": true}); r.code != 400 {
		t.Fatalf("locked grup kuralı 400: %d %s", r.code, r.body)
	}
}

func TestRuleOrderConcurrency(t *testing.T) {
	e := startApp(t)
	var ids []uint32
	for _, u := range []string{"a", "b", "c", "d"} {
		var r store.Rule
		e.do("POST", "/api/v1/rules", map[string]any{"type": "user", "selector": u, "policy_id": 1}).json(t, &r)
		ids = append(ids, r.ID)
	}
	list := e.do("GET", "/api/v1/rules", nil)
	tag := list.header.Get("ETag")
	if tag == "" {
		t.Fatal("kural listesi ETag dönmeli")
	}
	order := map[string]any{"ids": []uint32{ids[3], ids[2], ids[1], ids[0]}}
	if r := e.do("PUT", "/api/v1/rules/order", order); r.code != http.StatusPreconditionRequired {
		t.Fatalf("If-Match yok: 428 bekleniyordu, %d", r.code)
	}

	// İki yönetici aynı listeyi görüp aynı anda sıralıyor: biri kazanır, diğeri 409
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = e.do("PUT", "/api/v1/rules/order", order, "If-Match", tag).code
		}()
	}
	wg.Wait()
	if !(codes[0] == 200 && codes[1] == 409 || codes[0] == 409 && codes[1] == 200) {
		t.Fatalf("eşzamanlı sıralama: biri 200 biri 409 olmalı, %v", codes)
	}
	var rules []store.Rule
	r := e.do("GET", "/api/v1/rules", nil)
	r.json(t, &rules)
	if rules[0].ID != ids[3] || rules[0].Priority != 10 || rules[3].ID != ids[0] {
		t.Fatalf("yeni sıra: %+v", rules)
	}
	if r := e.do("PUT", "/api/v1/rules/order", map[string]any{"ids": ids}, "If-Match", r.header.Get("ETag")); r.code != 200 {
		t.Fatalf("güncel ETag ile sıralama: %d %s", r.code, r.body)
	}
}

func TestSimulate(t *testing.T) {
	e := startApp(t)
	var social store.Category
	e.do("POST", "/api/v1/categories", map[string]string{"name": "social"}).json(t, &social)
	e.do("PUT", fmt.Sprintf("/api/v1/categories/%d/list", social.ID), "facebook.com\n")
	var pol store.Policy
	e.do("POST", "/api/v1/policies", map[string]any{"name": "Personel", "blocked_categories": []string{"social"}}).json(t, &pol)
	e.do("POST", "/api/v1/rules", map[string]any{"type": "group", "selector": "Muhasebe", "policy_id": pol.ID})
	st := e.do("GET", "/api/v1/settings", nil)
	var sd store.SettingsDoc
	st.json(t, &sd)
	sd.ExemptDomains = append(sd.ExemptDomains, "corp.local")
	e.do("PUT", "/api/v1/settings", sd.Settings)

	type simOut struct {
		Exempt      bool
		Action      string
		RuleID      uint32 `json:"rule_id"`
		Policy      *struct{ ID uint32 }
		ReasonCode  string `json:"reason_code"`
		Category    string
		Explanation string
		Session     struct{ Source string }
	}
	sim := func(body map[string]any) simOut {
		r := e.do("POST", "/api/v1/simulate", body)
		if r.code != 200 {
			t.Fatalf("simulate %v: %d %s", body, r.code, r.body)
		}
		var o simOut
		r.json(t, &o)
		return o
	}
	o := sim(map[string]any{"ip": "10.0.0.5", "domain": "www.facebook.com", "username": "veli", "groups": []map[string]string{{"name": "muhasebe"}}})
	if o.Action != "block" || o.ReasonCode != "group" || o.Policy.ID != pol.ID || o.Category != "social" ||
		o.Session.Source != "simulated" || !strings.Contains(o.Explanation, "social kategorisinde") {
		t.Fatalf("grup simülasyonu: %+v", o)
	}
	if o := sim(map[string]any{"ip": "10.0.0.5", "domain": "www.facebook.com"}); o.Action != "allow" || o.ReasonCode != "default" || o.Session.Source != "none" {
		t.Fatalf("oturumsuz: %+v", o)
	}
	if o := sim(map[string]any{"ip": "10.0.0.5", "domain": "dc1.corp.local", "username": "veli", "groups": []map[string]string{{"name": "Muhasebe"}}}); !o.Exempt {
		t.Fatalf("muaf: %+v", o)
	}
	for _, bad := range []map[string]any{{"ip": "x", "domain": "a.com"}, {"ip": "10.0.0.1", "domain": "a..b"}} {
		if r := e.do("POST", "/api/v1/simulate", bad); r.code != 400 {
			t.Errorf("%v: 400 bekleniyordu, %d", bad, r.code)
		}
	}
}

func TestNodesAndAudit(t *testing.T) {
	e := startApp(t)
	r := e.do("POST", "/api/v1/nodes", map[string]string{"name": "dns1"})
	var created struct {
		ID    int32
		Token string
	}
	r.json(t, &created)
	if r.code != 201 || !strings.HasPrefix(created.Token, "adfn_") {
		t.Fatalf("düğüm: %d %s", r.code, r.body)
	}
	var nodes []map[string]any
	e.do("GET", "/api/v1/nodes", nil).json(t, &nodes)
	if len(nodes) != 1 || nodes[0]["token"] != nil || nodes[0]["token_hash"] != nil {
		t.Fatalf("düğüm listesi token sızdırmamalı: %+v", nodes)
	}
	if r := e.do("DELETE", fmt.Sprintf("/api/v1/nodes/%d", created.ID), nil); r.code != 204 {
		t.Fatalf("iptal: %d", r.code)
	}
	if r := e.do("DELETE", fmt.Sprintf("/api/v1/nodes/%d", created.ID), nil); r.code != 409 {
		t.Fatalf("ikinci iptal 409: %d", r.code)
	}

	var all []store.AuditEntry
	e.do("GET", "/api/v1/audit?limit=20", nil).json(t, &all)
	// Her token kullanımı da kaydedilir.
	if len(all) == 0 || all[0].Action != "token_use" || all[0].EntityKey != "ahmet" || !strings.Contains(string(all[0].After), "/api/v1/audit") {
		t.Fatalf("token kullanımı audit'te yok: %+v", all)
	}
	audit := slices.DeleteFunc(all, func(a store.AuditEntry) bool { return a.Action == "token_use" })
	if len(audit) < 2 || audit[0].Action != "revoke" || audit[0].Actor != "ahmet" || audit[0].RemoteAddr != "127.0.0.1" {
		t.Fatalf("audit: %+v", audit)
	}
	var older []store.AuditEntry
	e.do("GET", fmt.Sprintf("/api/v1/audit?before=%d", audit[0].ID), nil).json(t, &older)
	if len(older) == 0 || older[0].ID >= audit[0].ID {
		t.Fatalf("sayfalama: %+v", older)
	}
}
