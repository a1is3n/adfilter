package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/coredns/coredns/core/dnsserver"
)

// Derlenen binary'deki gerçek direktif sırasını doğrular: adfilter cache'in hemen
// önünde olmalı; böylece engelleme kararları cache'lenmez ve her istemci için
// ayrı verilir, upstream'e giden sorgular ise cache'ten yararlanır.
func TestDirectiveOrder(t *testing.T) {
	d := dnsserver.Directives
	af, cache, fwd := slices.Index(d, "adfilter"), slices.Index(d, "cache"), slices.Index(d, "forward")
	if af < 0 || cache < 0 || fwd < 0 {
		t.Fatalf("adfilter=%d cache=%d forward=%d", af, cache, fwd)
	}
	if af+1 != cache {
		t.Errorf("adfilter cache'in hemen önünde olmalı: adfilter=%d cache=%d", af, cache)
	}
	if !(af < fwd) {
		t.Errorf("adfilter forward'dan önce olmalı")
	}
	// erişim kontrolü ve yeniden yazma adfilter'dan önce çalışmalı
	for _, before := range []string{"acl", "rewrite", "metadata"} {
		if i := slices.Index(d, before); i < 0 || i > af {
			t.Errorf("%s adfilter'dan önce olmalı (index %d, adfilter %d)", before, i, af)
		}
	}
	if n := len(slices.DeleteFunc(slices.Clone(d), func(s string) bool { return s != "adfilter" })); n != 1 {
		t.Errorf("adfilter listede bir kez olmalı, %d kez var", n)
	}
}

func TestConfArg(t *testing.T) {
	cases := []struct {
		args   []string
		idx    int
		path   string
		inline bool
	}{
		{[]string{"x", "-conf", "/a"}, 2, "/a", false},
		{[]string{"x", "--conf=/b"}, 1, "/b", true},
		{[]string{"x", "-dns.port", "53"}, -1, "", false},
		{[]string{"x", "-conf"}, -1, "", false},
		{[]string{"x", "-conf", "/a", "-conf", "/c"}, 4, "/c", false},
	}
	for _, c := range cases {
		i, p, in := confArg(c.args)
		if i != c.idx || p != c.path || in != c.inline {
			t.Errorf("%v: got %d %q %v", c.args, i, p, in)
		}
	}
}

func TestHealthcheck(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer ok.Close()
	notReady := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer notReady.Close()
	if c := healthcheck([]string{"-url", ok.URL}); c != 0 {
		t.Errorf("hazır sunucu: %d", c)
	}
	if c := healthcheck([]string{"-url", notReady.URL}); c != 1 {
		t.Errorf("503: %d", c)
	}
	notReady.Close()
	if c := healthcheck([]string{"-url", notReady.URL}); c != 1 {
		t.Errorf("kapalı sunucu: %d", c)
	}
}
