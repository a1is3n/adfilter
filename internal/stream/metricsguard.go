package stream

import (
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// MetricsGuard /metrics'i token ve kaynak IP izin listesiyle korur: istek
// hem izinli bir adresten gelmeli hem de "Authorization: Bearer <token>"
// taşımalıdır. Token boşsa uç kapalıdır (404).
type MetricsGuard struct {
	Token string
	Allow []netip.Prefix // boş => yalnızca loopback
	Next  http.Handler
}

func (g *MetricsGuard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if g.Token == "" {
		http.NotFound(w, r)
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip, err := netip.ParseAddr(host)
	if err != nil || !g.allowed(ip.Unmap()) {
		http.Error(w, "erişim izni yok", http.StatusForbidden)
		return
	}
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	a, b := sha256.Sum256([]byte(strings.TrimSpace(tok))), sha256.Sum256([]byte(g.Token))
	if subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="adfilter-metrics"`)
		http.Error(w, "geçersiz token", http.StatusUnauthorized)
		return
	}
	g.Next.ServeHTTP(w, r)
}

func (g *MetricsGuard) allowed(ip netip.Addr) bool {
	if len(g.Allow) == 0 {
		return ip.IsLoopback()
	}
	for _, p := range g.Allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
