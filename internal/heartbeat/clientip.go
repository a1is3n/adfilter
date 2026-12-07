package heartbeat

import (
	"net/http"
	"net/netip"
	"strings"
)

// ClientIP isteğin istemci adresini döner. Bağlantının kaynak adresi
// güvenilir bir proxy değilse X-Forwarded-For'a hiç bakılmaz. Güvenilir proxy
// ise başlık sağdan sola okunur ve güvenilir olmayan ilk adres alınır (istemcinin
// eklediği sahte girdiler solda kalır).
func ClientIP(r *http.Request, trusted []netip.Prefix) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	ip := ap.Addr().Unmap()
	if !contains(trusted, ip) {
		return ip, true
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := strings.TrimSpace(hops[i])
		if h == "" {
			continue
		}
		a, err := netip.ParseAddr(h)
		if err != nil {
			return netip.Addr{}, false
		}
		a = a.Unmap()
		if !contains(trusted, a) {
			return a, true
		}
		ip = a
	}
	return ip, true
}

func contains(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
