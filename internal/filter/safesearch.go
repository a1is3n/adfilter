package filter

import (
	_ "embed"
	"strings"
)

// SafeSearch zorlaması, arama motorlarının adlarını sağlayıcıların
// belgelediği "güvenli" adlara CNAME ile yönlendirir. Politika bazında açılır
// (Policy.SafeSearch).
//
//   - Google: google.<tld> ve www.google.<tld> -> forcesafesearch.google.com
//   - YouTube (orta düzey kısıtlama): www/m.youtube.com, youtubei/youtube.googleapis.com,
//     www.youtube-nocookie.com -> restrictmoderate.youtube.com
//   - Bing: bing.com, www.bing.com -> strict.bing.com
//   - DuckDuckGo: duckduckgo.com, www/start.duckduckgo.com -> safe.duckduckgo.com
const (
	SafeGoogle     = "forcesafesearch.google.com"
	SafeYouTube    = "restrictmoderate.youtube.com"
	SafeBing       = "strict.bing.com"
	SafeDuckDuckGo = "safe.duckduckgo.com"
)

//go:embed google_domains.txt
var googleDomains string

var safeSearch = func() map[string]string {
	m := map[string]string{
		"www.youtube.com":          SafeYouTube,
		"m.youtube.com":            SafeYouTube,
		"youtubei.googleapis.com":  SafeYouTube,
		"youtube.googleapis.com":   SafeYouTube,
		"www.youtube-nocookie.com": SafeYouTube,
		"bing.com":                 SafeBing,
		"www.bing.com":             SafeBing,
		"duckduckgo.com":           SafeDuckDuckGo,
		"www.duckduckgo.com":       SafeDuckDuckGo,
		"start.duckduckgo.com":     SafeDuckDuckGo,
	}
	for _, line := range strings.Split(googleDomains, "\n") {
		d := strings.TrimSpace(line)
		if d == "" || strings.HasPrefix(d, "#") {
			continue
		}
		m[d] = SafeGoogle
		m["www."+d] = SafeGoogle
	}
	return m
}()

// SafeSearchTarget normalleştirilmiş qname için SafeSearch hedefini döner.
func SafeSearchTarget(qname string) (string, bool) {
	t, ok := safeSearch[qname]
	return t, ok
}
