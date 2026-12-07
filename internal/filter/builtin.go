package filter

// CategoryDoHBypass, bilinen DoH/DoT sağlayıcılarının hazır kategorisidir.
// Bu kategoriyi engellemek, tarayıcı ve uygulamaların DNS filtresini DoH ile
// atlamasını zorlaştırır. Sabit IP kullanan istemciler için router'da ayrıca
// 853/tcp ve bilinen DoH IP'lerinin engellenmesi gerekir (KURULUM.md "MikroTik").
const CategoryDoHBypass = "doh-bypass"

// BuiltinCategories, her zaman yüklenen yerleşik kategorilerdir.
var BuiltinCategories = map[string][]string{
	CategoryDoHBypass: {
		// Google
		"dns.google", "dns.google.com",
		// Cloudflare
		"cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
		"security.cloudflare-dns.com", "family.cloudflare-dns.com",
		// Quad9
		"dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
		// OpenDNS / Cisco
		"doh.opendns.com", "doh.familyshield.opendns.com",
		// NextDNS, AdGuard, ControlD, Mullvad, CleanBrowsing
		"dns.nextdns.io", "doh.nextdns.io", "chrome.nextdns.io",
		"dns.adguard.com", "dns.adguard-dns.com", "dns-family.adguard.com",
		"dns.controld.com", "freedns.controld.com",
		"dns.mullvad.net", "doh.mullvad.net",
		"doh.cleanbrowsing.org",
		// Diğer yaygın sağlayıcılar
		"doh.dns.sb", "dns.twnic.tw", "doh.li", "dns.alidns.com", "doh.pub",
		"doh.360.cn", "dns.switch.ch", "doh.applied-privacy.net", "dns.digitale-gesellschaft.ch",
		"odvr.nic.cz", "doh.libredns.gr", "dns.dnswarden.com", "doh.ffmuc.net",
		// Tarayıcı/OS özel uç noktaları
		"mozilla.cloudflare-dns.com", "doh.xfinity.com",
		// iCloud Private Relay (DNS'i de tüneller)
		"mask.icloud.com", "mask-h2.icloud.com",
	},
}
