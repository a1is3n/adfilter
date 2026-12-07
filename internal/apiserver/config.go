// Package apiserver, adfilter-api sürecini kurar: yapılandırma, veritabanı ve
// migration'lar, REST API (443), düğüm düzlemi (gRPC + liste indirme, 8443) ve
// periyodik bakım işleri.
package apiserver

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/state"
)

// Config adfilter-api yapılandırmasıdır. Sırlar (veritabanı adresi, yönetici
// token'ları) dosyadan veya ortam değişkeninden okunur; YAML'a yazılmaz.
type Config struct {
	Listen string `yaml:"listen"` // REST/web, varsayılan :443
	// HTTPListen 80 portudur: panel adını HTTPS'e yönlendirir, diğer adlara
	// engelleme sayfasını gösterir. LoadConfig'te varsayılan :80; "off" kapalı.
	HTTPListen string    `yaml:"http_listen"`
	NodeListen string    `yaml:"node_listen"` // gRPC + liste indirme, varsayılan :8443
	TLS        TLSConfig `yaml:"tls"`
	DataDir    string    `yaml:"data_dir"` // kategori listeleri, geliştirme sertifikası

	DatabaseURLFile string `yaml:"database_url_file"`
	// SecretKeyFile veritabanında saklanan sırları (SMTP parolası) şifreleyen
	// anahtardır (32 baytın base64'ü). Veritabanının ve yedeklerin dışında
	// ayrı bir sır olarak durur; boşsa SMTP parolası saklanamaz.
	SecretKeyFile string          `yaml:"secret_key_file"`
	AdminTokens   []AdminTokenDef `yaml:"admin_tokens"`
	// RadiusTokens RADIUS (hotspot) oturum API'sinin token'larıdır; boşsa
	// POST /api/v1/sessions kapalıdır.
	RadiusTokens []RadiusTokenDef `yaml:"radius_tokens"`

	// ChangesRetention değişiklik günlüğünün saklama süresidir; bundan uzun
	// süre bağlı olmayan düğüm yeniden bağlandığında tam snapshot alır.
	ChangesRetention time.Duration `yaml:"changes_retention"`
	// AuditRetentionDays denetim kaydının (audit_log) saklama süresidir, gün.
	// Kayıtlar kişisel veri içerir (panel kullanıcıları, IP'ler, arama
	// filtreleri). 0 => 365; negatif => hiç silinmez.
	AuditRetentionDays int `yaml:"audit_retention_days"`
	// StreamKeepalive düğümlere gönderilen boş güncellemelerin aralığıdır.
	StreamKeepalive time.Duration `yaml:"stream_keepalive"`
	// DatabaseDownAfter: PostgreSQL ping'i bu kadar süre art arda başarısızsa
	// düğüm akışları kapatılır (düğümler oturumlarını korumaya alır) ve
	// database_down olayı Graylog'a gider; varsayılan 30s.
	DatabaseDownAfter time.Duration `yaml:"database_down_after"`

	Kerberos   KerberosConfig   `yaml:"kerberos"`
	LDAP       LDAPConfig       `yaml:"ldap"`
	Heartbeat  HeartbeatConfig  `yaml:"heartbeat"`
	ClickHouse ClickHouseConfig `yaml:"clickhouse"`
	Web        WebConfig        `yaml:"web"`
	Updater    UpdaterConfig    `yaml:"updater"`
	Metrics    MetricsConfig    `yaml:"metrics"`
	GELF       GELFConfig       `yaml:"gelf"`
	Alerts     AlertsConfig     `yaml:"alerts"`

	// Ortam değişkenlerinden doldurulur.
	DatabaseURL string            `yaml:"-"`
	Admins      []api.AdminToken  `yaml:"-"`
	Radius      []api.RadiusToken `yaml:"-"`
}

// RadiusTokenDef bir RADIUS göndericisinin token'ı ve izinleridir.
type RadiusTokenDef struct {
	Name      string `yaml:"name"`
	TokenFile string `yaml:"token_file"`
	// Callers token'ı kullanabilecek adresler (RADIUS sunucusu), Subnets
	// oturum yazılabilecek istemci aralıklarıdır (hotspot); IP veya CIDR.
	Callers []string `yaml:"callers"`
	Subnets []string `yaml:"subnets"`
}

// MetricsConfig düğüm düzlemindeki (8443) /metrics ucunun korumasıdır: istek
// Allow'daki bir adresten gelmeli ve "Authorization: Bearer <token>"
// taşımalıdır. Token yoksa uç kapalıdır.
type MetricsConfig struct {
	TokenFile string   `yaml:"token_file"`
	Allow     []string `yaml:"allow"` // IP/CIDR; boş => yalnızca loopback

	Token string `yaml:"-"`
}

// GELFConfig Graylog göndericisinin sabit ayarlarıdır; adres ve TLS
// panelden (ayarlar) gelir.
type GELFConfig struct {
	// CAFile Graylog sertifikasını imzalayan CA (sistem köklerine eklenir);
	// boşsa tls_ca (ldap.ca_file) kullanılır.
	CAFile string `yaml:"ca_file"`
}

// AlertsConfig e-posta uyarılarının eşikleridir. SMTP ve alıcılar paneldedir.
type AlertsConfig struct {
	CheckInterval  time.Duration `yaml:"check_interval"`   // varsayılan 30s
	NodeDownAfter  time.Duration `yaml:"node_down_after"`  // düğüm bağlantısı bu kadar kopuksa, 2m
	NodeLagAfter   time.Duration `yaml:"node_lag_after"`   // bağlı düğüm güncel sürümün bu kadar süre gerisindeyse, 5m
	LDAPDownAfter  time.Duration `yaml:"ldap_down_after"`  // 5m
	ListFailures   int           `yaml:"list_failures"`    // art arda başarısız güncelleme, 3
	SpoolWarnRatio float64       `yaml:"spool_warn_ratio"` // disk tamponu doluluk oranı, 0.5
	CertWarnDays   int           `yaml:"cert_warn_days"`   // sertifika bitişine kalan gün, 21
	// ClickHouse bellek kullanımının sunucu sınırına oranı, 0.85
	ClickHouseMemWarnRatio float64 `yaml:"clickhouse_memory_warn_ratio"`
}

// UpdaterConfig blocklist güncelleyicisidir. Kaynaklar ve aralıkları
// panelden (list_sources) yönetilir.
type UpdaterConfig struct {
	// Enabled nil => LoadConfig'te açık; doğrudan Config ile (testler) kapalı.
	Enabled *bool `yaml:"enabled"`
	// Proxy isteğe bağlı HTTP proxy (http://proxy:3128); boşsa HTTPS_PROXY
	// ortam değişkeni, o da yoksa doğrudan.
	Proxy string `yaml:"proxy"`
	// AllowInsecure http:// kaynaklara ve özel/yerel ağ adreslerine izin verir
	// (iç liste aynası). Kapalıyken yalnızca https:// ve internet adresleri.
	AllowInsecure bool          `yaml:"allow_insecure"`
	Timeout       time.Duration `yaml:"timeout"`     // indirme başına, 10m
	MaxListMB     int           `yaml:"max_list_mb"` // açılmış liste üst sınırı, 1024
	ErrorRetry    time.Duration `yaml:"error_retry"` // başarısızlıktan sonra en fazla, 30m
}

// WebConfig web arayüzü ve girişidir.
type WebConfig struct {
	// Dir boş değilse arayüz dosyaları diskten sunulur (geliştirme: web/dist);
	// boşsa binary'ye gömülü olanlar.
	Dir         string        `yaml:"dir"`
	SessionTTL  time.Duration `yaml:"session_ttl"`  // mutlak, varsayılan 8h
	IdleTimeout time.Duration `yaml:"idle_timeout"` // hareketsizlik, varsayılan 30m
	// Başarısız form girişi sınırları (LoginFailureWindow içinde). Kullanıcı
	// sınırı AD kilitleme eşiği tanımlıysa eşiğin altına çekilir.
	MaxLoginFailures   int           `yaml:"max_login_failures"`    // kullanıcı başına, 5
	MaxIPLoginFailures int           `yaml:"max_ip_login_failures"` // IP başına, 20
	LoginFailureWindow time.Duration `yaml:"login_failure_window"`  // 15m
	// AssumedLockoutThreshold, kullanıcıya servis hesabının okuyamadığı bir
	// ince ayarlı parola ilkesi (PSO) uygulanmışsa varsayılan eşiktir (3).
	AssumedLockoutThreshold int `yaml:"assumed_lockout_threshold"`
	// Roles AD gruplarının arayüz rolleridir. Yalnızca buradan (veya ortam
	// değişkenlerinden) değişir; arayüzde salt okunur görünür.
	Roles WebRoles `yaml:"roles"`
	// Hosts panel ve API'nin sunulduğu adlardır (Host/SNI). Başka bir adla
	// gelen istekler engelleme sayfasını görür. Varsayılan: filtre FQDN'i.
	Hosts []string `yaml:"hosts"`
}

// WebRoles rol başına grup listeleridir. Her girdi grubun adı
// (sAMAccountName) veya SID'idir; adlar açılışta dizinden SID'e çevrilir.
type WebRoles struct {
	Admins     []string `yaml:"admins"`      // manage; varsayılan DNSFilter-Admins
	Viewers    []string `yaml:"viewers"`     // view; varsayılan DNSFilter-Viewers
	LogViewers []string `yaml:"log_viewers"` // logs; varsayılan DNSFilter-LogViewers
}

// ClickHouseConfig sorgu loglarının veritabanıdır. url boşsa log şeması
// kurulmaz ve log uçları 503 döner.
type ClickHouseConfig struct {
	URL          string        `yaml:"url"`  // https://clickhouse:9443
	User         string        `yaml:"user"` // varsayılan adfilter_api
	PasswordFile string        `yaml:"password_file"`
	CAFile       string        `yaml:"ca_file"` // boşsa sistem kökleri
	Timeout      time.Duration `yaml:"timeout"` // istek başına, varsayılan 60s
	// RetentionCheck ayarlardaki saklama sürelerinin tablolarla
	// karşılaştırılma aralığıdır (varsayılan 1m).
	RetentionCheck time.Duration `yaml:"retention_check"`

	Password string `yaml:"-"`
}

type TLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// DevSelfSigned, sertifika dosyaları yoksa data_dir/tls altında self-signed
	// sertifika üretir. Yalnızca geliştirme içindir.
	DevSelfSigned bool     `yaml:"dev_self_signed"`
	Hosts         []string `yaml:"hosts"` // self-signed sertifikanın adları
}

// KerberosConfig heartbeat'in SPNEGO doğrulaması ve LDAP GSSAPI bind'ı
// içindir. keytab_file boşsa heartbeat devre dışıdır (uçlar 503 döner).
type KerberosConfig struct {
	Realm      string `yaml:"realm"`       // ör. EXAMPLE.INTERNAL
	KeytabFile string `yaml:"keytab_file"` // HTTP/<fqdn> ve servis hesabının AES anahtarları
	SPN        string `yaml:"spn"`         // ör. HTTP/filtre.example.internal
	// ServiceAccount LDAP'a bağlanan hesaptır (ör. svc_adfilter); SPN aynı
	// hesaba bağlıdır.
	ServiceAccount string        `yaml:"service_account"`
	KDCs           []string      `yaml:"kdcs"` // boş => LDAP sunucusu
	MaxClockSkew   time.Duration `yaml:"max_clock_skew"`
}

// LDAPConfig dizin bağlantısıdır. Bağlantı her zaman TLS'lidir.
type LDAPConfig struct {
	URL    string `yaml:"url"`     // ldaps://dc1.example.internal veya ldap://dc1.example.internal (StartTLS)
	BaseDN string `yaml:"base_dn"` // boş => realm'den (DC=example,DC=internal)
	// CAFile DC sertifikasını imzalayan iç CA'dır; boşsa sistem CA'ları.
	CAFile        string        `yaml:"ca_file"`
	Timeout       time.Duration `yaml:"timeout"`
	GroupCacheTTL time.Duration `yaml:"group_cache_ttl"` // varsayılan 10m
	SIDCacheTTL   time.Duration `yaml:"sid_cache_ttl"`   // varsayılan 1h
	// StaleMax LDAP'a ulaşılamadığında son bilinen grupların kullanılabileceği
	// en uzun süredir (varsayılan 24h).
	StaleMax time.Duration `yaml:"stale_max"`
}

// HeartbeatConfig heartbeat/logoff uçlarının ayarlarıdır.
type HeartbeatConfig struct {
	// TrustedProxies X-Forwarded-For'u güvenilir kabul edilen proxy'lerdir
	// (IP veya CIDR). Boş => başlık hiç kullanılmaz.
	TrustedProxies    []string      `yaml:"trusted_proxies"`
	RateLimit         int           `yaml:"rate_limit_per_minute"` // varsayılan 30
	AuthFailureLimit  int           `yaml:"auth_failure_limit"`    // varsayılan 5
	AuthFailureWindow time.Duration `yaml:"auth_failure_window"`   // varsayılan 10m
	TouchInterval     time.Duration `yaml:"touch_interval"`        // varsayılan 15s
	// WorkTimeout kimlik doğrulandıktan sonra kimlik, politika ve oturum
	// kaydının üst sınırıdır; istemci bağlantıyı kesse de iş tamamlanır.
	WorkTimeout time.Duration `yaml:"work_timeout"` // varsayılan 30s
	SlowLog     time.Duration `yaml:"slow_log"`     // bunu aşan istekler aşama süreleriyle loglanır; varsayılan 2s
}

type AdminTokenDef struct {
	Name      string `yaml:"name"`
	TokenFile string `yaml:"token_file"`
	// Permissions: manage (yönetim) ve/veya logs (ham sorgu logları).
	// Boşsa yalnızca manage.
	Permissions []string `yaml:"permissions"`
}

// LoadConfig YAML dosyasını (yol boşsa yalnızca varsayılanları) okur ve ortam
// değişkenlerini uygular:
//
//	ADFILTER_DATABASE_URL / ADFILTER_DATABASE_URL_FILE
//	ADFILTER_ADMIN_TOKEN / ADFILTER_ADMIN_TOKEN_FILE (+ ADFILTER_ADMIN_TOKEN_NAME, varsayılan "admin";
//	  ADFILTER_ADMIN_TOKEN_PERMISSIONS, virgülle ayrılmış, varsayılan "manage")
//	ADFILTER_LISTEN, ADFILTER_NODE_LISTEN, ADFILTER_DATA_DIR
//	ADFILTER_KRB5_REALM, ADFILTER_KEYTAB_FILE, ADFILTER_SPN, ADFILTER_SERVICE_ACCOUNT
//	ADFILTER_LDAP_URL, ADFILTER_LDAP_BASE_DN, ADFILTER_LDAP_CA_FILE
//	ADFILTER_CLICKHOUSE_URL, ADFILTER_CLICKHOUSE_USER, ADFILTER_CLICKHOUSE_PASSWORD(_FILE), ADFILTER_CLICKHOUSE_CA_FILE
//	ADFILTER_UPDATER_ENABLED (false => kapalı), ADFILTER_UPDATER_PROXY
//	ADFILTER_WEB_ADMINS, ADFILTER_WEB_VIEWERS, ADFILTER_WEB_LOG_VIEWERS (virgülle ayrılmış grup adı/SID), ADFILTER_WEB_HOSTS
//	ADFILTER_SECRET_KEY_FILE (SMTP parolasını şifreleyen anahtar)
//	ADFILTER_METRICS_TOKEN(_FILE), ADFILTER_METRICS_ALLOW (virgülle ayrılmış IP/CIDR), ADFILTER_GELF_CA_FILE
//	ADFILTER_RADIUS_TOKEN_FILE, ADFILTER_RADIUS_CALLERS, ADFILTER_RADIUS_SUBNETS (virgülle ayrılmış IP/CIDR;
//	  ikisi de boşsa RADIUS oturum API'si kapalı), ADFILTER_RADIUS_TOKEN_NAME (varsayılan "radius")
func LoadConfig(path string) (*Config, error) {
	c := &Config{}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	env := func(k string, dst *string) {
		if v := os.Getenv(k); v != "" {
			*dst = v
		}
	}
	env("ADFILTER_LISTEN", &c.Listen)
	env("ADFILTER_HTTP_LISTEN", &c.HTTPListen)
	env("ADFILTER_NODE_LISTEN", &c.NodeListen)
	env("ADFILTER_DATA_DIR", &c.DataDir)
	env("ADFILTER_WEB_DIR", &c.Web.Dir)
	env("ADFILTER_UPDATER_PROXY", &c.Updater.Proxy)
	if os.Getenv("ADFILTER_UPDATER_ALLOW_INSECURE") == "true" {
		c.Updater.AllowInsecure = true
	}
	if c.Updater.Enabled == nil {
		on := os.Getenv("ADFILTER_UPDATER_ENABLED") != "false"
		c.Updater.Enabled = &on
	}
	envList := func(k string, dst *[]string) {
		if v := os.Getenv(k); v != "" {
			*dst = nil
			for _, x := range strings.Split(v, ",") {
				if x = strings.TrimSpace(x); x != "" {
					*dst = append(*dst, x)
				}
			}
		}
	}
	envList("ADFILTER_WEB_ADMINS", &c.Web.Roles.Admins)
	envList("ADFILTER_WEB_VIEWERS", &c.Web.Roles.Viewers)
	envList("ADFILTER_WEB_LOG_VIEWERS", &c.Web.Roles.LogViewers)
	envList("ADFILTER_WEB_HOSTS", &c.Web.Hosts)
	env("ADFILTER_DATABASE_URL_FILE", &c.DatabaseURLFile)
	env("ADFILTER_SECRET_KEY_FILE", &c.SecretKeyFile)
	env("ADFILTER_KRB5_REALM", &c.Kerberos.Realm)
	env("ADFILTER_KEYTAB_FILE", &c.Kerberos.KeytabFile)
	env("ADFILTER_SPN", &c.Kerberos.SPN)
	env("ADFILTER_SERVICE_ACCOUNT", &c.Kerberos.ServiceAccount)
	env("ADFILTER_LDAP_URL", &c.LDAP.URL)
	env("ADFILTER_LDAP_BASE_DN", &c.LDAP.BaseDN)
	env("ADFILTER_LDAP_CA_FILE", &c.LDAP.CAFile)
	env("ADFILTER_CLICKHOUSE_URL", &c.ClickHouse.URL)
	env("ADFILTER_CLICKHOUSE_USER", &c.ClickHouse.User)
	env("ADFILTER_CLICKHOUSE_PASSWORD_FILE", &c.ClickHouse.PasswordFile)
	env("ADFILTER_CLICKHOUSE_CA_FILE", &c.ClickHouse.CAFile)
	env("ADFILTER_METRICS_TOKEN_FILE", &c.Metrics.TokenFile)
	envList("ADFILTER_METRICS_ALLOW", &c.Metrics.Allow)
	env("ADFILTER_GELF_CA_FILE", &c.GELF.CAFile)

	if c.Listen == "" {
		c.Listen = ":443"
	}
	if c.NodeListen == "" {
		c.NodeListen = ":8443"
	}
	if c.HTTPListen == "" {
		c.HTTPListen = ":80"
	}
	if c.DataDir == "" {
		c.DataDir = "/var/lib/adfilter"
	}
	if v := os.Getenv("ADFILTER_AUDIT_RETENTION_DAYS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.AuditRetentionDays = n
		}
	}
	if c.AuditRetentionDays == 0 {
		c.AuditRetentionDays = 365
	}
	if c.ChangesRetention <= 0 {
		c.ChangesRetention = 7 * 24 * time.Hour
	}
	if c.StreamKeepalive <= 0 {
		c.StreamKeepalive = 30 * time.Second
	}
	if c.DatabaseDownAfter <= 0 {
		c.DatabaseDownAfter = 30 * time.Second
	}
	c.Web.defaults()
	c.Alerts.defaults()

	var err error
	if c.DatabaseURL, err = secret("ADFILTER_DATABASE_URL", c.DatabaseURLFile); err != nil {
		return nil, err
	}
	if c.DatabaseURL == "" {
		return nil, errors.New("veritabanı adresi gerekli (ADFILTER_DATABASE_URL veya database_url_file)")
	}
	for _, a := range c.AdminTokens {
		tok, err := readSecretFile(a.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("yönetici token'ı %q: %w", a.Name, err)
		}
		c.Admins = append(c.Admins, api.AdminToken{Name: a.Name, Token: tok, Permissions: a.Permissions})
	}
	tok, err := secret("ADFILTER_ADMIN_TOKEN", os.Getenv("ADFILTER_ADMIN_TOKEN_FILE"))
	if err != nil {
		return nil, err
	}
	if tok != "" {
		name := os.Getenv("ADFILTER_ADMIN_TOKEN_NAME")
		if name == "" {
			name = "admin"
		}
		var perms []string
		for _, p := range strings.Split(os.Getenv("ADFILTER_ADMIN_TOKEN_PERMISSIONS"), ",") {
			if p = strings.TrimSpace(p); p != "" {
				perms = append(perms, p)
			}
		}
		c.Admins = append(c.Admins, api.AdminToken{Name: name, Token: tok, Permissions: perms})
	}
	if err := c.loadClickHouse(); err != nil {
		return nil, err
	}
	if err := c.loadRadius(); err != nil {
		return nil, err
	}
	if c.Metrics.Token, err = secret("ADFILTER_METRICS_TOKEN", c.Metrics.TokenFile); err != nil {
		return nil, fmt.Errorf("metrics.token_file: %w", err)
	}
	if t := c.Metrics.Token; t != "" && len(t) < 24 {
		return nil, errors.New("metrics token'ı en az 24 karakter olmalı")
	}
	if _, err := c.MetricsAllow(); err != nil {
		return nil, fmt.Errorf("metrics.allow: %w", err)
	}
	if c.TLS.CertFile == "" && !c.TLS.DevSelfSigned {
		return nil, errors.New("tls.cert_file/key_file veya tls.dev_self_signed gerekli")
	}
	if err := c.checkKerberos(); err != nil {
		return nil, err
	}
	if _, err := c.TrustedProxies(); err != nil {
		return nil, fmt.Errorf("heartbeat.trusted_proxies: %w", err)
	}
	return c, nil
}

func (a *AlertsConfig) defaults() {
	if a.CheckInterval <= 0 {
		a.CheckInterval = 30 * time.Second
	}
	if a.NodeDownAfter <= 0 {
		a.NodeDownAfter = 2 * time.Minute
	}
	if a.NodeLagAfter <= 0 {
		a.NodeLagAfter = 5 * time.Minute
	}
	if a.LDAPDownAfter <= 0 {
		a.LDAPDownAfter = 5 * time.Minute
	}
	if a.ListFailures <= 0 {
		a.ListFailures = 3
	}
	if a.SpoolWarnRatio <= 0 || a.SpoolWarnRatio > 1 {
		a.SpoolWarnRatio = 0.5
	}
	if a.ClickHouseMemWarnRatio <= 0 || a.ClickHouseMemWarnRatio > 1 {
		a.ClickHouseMemWarnRatio = 0.85
	}
	if a.CertWarnDays <= 0 {
		a.CertWarnDays = 21
	}
}

// loadRadius RADIUS token'larını okur. Ortam değişkenlerinde çağıranlar ve
// subnet'ler ikisi de boşsa (varsayılan) özellik kapalıdır; token dosyası
// compose'da hep tanımlı olsa da kullanılmaz.
func (c *Config) loadRadius() error {
	defs := c.RadiusTokens
	var callers, subnets []string
	for _, k := range []struct {
		key string
		dst *[]string
	}{{"ADFILTER_RADIUS_CALLERS", &callers}, {"ADFILTER_RADIUS_SUBNETS", &subnets}} {
		for _, x := range strings.Split(os.Getenv(k.key), ",") {
			if x = strings.TrimSpace(x); x != "" {
				*k.dst = append(*k.dst, x)
			}
		}
	}
	switch {
	case len(callers) > 0 && len(subnets) > 0:
		name := os.Getenv("ADFILTER_RADIUS_TOKEN_NAME")
		if name == "" {
			name = "radius"
		}
		defs = append(defs, RadiusTokenDef{Name: name, TokenFile: os.Getenv("ADFILTER_RADIUS_TOKEN_FILE"),
			Callers: callers, Subnets: subnets})
	case len(callers) > 0 || len(subnets) > 0:
		return errors.New("RADIUS oturum API'si: ADFILTER_RADIUS_CALLERS ve ADFILTER_RADIUS_SUBNETS birlikte verilmeli")
	}
	for _, d := range defs {
		if d.TokenFile == "" {
			return fmt.Errorf("RADIUS token'ı %q: token_file (ADFILTER_RADIUS_TOKEN_FILE) gerekli", d.Name)
		}
		tok, err := readSecretFile(d.TokenFile)
		if err != nil {
			return fmt.Errorf("RADIUS token'ı %q: %w", d.Name, err)
		}
		cs, err := state.ParseHosts(d.Callers)
		if err != nil {
			return fmt.Errorf("RADIUS token'ı %q çağıranlar: %w", d.Name, err)
		}
		ss, err := state.ParseHosts(d.Subnets)
		if err != nil {
			return fmt.Errorf("RADIUS token'ı %q subnet'ler: %w", d.Name, err)
		}
		c.Radius = append(c.Radius, api.RadiusToken{Name: d.Name, Token: tok, Callers: cs, Subnets: ss})
	}
	return nil
}

// MetricsAllow /metrics izin listesini çözümler.
func (c *Config) MetricsAllow() ([]netip.Prefix, error) {
	return state.ParseHosts(c.Metrics.Allow)
}

func (w *WebConfig) defaults() {
	if w.SessionTTL <= 0 {
		w.SessionTTL = 8 * time.Hour
	}
	if w.IdleTimeout <= 0 {
		w.IdleTimeout = 30 * time.Minute
	}
	if w.LoginFailureWindow <= 0 {
		w.LoginFailureWindow = 15 * time.Minute
	}
	if w.MaxLoginFailures <= 0 {
		w.MaxLoginFailures = 5
	}
	if w.MaxIPLoginFailures <= 0 {
		w.MaxIPLoginFailures = 20
	}
	if w.AssumedLockoutThreshold <= 0 {
		w.AssumedLockoutThreshold = 3
	}
	r := &w.Roles
	if len(r.Admins)+len(r.Viewers)+len(r.LogViewers) == 0 {
		*r = WebRoles{Admins: []string{"DNSFilter-Admins"}, Viewers: []string{"DNSFilter-Viewers"},
			LogViewers: []string{"DNSFilter-LogViewers"}}
	}
}

func (c *Config) loadClickHouse() error {
	ch := &c.ClickHouse
	if ch.URL == "" {
		return nil
	}
	if ch.User == "" {
		ch.User = "adfilter_api"
	}
	if ch.Timeout <= 0 {
		ch.Timeout = time.Minute
	}
	if ch.RetentionCheck <= 0 {
		ch.RetentionCheck = time.Minute
	}
	var err error
	if ch.Password, err = secret("ADFILTER_CLICKHOUSE_PASSWORD", ch.PasswordFile); err != nil {
		return fmt.Errorf("clickhouse.password_file: %w", err)
	}
	if ch.Password == "" {
		return errors.New("clickhouse.url verildiğinde parola gerekli (clickhouse.password_file veya ADFILTER_CLICKHOUSE_PASSWORD)")
	}
	return nil
}

// PanelHosts panelin sunulduğu adlardır: web.hosts, boşsa SPN'deki ad
// (HTTP/filtre.example.internal), o da yoksa yalnızca localhost.
func (c *Config) PanelHosts() []string {
	var out []string
	for _, h := range c.Web.Hosts {
		if h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), "."); h != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		if h, ok := strings.CutPrefix(strings.ToLower(c.Kerberos.SPN), "http/"); ok && h != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		out = []string{"localhost"}
	}
	return out
}

// HeartbeatEnabled Kerberos yapılandırılmışsa true döner.
func (c *Config) HeartbeatEnabled() bool { return c.Kerberos.KeytabFile != "" }

func (c *Config) checkKerberos() error {
	k := &c.Kerberos
	if !c.HeartbeatEnabled() {
		return nil
	}
	k.Realm = strings.ToUpper(strings.TrimSpace(k.Realm))
	var missing []string
	for _, f := range []struct{ name, v string }{{"kerberos.realm", k.Realm}, {"kerberos.spn", k.SPN},
		{"kerberos.service_account", k.ServiceAccount}, {"ldap.url", c.LDAP.URL}} {
		if f.v == "" {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("kerberos.keytab_file verildiğinde şunlar da gerekli: %s", strings.Join(missing, ", "))
	}
	if !strings.HasPrefix(strings.ToUpper(k.SPN), "HTTP/") {
		return fmt.Errorf("kerberos.spn %q: HTTP/<filtre FQDN> biçiminde olmalı", k.SPN)
	}
	if c.LDAP.BaseDN == "" {
		c.LDAP.BaseDN = "DC=" + strings.ReplaceAll(strings.ToLower(k.Realm), ".", ",DC=")
	}
	return nil
}

// TrustedProxies güvenilir proxy listesini çözümler.
func (c *Config) TrustedProxies() ([]netip.Prefix, error) {
	return state.ParseHosts(c.Heartbeat.TrustedProxies)
}

// secret değeri önce ortam değişkeninden, yoksa dosyadan okur.
func secret(envKey, file string) (string, error) {
	if v := os.Getenv(envKey); v != "" {
		return strings.TrimSpace(v), nil
	}
	if file == "" {
		return "", nil
	}
	return readSecretFile(file)
}

func readSecretFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("dosya yolu boş")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
