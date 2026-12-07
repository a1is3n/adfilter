// Package addir, Active Directory'den (Samba AD dahil) kullanıcı ve grup
// bilgilerini LDAP ile okur. Bağlantı her zaman TLS ile kurulur (ldaps:// veya
// ldap:// + StartTLS) ve servis hesabının Kerberos kimliğiyle, TLS kanal
// bağlamalı GSSAPI bind yapılır; parola saklanmaz.
//
// Gruplar kullanıcı nesnesinin tokenGroups niteliğinden SID olarak alınır: bu
// nitelik iç içe üyelikleri ve birincil grubu içerir, yalnızca güvenlik
// gruplarını döner (dağıtım grupları gelmez).
package addir

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gokrb5/v8/client"

	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/trace"
)

// ErrNotFound kullanıcının dizinde olmadığını belirtir (kesin sonuç).
var ErrNotFound = errors.New("kullanıcı dizinde bulunamadı")

// UnavailableError dizine ulaşılamadığını veya sorgunun tamamlanamadığını
// belirtir; çağıran son bilinen bilgilerle devam edebilir.
type UnavailableError struct{ Err error }

func (e *UnavailableError) Error() string { return "dizine ulaşılamıyor: " + e.Err.Error() }
func (e *UnavailableError) Unwrap() error { return e.Err }

// User bir dizin kullanıcısıdır.
type User struct {
	DN       string
	Username string // sAMAccountName
	SID      string
	Disabled bool
	// GroupSIDs tokenGroups'tan gelen güvenlik grubu SID'leridir.
	GroupSIDs []string
}

// Config LDAP bağlantı ayarlarıdır.
type Config struct {
	// URL "ldaps://dc1.example.internal" veya "ldap://dc1.example.internal" (StartTLS).
	// Host bir ad olmalıdır: hem sertifika doğrulaması hem de GSSAPI SPN'i
	// (ldap/<host>) bu ada göre yapılır.
	URL     string
	BaseDN  string
	RootCAs *x509.CertPool // nil => sistem CA'ları
	Timeout time.Duration  // bağlantı ve sorgu zaman aşımı (varsayılan 5 sn)
	// RetryAfter başarısız bir bağlantı denemesinden sonra yeniden denemeden
	// önce beklenecek süredir (varsayılan 30 sn).
	RetryAfter time.Duration
	// Kerberos servis hesabı istemcisi (oturum açılmış).
	Krb *client.Client
}

// Dir, yeniden kullanılan tek bir LDAP bağlantısı üzerinden çalışır; bağlantı
// koparsa bir sonraki sorguda yeniden kurulur. Eşzamanlı kullanım güvenlidir.
type Dir struct {
	cfg      Config
	host     string
	addr     string
	startTLS bool

	mu   sync.Mutex
	conn *ldap.Conn
	// Bağlantı kurulamadığında RetryAfter boyunca yeniden denenmez; böylece
	// DC kapalıyken her heartbeat bağlantı zaman aşımını beklemez.
	downUntil time.Time
	lastErr   error
	// Son başarılı bağlantının durumu (sistem durumu sayfası için).
	certNotAfter time.Time
	lastOK       time.Time

	// Domain kilitleme ilkesi cache'i.
	polMu sync.Mutex
	pol   LockoutPolicy
	polAt time.Time
}

// LoadCAFile PEM dosyasındaki sertifikalardan bir havuz oluşturur.
func LoadCAFile(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s: PEM sertifika bulunamadı", path)
	}
	return p, nil
}

// New yapılandırmayı doğrular; bağlantı ilk sorguda kurulur.
func New(cfg Config) (*Dir, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("LDAP adresi %q: %w", cfg.URL, err)
	}
	d := &Dir{cfg: cfg, host: u.Hostname()}
	switch u.Scheme {
	case "ldaps":
		d.addr = net.JoinHostPort(d.host, portOr(u, "636"))
	case "ldap":
		d.addr, d.startTLS = net.JoinHostPort(d.host, portOr(u, "389")), true
	default:
		return nil, fmt.Errorf("LDAP adresi %q: ldaps:// veya ldap:// (StartTLS) olmalı", cfg.URL)
	}
	if d.host == "" || net.ParseIP(d.host) != nil {
		return nil, fmt.Errorf("LDAP adresi %q: DC'nin IP'si değil FQDN'i yazılmalı (sertifika ve ldap/<fqdn> SPN'i için)", cfg.URL)
	}
	if cfg.BaseDN == "" {
		return nil, errors.New("LDAP base DN gerekli")
	}
	if cfg.Krb == nil {
		return nil, errors.New("LDAP için Kerberos istemcisi gerekli")
	}
	if d.cfg.Timeout <= 0 {
		d.cfg.Timeout = 5 * time.Second
	}
	if d.cfg.RetryAfter <= 0 {
		d.cfg.RetryAfter = 30 * time.Second
	}
	return d, nil
}

func portOr(u *url.URL, def string) string {
	if p := u.Port(); p != "" {
		return p
	}
	return def
}

// Close bağlantıyı kapatır.
func (d *Dir) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn != nil {
		d.conn.Close()
		d.conn = nil
	}
}

func (d *Dir) dial() (*ldap.Conn, error) {
	tc := &tls.Config{ServerName: d.host, RootCAs: d.cfg.RootCAs, MinVersion: tls.VersionTLS12}
	dialer := &net.Dialer{Timeout: d.cfg.Timeout}
	var c *ldap.Conn
	var err error
	if d.startTLS {
		c, err = ldap.DialURL("ldap://"+d.addr, ldap.DialWithDialer(dialer))
		if err == nil {
			c.SetTimeout(d.cfg.Timeout)
			if err = c.StartTLS(tc); err != nil {
				c.Close()
			}
		}
	} else {
		c, err = ldap.DialURL("ldaps://"+d.addr, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tc))
	}
	if err != nil {
		return nil, err
	}
	c.SetTimeout(d.cfg.Timeout)
	st, ok := c.TLSConnectionState()
	if !ok || len(st.PeerCertificates) == 0 {
		c.Close()
		return nil, errors.New("TLS bağlantı bilgisi alınamadı")
	}
	if err := d.cfg.Krb.AffirmLogin(); err != nil {
		c.Close()
		return nil, fmt.Errorf("Kerberos oturumu: %w", err)
	}
	gc := &gssClient{cl: d.cfg.Krb, bindings: channelBindings(st.PeerCertificates[0])}
	if err := c.GSSAPIBind(gc, "ldap/"+d.host, ""); err != nil {
		c.Close()
		return nil, fmt.Errorf("GSSAPI bind (ldap/%s): %w", d.host, err)
	}
	return c, nil
}

// do fn'i açık bağlantıyla çalıştırır. Ağ hatasında bağlantı bir kez yeniden
// kurulup tekrar denenir. Dönen hata LDAP sonuç hatası değilse
// UnavailableError'dır.
func (d *Dir) do(ctx context.Context, fn func(*ldap.Conn) error) error {
	// Tek bağlantı paylaşıldığından eşzamanlı sorgular sırayla bekler; bekleme
	// ve bağlantı kurma süreleri ayrı ölçülür (trace).
	t0 := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	trace.Since(ctx, "ldap_wait", t0)
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return &UnavailableError{err}
		}
		if d.conn == nil || d.conn.IsClosing() {
			if time.Now().Before(d.downUntil) {
				return &UnavailableError{d.lastErr}
			}
			t0 := time.Now()
			c, err := d.dial()
			trace.Since(ctx, "ldap_dial", t0)
			if err != nil {
				d.downUntil, d.lastErr = time.Now().Add(d.cfg.RetryAfter), err
				return &UnavailableError{err}
			}
			d.conn, d.downUntil = c, time.Time{}
			if st, ok := c.TLSConnectionState(); ok && len(st.PeerCertificates) > 0 {
				d.certNotAfter = st.PeerCertificates[0].NotAfter
			}
		}
		err := fn(d.conn)
		if err == nil {
			d.lastOK = time.Now()
			return nil
		}
		if isNetErr(err) {
			d.conn.Close()
			d.conn = nil
			if attempt == 0 {
				continue
			}
			return &UnavailableError{err}
		}
		var le *ldap.Error
		if errors.As(err, &le) { // ör. yetki hatası: dizin kullanılamaz durumda
			return &UnavailableError{err}
		}
		return err
	}
}

// isNetErr bağlantının yeniden kurulmasını gerektiren hataları ayırt eder.
// Diğer hatalar (ErrNotFound, beklenmeyen veri) olduğu gibi döner.
func isNetErr(err error) bool {
	var le *ldap.Error
	if !errors.As(err, &le) {
		return false
	}
	switch le.ResultCode {
	case ldap.ErrorNetwork, ldap.LDAPResultTimeout, ldap.LDAPResultBusy, ldap.LDAPResultUnavailable,
		ldap.LDAPResultServerDown, ldap.LDAPResultUnwillingToPerform, ldap.LDAPResultOperationsError,
		ldap.LDAPResultStrongAuthRequired, ldap.LDAPResultInvalidCredentials:
		return true
	}
	return false
}

// Health dizin bağlantısının durumudur.
type Health struct {
	URL          string    `json:"url"`
	LastOK       time.Time `json:"last_ok,omitzero"`
	LastError    string    `json:"last_error,omitempty"`
	CertNotAfter time.Time `json:"cert_not_after,omitzero"` // DC'nin LDAPS sertifikası
}

// Health son bağlantı denemelerinin özetini döner (ağ trafiği yapmaz).
func (d *Dir) Health() Health {
	d.mu.Lock()
	defer d.mu.Unlock()
	h := Health{URL: d.cfg.URL, LastOK: d.lastOK, CertNotAfter: d.certNotAfter}
	if d.lastErr != nil && !d.downUntil.IsZero() {
		h.LastError = d.lastErr.Error()
	}
	return h
}

// KeyVersion hesabın AD'deki anahtar sürümünü (msDS-KeyVersionNumber) döner;
// keytab'daki KVNO ile karşılaştırılır. Nitelik okunamıyorsa 0.
func (d *Dir) KeyVersion(ctx context.Context, sam string) (int, error) {
	var kvno int
	err := d.do(ctx, func(c *ldap.Conn) error {
		res, err := c.Search(ldap.NewSearchRequest(d.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 0, false,
			"(sAMAccountName="+ldap.EscapeFilter(sam)+")", []string{"msDS-KeyVersionNumber"}, nil))
		if err != nil {
			return err
		}
		if len(res.Entries) == 0 {
			return ErrNotFound
		}
		kvno, _ = strconv.Atoi(res.Entries[0].GetAttributeValue("msDS-KeyVersionNumber"))
		return nil
	})
	return kvno, err
}

// Ping bağlantıyı (gerekirse kurarak) dener; hazır olma denetimi içindir.
func (d *Dir) Ping(ctx context.Context) error {
	return d.do(ctx, func(c *ldap.Conn) error {
		_, err := c.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
			"(objectClass=*)", []string{"dnsHostName"}, nil))
		return err
	})
}

const uacDisabled = 0x2

// Lookup kullanıcıyı sAMAccountName ile bulur ve tokenGroups'u okur.
func (d *Dir) Lookup(ctx context.Context, username string) (User, error) {
	username = policy.NormalizeUser(username)
	if username == "" {
		return User{}, ErrNotFound
	}
	var u User
	err := d.do(ctx, func(c *ldap.Conn) error {
		t0 := time.Now()
		res, err := c.Search(ldap.NewSearchRequest(d.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			2, int(d.cfg.Timeout/time.Second), false,
			fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username)),
			[]string{"sAMAccountName", "objectSid", "userAccountControl"}, nil))
		trace.Since(ctx, "ldap_user", t0)
		if err != nil {
			return err
		}
		switch len(res.Entries) {
		case 0:
			return ErrNotFound
		case 1:
		default:
			return fmt.Errorf("%q için birden fazla kullanıcı bulundu", username)
		}
		e := res.Entries[0]
		u = User{DN: e.DN, Username: e.GetAttributeValue("sAMAccountName")}
		if u.SID, err = DecodeSID(e.GetRawAttributeValue("objectSid")); err != nil {
			return fmt.Errorf("%s objectSid: %w", e.DN, err)
		}
		uac, _ := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
		u.Disabled = uac&uacDisabled != 0

		// tokenGroups yalnızca nesnenin kendisinde (base scope) hesaplanır; iç
		// içe üyelikler dahil tüm gruplar tek sorguyla gelir.
		t0 = time.Now()
		res, err = c.Search(ldap.NewSearchRequest(e.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
			1, int(d.cfg.Timeout/time.Second), false, "(objectClass=*)", []string{"tokenGroups"}, nil))
		trace.Since(ctx, "ldap_tokengroups", t0)
		if err != nil {
			return err
		}
		if len(res.Entries) != 1 {
			return fmt.Errorf("%s tokenGroups okunamadı", e.DN)
		}
		for _, raw := range res.Entries[0].GetRawAttributeValues("tokenGroups") {
			sid, err := DecodeSID(raw)
			if err != nil {
				return fmt.Errorf("%s tokenGroups: %w", e.DN, err)
			}
			u.GroupSIDs = append(u.GroupSIDs, sid)
		}
		return nil
	})
	return u, err
}

// sidBatch tek bir OR filtresinde aranan en fazla SID sayısıdır.
const sidBatch = 50

// ResolveSIDs SID'leri sAMAccountName'lere çevirir: SID başına sorgu yapılmaz,
// en fazla sidBatch SID tek bir OR filtresiyle aranır. Dizinde bulunmayan
// SID'ler sonuçta yer almaz.
func (d *Dir) ResolveSIDs(ctx context.Context, sids []string) (map[string]string, error) {
	out := make(map[string]string, len(sids))
	for len(sids) > 0 {
		n := min(len(sids), sidBatch)
		batch := sids[:n]
		sids = sids[n:]
		var f strings.Builder
		f.WriteString("(|")
		for _, s := range batch {
			b, err := EncodeSID(s)
			if err != nil {
				return nil, err
			}
			f.WriteString("(objectSid=" + escapeBytes(b) + ")")
		}
		f.WriteString(")")
		err := d.do(ctx, func(c *ldap.Conn) error {
			t0 := time.Now()
			res, err := c.Search(ldap.NewSearchRequest(d.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
				0, int(d.cfg.Timeout/time.Second), false, f.String(), []string{"sAMAccountName", "objectSid"}, nil))
			trace.Since(ctx, "ldap_sid_names", t0)
			if err != nil {
				return err
			}
			for _, e := range res.Entries {
				sid, err := DecodeSID(e.GetRawAttributeValue("objectSid"))
				if err == nil {
					out[sid] = e.GetAttributeValue("sAMAccountName")
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func escapeBytes(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		fmt.Fprintf(&s, "\\%02x", c)
	}
	return s.String()
}

// DecodeSID ikili objectSid değerini "S-1-5-21-..." biçimine çevirir.
func DecodeSID(b []byte) (string, error) {
	if len(b) < 8 || b[0] != 1 {
		return "", errors.New("geçersiz SID")
	}
	n := int(b[1])
	if len(b) != 8+4*n {
		return "", errors.New("geçersiz SID uzunluğu")
	}
	var auth uint64
	for _, c := range b[2:8] {
		auth = auth<<8 | uint64(c)
	}
	var s strings.Builder
	fmt.Fprintf(&s, "S-1-%d", auth)
	for i := range n {
		fmt.Fprintf(&s, "-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return s.String(), nil
}

// EncodeSID "S-1-..." biçimindeki SID'i ikili biçime çevirir.
func EncodeSID(s string) ([]byte, error) {
	parts := strings.Split(policy.NormalizeSID(s), "-")
	if len(parts) < 3 || parts[0] != "S" || parts[1] != "1" || len(parts)-3 > 15 {
		return nil, fmt.Errorf("geçersiz SID %q", s)
	}
	auth, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil {
		return nil, fmt.Errorf("geçersiz SID %q", s)
	}
	b := make([]byte, 8, 8+4*(len(parts)-3))
	b[0], b[1] = 1, byte(len(parts)-3)
	for i := range 6 {
		b[2+i] = byte(auth >> (8 * (5 - i)))
	}
	for _, p := range parts[3:] {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("geçersiz SID %q", s)
		}
		b = binary.LittleEndian.AppendUint32(b, uint32(v))
	}
	return b, nil
}
