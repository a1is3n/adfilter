package addir

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/a1is3n/adfilter/internal/policy"
)

// Form girişinin bind hataları. Diğer hatalar UnavailableError'dır.
var (
	ErrInvalidCredentials = errors.New("kullanıcı adı veya parola hatalı")
	ErrAccountLocked      = errors.New("hesap kilitli")
	ErrAccountDisabled    = errors.New("hesap devre dışı")
	ErrPasswordExpired    = errors.New("parolanın süresi dolmuş veya değiştirilmesi gerekiyor")
	ErrAccountRestricted  = errors.New("hesap bu saatte veya bu makineden oturum açamaz")
)

// LockoutPolicy hesap kilitleme ilkesidir.
type LockoutPolicy struct {
	// Threshold kilitlemeye yol açan hatalı parola sayısıdır; 0 kilitleme yok.
	Threshold int
	// Window hatalı parola sayacının sıfırlandığı süredir.
	Window time.Duration
	// Known false ise kullanıcıya ince ayarlı bir parola ilkesi (PSO)
	// uygulanmış ama servis hesabı PSO'yu okuyamamıştır (varsayılan ACL).
	Known  bool
	Source string // "domain" veya PSO'nun DN'i
}

// LoginInfo form girişi öncesi kullanıcı bilgileridir.
type LoginInfo struct {
	DN          string
	Username    string
	DisplayName string
	Disabled    bool
	Locked      bool
	BadPwdCount int
	BadPwdTime  time.Time // zero => hiç
	Policy      LockoutPolicy
}

// RecentBadPwdCount, sayaç gözlem penceresi içindeyse badPwdCount'u, değilse
// 0 döner (AD sayacı pencere geçince bir sonraki denemede sıfırlar).
func (li LoginInfo) RecentBadPwdCount(now time.Time) int {
	if li.BadPwdTime.IsZero() {
		return li.BadPwdCount
	}
	w := li.Policy.Window
	if w <= 0 {
		w = 30 * time.Minute
	}
	if now.Sub(li.BadPwdTime) >= w {
		return 0
	}
	return li.BadPwdCount
}

const (
	ufLockout = 0x10 // msDS-User-Account-Control-Computed
	// domainPolicyTTL domain kilitleme ilkesinin cache süresidir.
	domainPolicyTTL = 10 * time.Minute
)

// fileTime Windows FILETIME'ı (1601'den beri 100 ns) çevirir; 0 => zero.
func fileTime(s string) time.Time {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000 // 1601-01-01 ile 1970-01-01 arası
	return time.Unix(0, (v-epochDiff)*100).UTC()
}

// interval AD süre özniteliğini (negatif 100 ns) çevirir.
func interval(s string) time.Duration {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	if v < 0 {
		v = -v
	}
	return time.Duration(v) * 100
}

// domainLockout domain kökündeki kilitleme ilkesini (cache'li) okur.
func (d *Dir) domainLockout(ctx context.Context) (LockoutPolicy, error) {
	d.polMu.Lock()
	if time.Since(d.polAt) < domainPolicyTTL {
		p := d.pol
		d.polMu.Unlock()
		return p, nil
	}
	d.polMu.Unlock()
	var p LockoutPolicy
	err := d.do(ctx, func(c *ldap.Conn) error {
		res, err := c.Search(ldap.NewSearchRequest(d.cfg.BaseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1,
			int(d.cfg.Timeout/time.Second), false, "(objectClass=*)", []string{"lockoutThreshold", "lockOutObservationWindow"}, nil))
		if err != nil {
			return err
		}
		if len(res.Entries) != 1 {
			return errors.New("domain kilitleme ilkesi okunamadı")
		}
		e := res.Entries[0]
		p.Threshold, _ = strconv.Atoi(e.GetAttributeValue("lockoutThreshold"))
		p.Window = interval(e.GetAttributeValue("lockOutObservationWindow"))
		p.Known, p.Source = true, "domain"
		return nil
	})
	if err != nil {
		return p, err
	}
	d.polMu.Lock()
	d.pol, d.polAt = p, time.Now()
	d.polMu.Unlock()
	return p, nil
}

// LoginInfo kullanıcının kilitleme durumunu ve geçerli kilitleme ilkesini okur.
func (d *Dir) LoginInfo(ctx context.Context, username string) (LoginInfo, error) {
	username = policy.NormalizeUser(username)
	if username == "" {
		return LoginInfo{}, ErrNotFound
	}
	var li LoginInfo
	pso := ""
	err := d.do(ctx, func(c *ldap.Conn) error {
		res, err := c.Search(ldap.NewSearchRequest(d.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			2, int(d.cfg.Timeout/time.Second), false,
			fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username)),
			[]string{"sAMAccountName", "displayName", "userAccountControl", "badPwdCount", "badPasswordTime",
				"msDS-User-Account-Control-Computed", "msDS-ResultantPSO"}, nil))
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
		li = LoginInfo{DN: e.DN, Username: e.GetAttributeValue("sAMAccountName"), DisplayName: e.GetAttributeValue("displayName"),
			BadPwdTime: fileTime(e.GetAttributeValue("badPasswordTime"))}
		uac, _ := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
		computed, _ := strconv.ParseInt(e.GetAttributeValue("msDS-User-Account-Control-Computed"), 10, 64)
		li.Disabled, li.Locked = uac&uacDisabled != 0, computed&ufLockout != 0
		li.BadPwdCount, _ = strconv.Atoi(e.GetAttributeValue("badPwdCount"))
		pso = e.GetAttributeValue("msDS-ResultantPSO")
		return nil
	})
	if err != nil {
		return li, err
	}
	if pso == "" {
		li.Policy, err = d.domainLockout(ctx)
		return li, err
	}
	li.Policy = LockoutPolicy{Source: pso}
	err = d.do(ctx, func(c *ldap.Conn) error {
		res, err := c.Search(ldap.NewSearchRequest(pso, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1,
			int(d.cfg.Timeout/time.Second), false, "(objectClass=*)",
			[]string{"msDS-LockoutThreshold", "msDS-LockoutObservationWindow"}, nil))
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) || ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
			return nil // okuma izni yok: eşik bilinmiyor
		}
		if err != nil {
			return err
		}
		if len(res.Entries) == 1 {
			if v := res.Entries[0].GetAttributeValue("msDS-LockoutThreshold"); v != "" {
				li.Policy.Threshold, _ = strconv.Atoi(v)
				li.Policy.Window = interval(res.Entries[0].GetAttributeValue("msDS-LockoutObservationWindow"))
				li.Policy.Known = true
			}
		}
		return nil
	})
	if !li.Policy.Known && li.Policy.Window == 0 {
		if dp, derr := d.domainLockout(ctx); derr == nil {
			li.Policy.Window = dp.Window
		}
	}
	return li, err
}

// Bind kullanıcının parolasını ayrı bir TLS bağlantısında simple bind ile
// doğrular (Samba'nın strong auth varsayılanı TLS üzerinden simple bind'a
// izin verir). Boş parola her zaman reddedilir: LDAP'ta boş parolalı bind
// "kimliksiz bind" olarak başarılı sayılır.
func (d *Dir) Bind(ctx context.Context, dn, password string) error {
	if dn == "" || password == "" {
		return ErrInvalidCredentials
	}
	tc := &tls.Config{ServerName: d.host, RootCAs: d.cfg.RootCAs, MinVersion: tls.VersionTLS12}
	dialer := &net.Dialer{Timeout: d.cfg.Timeout}
	if dl, ok := ctx.Deadline(); ok {
		dialer.Deadline = dl
	}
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
		return &UnavailableError{err}
	}
	defer c.Close()
	c.SetTimeout(d.cfg.Timeout)
	err = c.Bind(dn, password)
	if err == nil {
		return nil
	}
	var le *ldap.Error
	if errors.As(err, &le) && le.ResultCode == ldap.LDAPResultInvalidCredentials {
		return bindError(le.Error())
	}
	return &UnavailableError{err}
}

// bindError AD'nin "data XXX" alt kodunu hataya çevirir.
func bindError(msg string) error {
	switch {
	case strings.Contains(msg, "data 775"):
		return ErrAccountLocked
	case strings.Contains(msg, "data 533"), strings.Contains(msg, "data 701"):
		return ErrAccountDisabled
	case strings.Contains(msg, "data 532"), strings.Contains(msg, "data 773"):
		return ErrPasswordExpired
	case strings.Contains(msg, "data 530"), strings.Contains(msg, "data 531"):
		return ErrAccountRestricted
	}
	return ErrInvalidCredentials
}

// LookupGroup güvenlik grubunu sAMAccountName ile bulur; SID'ini ve dizindeki
// adını döner.
func (d *Dir) LookupGroup(ctx context.Context, name string) (sid, canonical string, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", ErrNotFound
	}
	err = d.do(ctx, func(c *ldap.Conn) error {
		// groupType'ın 0x80000000 biti: güvenlik grubu.
		res, err := c.Search(ldap.NewSearchRequest(d.cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			2, int(d.cfg.Timeout/time.Second), false,
			fmt.Sprintf("(&(objectClass=group)(sAMAccountName=%s)(groupType:1.2.840.113556.1.4.803:=2147483648))", ldap.EscapeFilter(name)),
			[]string{"sAMAccountName", "objectSid"}, nil))
		if err != nil {
			return err
		}
		if len(res.Entries) != 1 {
			return ErrNotFound
		}
		e := res.Entries[0]
		canonical = e.GetAttributeValue("sAMAccountName")
		sid, err = DecodeSID(e.GetRawAttributeValue("objectSid"))
		return err
	})
	return sid, canonical, err
}
