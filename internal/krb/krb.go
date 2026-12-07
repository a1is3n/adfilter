// Package krb, Kerberos yapılandırmasını, keytab yüklemeyi ve HTTP
// SPNEGO ("Negotiate") kimlik doğrulamasını içerir. Kullanıcı kimliği yalnızca
// KDC'nin imzaladığı servis biletinden alınır; istek parametrelerine bakılmaz.
package krb

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/addrtype"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// aesTypes kabul edilen şifreleme türleridir. RC4 ve DES anahtarları keytab
// yüklenirken atılır; bu türlerle şifrelenmiş biletler çözülemez.
var aesTypes = []int32{
	etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96,
	etypeID.AES256_CTS_HMAC_SHA384_192, etypeID.AES128_CTS_HMAC_SHA256_128,
}

const aesNames = "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96 aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128"

// NewConfig yalnızca AES kullanan, DNS'e bakmayan bir Kerberos istemci
// yapılandırması üretir. kdcs "host" veya "host:port" olabilir.
func NewConfig(realm string, kdcs []string) (*config.Config, error) {
	if realm == "" || len(kdcs) == 0 {
		return nil, errors.New("Kerberos realm ve en az bir KDC gerekli")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[libdefaults]\n default_realm = %s\n dns_lookup_kdc = false\n dns_lookup_realm = false\n", realm)
	fmt.Fprintf(&b, " udp_preference_limit = 1\n default_tkt_enctypes = %s\n default_tgs_enctypes = %s\n permitted_enctypes = %s\n",
		aesNames, aesNames, aesNames)
	fmt.Fprintf(&b, "[realms]\n %s = {\n", realm)
	for _, k := range kdcs {
		if !strings.Contains(k, ":") {
			k += ":88"
		}
		fmt.Fprintf(&b, "  kdc = %s\n", k)
	}
	b.WriteString(" }\n")
	return config.NewFromString(b.String())
}

// LoadKeytab keytab'ı okur ve yalnızca AES anahtarlarını bırakır. need'deki
// her principal (ör. "HTTP/filtre.example.internal", "svc_adfilter") için en az bir
// AES anahtarı yoksa hata döner. Atılan zayıf anahtarların açıklaması döner.
func LoadKeytab(path, realm string, need ...string) (*keytab.Keytab, []string, error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() == 0 {
		return nil, nil, fmt.Errorf("keytab %s boş: KURULUM.md 'AD kurulumu' bölümündeki samba-tool adımlarıyla üretin veya heartbeat'i kapatmak için keytab yolunu boş bırakın", path)
	}
	kt, err := keytab.Load(path)
	if err != nil {
		return nil, nil, fmt.Errorf("keytab %s: %w", path, err)
	}
	var dropped []string
	keep := kt.Entries[:0]
	for _, e := range kt.Entries {
		if slices.Contains(aesTypes, e.Key.KeyType) {
			keep = append(keep, e)
			continue
		}
		dropped = append(dropped, fmt.Sprintf("%s (etype %d)", e.Principal.String(), e.Key.KeyType))
	}
	kt.Entries = keep
	for _, p := range need {
		pn, _ := types.ParseSPNString(p)
		found := false
		for _, e := range kt.Entries {
			if e.Principal.Realm == realm && slices.Equal(e.Principal.Components, pn.NameString) {
				found = true
				break
			}
		}
		if !found {
			return nil, dropped, fmt.Errorf("keytab %s: %s@%s için AES anahtarı yok (hesapta AES desteği açık mı?)", path, p, realm)
		}
	}
	return kt, dropped, nil
}

// NewClient keytab'daki servis hesabı için bir Kerberos istemcisi döner (LDAP
// GSSAPI bind için). Oturum ilk kullanımda açılır (AffirmLogin) ve gokrb5
// tarafından süresi dolmadan yenilenir; böylece açılışta KDC'ye ulaşılamaması
// API'nin başlamasını engellemez.
func NewClient(user, realm string, kt *keytab.Keytab, cfg *config.Config) *client.Client {
	return client.NewWithKeytab(user, realm, kt, cfg, client.DisablePAFXFAST(true))
}

// Principal, doğrulanmış bir Kerberos kimliğidir.
type Principal struct {
	User  string // ör. "ahmet" veya "PC01$"
	Realm string // ör. "EXAMPLE.INTERNAL"
}

func (p Principal) String() string { return p.User + "@" + p.Realm }

// Machine, hesabın bir makine hesabı (sonu "$") olup olmadığını döner.
func (p Principal) Machine() bool { return strings.HasSuffix(p.User, "$") }

// ErrNoToken, istekte "Authorization: Negotiate" başlığı olmadığını belirtir.
// Bu bir kimlik doğrulama hatası değildir: curl --negotiate ilk isteği
// başlıksız gönderir ve 401 + "WWW-Authenticate: Negotiate" bekler.
var ErrNoToken = errors.New("Negotiate başlığı yok")

// AuthError başarısız bir Kerberos doğrulamasıdır. Reason metrik ve loglar
// içindir.
type AuthError struct {
	Reason string // malformed | not_kerberos | decrypt | skew | replay | expired | realm | invalid
	Err    error
}

func (e *AuthError) Error() string { return e.Reason + ": " + e.Err.Error() }
func (e *AuthError) Unwrap() error { return e.Err }

// Acceptor gelen SPNEGO token'larını keytab ile doğrular.
type Acceptor struct {
	kt      *keytab.Keytab
	spn     string
	realm   string
	skew    time.Duration
	nowFunc func() time.Time

	// Son şifre çözme hataları (keytab ile AD'deki anahtarın uyuşmaması).
	failMu   sync.Mutex
	decFails []time.Time
}

// DecryptFailures son window içindeki şifre çözme hatası sayısını döner.
// Bu hatalar genellikle keytab'ın eskidiğini (servis hesabının parolası
// değişti, KVNO uyuşmuyor) gösterir.
func (a *Acceptor) DecryptFailures(window time.Duration) int {
	a.failMu.Lock()
	defer a.failMu.Unlock()
	cut := time.Now().Add(-window)
	n := 0
	for _, t := range a.decFails {
		if t.After(cut) {
			n++
		}
	}
	return n
}

func (a *Acceptor) recordDecrypt() {
	a.failMu.Lock()
	defer a.failMu.Unlock()
	a.decFails = append(a.decFails, time.Now())
	if len(a.decFails) > 200 {
		a.decFails = a.decFails[len(a.decFails)-200:]
	}
}

// KVNO keytab'daki SPN anahtarlarının en yüksek sürümünü döner (0 => yok).
func (a *Acceptor) KVNO() int {
	n := 0
	for _, e := range a.kt.Entries {
		if strings.EqualFold(strings.Join(e.Principal.Components, "/"), a.spn) && int(e.KVNO) > n {
			n = int(e.KVNO)
		}
	}
	return n
}

// NewAcceptor bir doğrulayıcı döner. spn "HTTP/filtre.example.internal" biçimindedir;
// yalnızca realm'deki kullanıcılar kabul edilir.
func NewAcceptor(kt *keytab.Keytab, spn, realm string, maxSkew time.Duration) *Acceptor {
	if maxSkew <= 0 {
		maxSkew = 5 * time.Minute
	}
	return &Acceptor{kt: kt, spn: spn, realm: realm, skew: maxSkew}
}

// Authenticate isteğin Negotiate başlığını doğrular.
func (a *Acceptor) Authenticate(r *http.Request, client netip.Addr) (Principal, error) {
	scheme, val, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Negotiate") {
		return Principal{}, ErrNoToken
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(val))
	if err != nil || len(raw) == 0 {
		return Principal{}, &AuthError{"malformed", errors.New("base64 çözülemedi")}
	}
	apreq, err := apReq(raw)
	if err != nil {
		return Principal{}, err
	}
	opts := []func(*service.Settings){service.KeytabPrincipal(a.spn), service.MaxClockSkew(a.skew),
		service.DecodePAC(false)}
	if client.IsValid() {
		opts = append(opts, service.ClientAddress(hostAddress(client)))
	}
	ok, _, err := service.VerifyAPREQ(apreq, service.NewSettings(a.kt, opts...))
	if err != nil || !ok {
		if err == nil {
			err = errors.New("AP-REQ geçersiz")
		}
		reason := classify(err)
		if reason == "decrypt" {
			a.recordDecrypt()
		}
		return Principal{}, &AuthError{reason, err}
	}
	// Kimlik, KDC'nin şifrelediği bilet içeriğinden alınır (authenticator'daki
	// ad VerifyAPREQ'te biletle karşılaştırıldı).
	enc := apreq.Ticket.DecryptedEncPart
	p := Principal{User: strings.Join(enc.CName.NameString, "/"), Realm: enc.CRealm}
	if !strings.EqualFold(p.Realm, a.realm) {
		return Principal{}, &AuthError{"realm", fmt.Errorf("realm %q kabul edilmiyor", p.Realm)}
	}
	if len(enc.CName.NameString) != 1 || p.User == "" {
		return Principal{}, &AuthError{"invalid", fmt.Errorf("beklenmeyen istemci adı %q", p.User)}
	}
	return p, nil
}

// apReq SPNEGO NegTokenInit'ten (veya ham KRB5 token'dan) AP-REQ'i çıkarır.
func apReq(b []byte) (*messages.APReq, error) {
	var k5 spnego.KRB5Token
	var st spnego.SPNEGOToken
	if err := st.Unmarshal(b); err == nil {
		if !st.Init || len(st.NegTokenInit.MechTypes) == 0 {
			return nil, &AuthError{"malformed", errors.New("SPNEGO NegTokenInit bekleniyordu")}
		}
		if !slices.ContainsFunc(st.NegTokenInit.MechTypes, isKRB5) {
			// ör. yalnızca NTLM öneren istemci (Kerberos bileti alamamış)
			return nil, &AuthError{"not_kerberos", errors.New("istemci Kerberos önermedi (NTLM?)")}
		}
		b = st.NegTokenInit.MechTokenBytes
	}
	if err := k5.Unmarshal(b); err != nil {
		return nil, &AuthError{"not_kerberos", fmt.Errorf("Kerberos token'ı çözülemedi: %v", err)}
	}
	if !k5.IsAPReq() {
		return nil, &AuthError{"malformed", errors.New("AP-REQ bekleniyordu")}
	}
	return &k5.APReq, nil
}

func isKRB5(o asn1.ObjectIdentifier) bool {
	return o.Equal(gssapi.OIDKRB5.OID()) || o.Equal(gssapi.OIDMSLegacyKRB5.OID())
}

func hostAddress(ip netip.Addr) types.HostAddress {
	ip = ip.Unmap()
	t := int32(addrtype.IPv4)
	if ip.Is6() {
		t = addrtype.IPv6
	}
	return types.HostAddress{AddrType: t, Address: ip.AsSlice()}
}

func classify(err error) string {
	var ke messages.KRBError
	if errors.As(err, &ke) {
		switch ke.ErrorCode {
		case errorcode.KRB_AP_ERR_SKEW:
			return "skew"
		case errorcode.KRB_AP_ERR_REPEAT:
			return "replay"
		case errorcode.KRB_AP_ERR_TKT_EXPIRED, errorcode.KRB_AP_ERR_TKT_NYV:
			return "expired"
		case errorcode.KRB_AP_ERR_BAD_INTEGRITY:
			return "decrypt"
		}
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "decrypt") || strings.Contains(s, "keytab"):
		return "decrypt"
	case strings.Contains(s, "expired") || strings.Contains(s, "not yet valid"):
		return "expired"
	}
	return "invalid"
}
