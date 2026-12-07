package addir

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"

	"github.com/a1is3n/adfilter/internal/krb"
	"github.com/a1is3n/adfilter/internal/testad"
)

// Bu testler Samba'nın varsayılan "ldap server require strong auth = yes"
// ayarıyla çalışan test DC'sine karşı koşar (test/samba, STRONG_AUTH boş).

func newDir(t *testing.T, ad *testad.AD, url string) *Dir {
	t.Helper()
	kt, _, err := krb.LoadKeytab(ad.Keytab, ad.Realm, ad.SPN(), "svc_adfilter")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := LoadCAFile(ad.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{URL: url, BaseDN: ad.BaseDN, RootCAs: ca, Timeout: 5 * time.Second,
		Krb: krb.NewClient("svc_adfilter", ad.Realm, kt, ad.KrbConfig(t))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

func TestSambaLookup(t *testing.T) {
	ad := testad.Get(t)
	ctx := context.Background()
	for _, url := range []string{"ldaps://" + ad.DCFQDN, "ldap://" + ad.DCFQDN} { // LDAPS ve StartTLS
		t.Run(url, func(t *testing.T) {
			d := newDir(t, ad, url)
			if err := d.Ping(ctx); err != nil {
				t.Fatal(err)
			}
			u, err := d.Lookup(ctx, `EXAMPLE\Ahmet`)
			if err != nil {
				t.Fatal(err)
			}
			domainUsers := ad.SID["ahmet"][:strings.LastIndexByte(ad.SID["ahmet"], '-')] + "-513"
			if u.Username != "ahmet" || u.SID != ad.SID["ahmet"] || u.Disabled || !strings.HasPrefix(u.DN, "CN=ahmet,") {
				t.Fatalf("ahmet: %+v", u)
			}
			if !slices.Contains(u.GroupSIDs, ad.SID["muhasebe"]) || !slices.Contains(u.GroupSIDs, domainUsers) {
				t.Errorf("ahmet grupları (Muhasebe ve birincil grup Domain Users bekleniyor): %v", u.GroupSIDs)
			}
			if slices.Contains(u.GroupSIDs, ad.SID["duyurular"]) {
				t.Error("dağıtım grubu tokenGroups'ta olmamalı")
			}

			// İç içe üyelik: veli -> Yazilim -> Teknik
			v, err := d.Lookup(ctx, "veli")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(v.GroupSIDs, ad.SID["yazilim"]) || !slices.Contains(v.GroupSIDs, ad.SID["teknik"]) ||
				slices.Contains(v.GroupSIDs, ad.SID["muhasebe"]) {
				t.Errorf("veli grupları: %v", v.GroupSIDs)
			}

			names, err := d.ResolveSIDs(ctx, append(slices.Clone(v.GroupSIDs), "S-1-5-21-1-2-3-999999"))
			if err != nil {
				t.Fatal(err)
			}
			if names[ad.SID["teknik"]] != "Teknik" || names[ad.SID["yazilim"]] != "Yazilim" || names[domainUsers] != "Domain Users" {
				t.Errorf("adlar: %v", names)
			}
			if _, ok := names["S-1-5-21-1-2-3-999999"]; ok {
				t.Error("olmayan SID çözülmemeli")
			}

			for _, u := range []string{"yok", "PC01$", "pc01", "*", "ahmet)(sAMAccountName=*"} {
				if _, err := d.Lookup(ctx, u); !errors.Is(err, ErrNotFound) {
					t.Errorf("%q: ErrNotFound bekleniyordu, gelen %v", u, err)
				}
			}
		})
	}
}

// go-ldap'ın kendi GSSAPI istemcisi kanal bağlaması ve imzalama desteklemez;
// Samba'nın varsayılan strong auth ayarı onu her iki portta da reddeder. Bu
// test hem ayarın etkin olduğunu hem de kendi istemcimizin neden gerektiğini
// gösterir.
func TestSambaStrongAuthDefault(t *testing.T) {
	ad := testad.Get(t)
	kt, _, err := krb.LoadKeytab(ad.Keytab, ad.Realm, "svc_adfilter")
	if err != nil {
		t.Fatal(err)
	}
	cl := krb.NewClient("svc_adfilter", ad.Realm, kt, ad.KrbConfig(t))
	if err := cl.Login(); err != nil {
		t.Fatal(err)
	}
	ca, _ := LoadCAFile(ad.CAFile)
	tc := &tls.Config{RootCAs: ca, ServerName: ad.DCFQDN}

	c, err := ldap.DialURL("ldap://"+ad.DCFQDN, ldap.DialWithTLSConfig(tc))
	if err != nil {
		t.Fatal(err)
	}
	err = c.GSSAPIBind(&gssapi.Client{Client: cl}, "ldap/"+ad.DCFQDN, "")
	c.Close()
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultStrongAuthRequired) {
		t.Errorf("389, imzasız GSSAPI: Strong Auth Required bekleniyordu, gelen %v", err)
	}

	c, err = ldap.DialURL("ldaps://"+ad.DCFQDN, ldap.DialWithTLSConfig(tc))
	if err != nil {
		t.Fatal(err)
	}
	err = c.GSSAPIBind(&gssapi.Client{Client: cl}, "ldap/"+ad.DCFQDN, "")
	if err == nil || !strings.Contains(err.Error(), "80090346") {
		t.Errorf("636, kanal bağlamasız GSSAPI: 80090346 (SEC_E_BAD_BINDINGS) bekleniyordu, gelen %v", err)
	}
	c.Close()

	// Yanlış sertifikanın bağlaması da reddedilir: bağlama gerçekten denetleniyor.
	c, err = ldap.DialURL("ldaps://"+ad.DCFQDN, ldap.DialWithTLSConfig(tc))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	other, _ := x509.ParseCertificate(mustSelfSigned(t))
	err = c.GSSAPIBind(&gssClient{cl: cl, bindings: channelBindings(other)}, "ldap/"+ad.DCFQDN, "")
	if err == nil {
		t.Error("yanlış kanal bağlaması kabul edildi")
	}
	// Basit (parolalı) bind düz LDAP'ta zaten reddedilir; LDAPS'te parola
	// kullanmıyoruz.
}

func TestSambaUnavailable(t *testing.T) {
	ad := testad.Get(t)
	ctx := context.Background()

	// Güvenilmeyen CA: TLS kurulamaz.
	d := newDir(t, ad, "ldaps://"+ad.DCFQDN)
	d.cfg.RootCAs = x509.NewCertPool()
	var ue *UnavailableError
	if _, err := d.Lookup(ctx, "ahmet"); !errors.As(err, &ue) || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("güvenilmeyen CA: %v", err)
	}

	// Kapalı port: hata hızlı döner ve RetryAfter boyunca yeniden denenmez.
	d = newDir(t, ad, "ldaps://"+ad.DCFQDN+":1")
	if _, err := d.Lookup(ctx, "ahmet"); !errors.As(err, &ue) {
		t.Fatalf("kapalı port: %v", err)
	}
	start := time.Now()
	if _, err := d.Lookup(ctx, "ahmet"); !errors.As(err, &ue) || time.Since(start) > 50*time.Millisecond {
		t.Errorf("ikinci deneme beklemeden dönmeli: %v %v", err, time.Since(start))
	}
}

func mustSelfSigned(t *testing.T) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "baska"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
