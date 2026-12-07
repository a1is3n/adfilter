package apiserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// loadTLS sertifikayı yükler. Dosyalar yoksa ve DevSelfSigned açıksa
// data_dir/tls altında bir yıllık self-signed sertifika üretir (veya süresi
// dolmak üzereyse yeniler). Üretilen cert.pem, düğümlerin ca_file'ı olarak
// kullanılabilir.
func loadTLS(c *Config) (*tls.Config, string, *certReloader, error) {
	cert, key := c.TLS.CertFile, c.TLS.KeyFile
	if cert == "" {
		dir := filepath.Join(c.DataDir, "tls")
		cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
		if needSelfSigned(cert) {
			if err := writeSelfSigned(dir, cert, key, c.TLS.Hosts); err != nil {
				return nil, "", nil, err
			}
		}
	}
	r := &certReloader{certFile: cert, keyFile: key}
	if err := r.load(); err != nil {
		return nil, "", nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: r.get}, cert, r, nil
}

// certReloader sertifika dosyası değişince (yenileme) yeni sertifikayı
// yeniden başlatma gerektirmeden kullanır; dosya en fazla 30 sn'de bir
// denetlenir. Yeni dosya bozuksa eskisiyle devam edilir.
type certReloader struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	mtime   time.Time
	checked time.Time
}

func (r *certReloader) load() error {
	st, err := os.Stat(r.certFile)
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	r.cert, r.mtime = &pair, st.ModTime()
	return nil
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.checked) > 30*time.Second {
		r.checked = time.Now()
		if st, err := os.Stat(r.certFile); err == nil && !st.ModTime().Equal(r.mtime) {
			r.load() // hata: eski sertifika kalır
		}
	}
	return r.cert, nil
}

// Leaf kullanılan sertifikayı döner (sistem durumu ve uyarılar için).
func (r *certReloader) Leaf() *x509.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cert.Leaf
}

func needSelfSigned(certFile string) bool {
	b, err := os.ReadFile(certFile)
	if err != nil {
		return true
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return true
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	return err != nil || time.Until(c.NotAfter) < 30*24*time.Hour
}

// WriteDevCert dir altına geliştirme amaçlı self-signed cert.pem/key.pem yazar.
// Sertifika kendi kendini imzaladığından düğümlerde ca_file olarak da kullanılır.
func WriteDevCert(dir string, hosts []string) error {
	return writeSelfSigned(dir, filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), hosts)
}

func writeSelfSigned(dir, certFile, keyFile string, hosts []string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "adfilter-api (geliştirme)"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true, BasicConstraintsValid: true,
	}
	for _, h := range append([]string{"localhost", "127.0.0.1", "::1"}, hosts...) {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if h != "" {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return errors.Join(err, os.Remove(keyFile))
	}
	return nil
}
