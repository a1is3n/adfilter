// Package secretbox, veritabanında saklanan sırları (SMTP parolası) ayrı bir
// anahtar dosyasıyla AES-256-GCM ile şifreler. Anahtar veritabanına ve
// yedeklere girmez; kaybolursa şifreli değerler çözülemez (yeniden girilir).
//
// Biçim: "v1:<anahtar kimliği, 8 hex>:<base64(nonce || şifreli metin)>". Anahtar
// kimliği yanlış anahtarla açma denemesini anlaşılır bir hatayla bildirmek
// içindir.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Box bir şifreleme anahtarıdır.
type Box struct {
	aead cipher.AEAD
	kid  string
}

// ErrWrongKey değerin başka bir anahtarla şifrelendiğini belirtir.
var ErrWrongKey = errors.New("değer başka bir anahtarla şifrelenmiş (anahtar dosyası değişmiş olabilir)")

// New 32 baytlık anahtardan Box oluşturur.
func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("anahtar 32 bayt olmalı (%d)", len(key))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte("adfilter-kid:"), key...))
	return &Box{aead: aead, kid: hex.EncodeToString(sum[:4])}, nil
}

// LoadFile anahtar dosyasını okur: 32 baytın base64 kodlaması (ör.
// `head -c 32 /dev/urandom | base64`).
func LoadFile(path string) (*Box, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: base64 çözülemedi", path)
	}
	box, err := New(key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return box, nil
}

// KeyID anahtarın kimliğidir (sır değildir).
func (b *Box) KeyID() string { return b.kid }

// Seal düz metni şifreler.
func (b *Box) Seal(plain string) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := b.aead.Seal(nonce, nonce, []byte(plain), []byte(b.kid))
	return "v1:" + b.kid + ":" + base64.StdEncoding.EncodeToString(ct), nil
}

// Open Seal'ın çıktısını çözer.
func (b *Box) Open(s string) (string, error) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 || parts[0] != "v1" {
		return "", errors.New("şifreli değer biçimi tanınmadı")
	}
	if parts[1] != b.kid {
		return "", ErrWrongKey
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(raw) < b.aead.NonceSize() {
		return "", errors.New("şifreli değer bozuk")
	}
	ns := b.aead.NonceSize()
	pt, err := b.aead.Open(nil, raw[:ns], raw[ns:], []byte(b.kid))
	if err != nil {
		return "", errors.New("şifreli değer doğrulanamadı (bozuk)")
	}
	return string(pt), nil
}
