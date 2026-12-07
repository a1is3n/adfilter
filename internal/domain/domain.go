// Package domain, suffix tabanlı (alt domainler dahil) hızlı domain eşleştirme
// yapılarını içerir. Eşleştirme, sorgu adının her etiket sınırındaki son ekleri
// için bir hash map araması yapar; arama sırasında bellek ayırmaz.
package domain

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// Normalize bir domain adını eşleştirme biçimine getirir: küçük harf, sondaki
// nokta yok. Geçersiz adlar için ok=false döner.
func Normalize(name string) (string, bool) {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return "", false
	}
	lower := true
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			lower = false
			break
		}
	}
	if !lower {
		name = strings.ToLower(name)
	}
	// boş etiket (ör. "a..b", ".a") geçersizdir
	if name[0] == '.' || strings.Contains(name, "..") {
		return "", false
	}
	return name, true
}

// ParseListEntry blocklist dosyalarındaki tek bir satırı domain adına çevirir.
// Desteklenen biçimler: "example.com", "*.example.com", "||example.com^",
// hosts dosyası ("0.0.0.0 example.com"). Yorum ve boş satırlar için ok=false.
func ParseListEntry(line string) (string, bool) {
	if i := strings.IndexAny(line, "#!"); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}
	if f := strings.Fields(line); len(f) > 1 {
		// yalnızca hosts biçimi kabul edilir: "<ip> <domain>"
		if _, err := netip.ParseAddr(f[0]); err != nil || len(f) > 2 {
			return "", false
		}
		line = f[1]
	}
	line = strings.TrimPrefix(line, "||")
	line = strings.TrimSuffix(line, "^")
	line = strings.TrimPrefix(line, "*.")
	line = strings.TrimPrefix(line, ".")
	if strings.ContainsAny(line, "/:*@ ") {
		return "", false
	}
	d, ok := Normalize(line)
	if !ok || d == "localhost" || d == "0.0.0.0" {
		return "", false
	}
	return d, true
}

// ReadList bir liste dosyasını okur ve geçerli her domain için fn'i çağırır.
// Geçersiz satırlar sessizce atlanır; yalnızca okuma hataları döner.
func ReadList(r io.Reader, fn func(domain string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if d, ok := ParseListEntry(sc.Text()); ok {
			fn(d)
		}
	}
	return sc.Err()
}

// walk qname'in kendisi ve her üst domaini için en spesifikten başlayarak fn'i
// çağırır; fn true dönerse durur. qname normalleştirilmiş olmalıdır.
func walk(qname string, fn func(suffix string) bool) {
	for s := qname; ; {
		if fn(s) {
			return
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return
		}
		s = s[i+1:]
	}
}

// Set, suffix eşleşmeli bir domain kümesidir (beyaz/kara liste, muaf domainler).
// Oluşturulduktan sonra salt okunur kullanılmalıdır.
type Set struct {
	m map[string]struct{}
}

// NewSet verilen domainlerden bir küme oluşturur. Geçersiz bir giriş hata döner.
func NewSet(domains ...string) (*Set, error) {
	s := &Set{m: make(map[string]struct{}, len(domains))}
	var errs []error
	for _, d := range domains {
		n, ok := ParseListEntry(d)
		if !ok {
			errs = append(errs, fmt.Errorf("geçersiz domain %q", d))
			continue
		}
		s.m[n] = struct{}{}
	}
	return s, errors.Join(errs...)
}

// Len kümedeki domain sayısını döner.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.m)
}

// Match qname'i veya bir üst domainini içeren en spesifik girişi döner.
func (s *Set) Match(qname string) (matched string, ok bool) {
	if s == nil || len(s.m) == 0 {
		return "", false
	}
	walk(qname, func(suf string) bool {
		_, ok = s.m[suf]
		if ok {
			matched = suf
		}
		return ok
	})
	return matched, ok
}
