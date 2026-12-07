// Package corefileenv, Corefile'daki ortam değişkenlerini CoreDNS'ten önce
// genişletir. CoreDNS {$VAR}'ı tek bir token olarak koyar; boş değer boş token
// olur (ör. "forward . 10.0.0.1 {$YOK}" hata verir) ve tanımsız değişken
// sessizce boş kalır. Bu paket metin düzeyinde genişletir:
//
//	{$X}             zorunlu; tanımsız veya boşsa hata
//	{$X:-}           opsiyonel; boşsa hiçbir şey yazılmaz (token kalkar)
//	{$X:-varsayılan} tanımsız veya boşsa varsayılan
//
// Değerdeki boşluklar birden fazla token üretir. Yorumlar (# ile başlayan,
// tırnak içinde olmayan kısım) genişletilmez.
package corefileenv

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var ref = regexp.MustCompile(`\{\$([A-Za-z_][A-Za-z0-9_]*)(:-([^}]*))?\}`)

// Expand metindeki referansları lookup ile genişletir.
func Expand(text string, lookup func(string) (string, bool)) (string, error) {
	var errs []error
	seen := map[string]bool{}
	expand := func(code string) string {
		return ref.ReplaceAllStringFunc(code, func(m string) string {
			g := ref.FindStringSubmatch(m)
			name, hasDefault, def := g[1], g[2] != "", g[3]
			v, ok := lookup(name)
			v = strings.TrimSpace(v)
			if ok && v != "" {
				return v
			}
			if hasDefault {
				return def
			}
			if !seen[name] {
				seen[name] = true
				errs = append(errs, fmt.Errorf("ortam değişkeni %s tanımlanmalı", name))
			}
			return m
		})
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		c := commentStart(line)
		lines[i] = expand(line[:c]) + line[c:]
	}
	return strings.Join(lines, "\n"), errors.Join(errs...)
}

// commentStart satırdaki yorumun başladığı indeksi (yoksa satır uzunluğunu) döner.
func commentStart(line string) int {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case '#':
			if !quoted {
				return i
			}
		}
	}
	return len(line)
}
