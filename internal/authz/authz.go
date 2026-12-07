// Package authz, yönetim API'sinin yetki modelidir. Yetkiler yönetici
// token'larından (yapılandırma) veya web oturumunda kullanıcının AD
// gruplarından (ayarlardaki rol eşlemesi) gelir. Bir kullanıcı birden fazla
// rol grubundaysa yetkiler birleşir.
package authz

import (
	"slices"
	"strings"
)

// Perm bir yetkidir.
type Perm string

const (
	// View salt okunur: genel bakış, kurallar, politikalar, kategoriler,
	// oturumlar, simülasyon. Ham sorgu logları dahil değildir.
	View Perm = "view"
	// Manage tam yönetim (View'ı kapsar); ham loglar dahil değildir.
	Manage Perm = "manage"
	// Logs ham sorgu logları (KVKK); ayrıca verilmelidir.
	Logs Perm = "logs"
)

// Valid yetkinin tanınıp tanınmadığını döner.
func (p Perm) Valid() bool { return p == View || p == Manage || p == Logs }

// Set bir yetki kümesidir.
type Set map[Perm]bool

// NewSet yetkilerden küme oluşturur.
func NewSet(ps ...Perm) Set {
	s := Set{}
	for _, p := range ps {
		s[p] = true
	}
	return s
}

// Has p yetkisinin olup olmadığını döner; Manage View'ı kapsar.
func (s Set) Has(p Perm) bool {
	if s[p] {
		return true
	}
	return p == View && s[Manage]
}

// Empty kümede hiç yetki yoksa true döner.
func (s Set) Empty() bool { return len(s) == 0 }

// List yetkileri sıralı döner (JSON ve veritabanı için).
func (s Set) List() []string {
	out := make([]string, 0, len(s))
	for p, ok := range s {
		if ok {
			out = append(out, string(p))
		}
	}
	slices.Sort(out)
	return out
}

// Parse dize listesinden küme oluşturur; bilinmeyen yetkiler atlanır.
func Parse(ss []string) Set {
	s := Set{}
	for _, v := range ss {
		if p := Perm(strings.TrimSpace(v)); p.Valid() {
			s[p] = true
		}
	}
	return s
}

// Kind kimliğin türüdür.
type Kind string

const (
	KindToken Kind = "token" // yapılandırmadaki yönetici token'ı
	KindUser  Kind = "user"  // web oturumu (AD kullanıcısı)
)

// Principal doğrulanmış istek sahibidir.
type Principal struct {
	Name       string // token adı veya kullanıcı adı (audit aktörü)
	Kind       Kind
	Perms      Set
	RemoteAddr string
	// Web oturumu için: CSRF token'ı ve oturum kimliğinin özeti.
	CSRF      string
	SessionID []byte
}

// RoleGroup bir rol grubudur. Eşleştirme SID ile yapılır; ad yalnızca
// gösterim içindir.
type RoleGroup struct {
	SID  string `json:"sid"`
	Name string `json:"name"`
}

// Roles AD gruplarının web arayüzü yetkilerine eşlemesidir.
type Roles struct {
	Admins     []RoleGroup `json:"admins"`      // Manage
	Viewers    []RoleGroup `json:"viewers"`     // View
	LogViewers []RoleGroup `json:"log_viewers"` // Logs
}

// Empty hiç rol grubu tanımlı değilse true döner.
func (r Roles) Empty() bool { return len(r.Admins)+len(r.Viewers)+len(r.LogViewers) == 0 }

// Groups tüm rol gruplarını rolleriyle döner.
func (r Roles) Groups() map[Perm][]RoleGroup {
	return map[Perm][]RoleGroup{Manage: r.Admins, View: r.Viewers, Logs: r.LogViewers}
}

// PermsFor kullanıcının grup SID'lerinden yetkilerini hesaplar.
func (r Roles) PermsFor(groupSIDs []string) Set {
	s := Set{}
	for perm, groups := range r.Groups() {
		for _, g := range groups {
			if g.SID != "" && slices.Contains(groupSIDs, g.SID) {
				s[perm] = true
			}
		}
	}
	return s
}
