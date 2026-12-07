package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/a1is3n/adfilter/internal/db/dbq"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
)

// SourceRadius RADIUS (hotspot) oturumlarının sessions.source değeridir.
const SourceRadius = policy.SourceRadius

// ErrOwnedByKerberos, IP'de süresi dolmamış bir heartbeat (Kerberos) oturumu
// olduğu ya da silinmek istenen oturumun RADIUS'a ait olmadığı için RADIUS
// işleminin yapılmadığını belirtir.
var ErrOwnedByKerberos = errors.New("bu IP'deki oturum Kerberos heartbeat'ine ait")

// RadiusSession RADIUS accounting'den bildirilen oturumdur. Groups "radius:"
// önekli sanal grup adlarıdır.
type RadiusSession struct {
	IP          netip.Addr
	Username    string
	DisplayName string
	Groups      []string
}

// RadiusChange UpsertRadiusSession'ın sonucudur.
type RadiusChange struct {
	// Changed: oturum yeni, kullanıcı veya gruplar değişti (durum sürümü
	// arttı, audit'e yazıldı). false ise yalnızca last_seen tazelendi; çağıran
	// düğümlere toplu touch gönderir.
	Changed bool
	Created bool // IP'de RADIUS oturumu yoktu
	Person  Person
}

// Person bir RADIUS kişisidir. Username tam kullanıcı adıdır (T.C. kimlik
// no); panelde MaskUsername ile gösterilir.
type Person struct {
	ID          int64     `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Groups      []string  `json:"groups"`
	LastSeen    time.Time `json:"last_seen"`
}

// MaskUsername kullanıcı adının son 4 karakteri dışını yıldızlar
// ("12345678901" → "*******8901"); 4 veya daha kısa adın hepsi yıldızlanır.
func MaskUsername(u string) string {
	r := []rune(u)
	keep := 4
	if len(r) <= keep {
		keep = 0
	}
	return strings.Repeat("*", len(r)-keep) + string(r[len(r)-keep:])
}

// radiusAudit oturumun audit gösterimidir: tam kullanıcı adı audit'e
// yazılmaz (maskeli ad ve kişi numarası; tamamı radius_people'da).
func radiusAudit(username, displayName string, groups []policy.Group, person int64) map[string]any {
	names := make([]string, 0, len(groups))
	for _, g := range groups {
		names = append(names, g.Name)
	}
	return map[string]any{"source": SourceRadius, "username": MaskUsername(username), "display_name": displayName,
		"groups": names, "person": person}
}

// UpsertRadiusSession RADIUS oturumunu kaydeder: IP'deki RADIUS kaydını (veya
// süresi dolmuş başka bir kaydı) ezer, kişiyi radius_people'a yazar. IP'de
// süresi dolmamış heartbeat oturumu varsa ErrOwnedByKerberos döner.
// Değişiklik (yeni oturum, kullanıcı veya grup değişimi) durum sürümünü
// artırır ve audit'e yazılır; yalnızca tazeleme yazılmaz.
func (s *Store) UpsertRadiusSession(ctx context.Context, a Actor, rs RadiusSession, now time.Time) (RadiusChange, error) {
	var res RadiusChange
	ip := rs.IP.Unmap()
	groups := make([]policy.Group, 0, len(rs.Groups))
	for _, g := range rs.Groups {
		groups = append(groups, policy.Group{Name: g})
	}
	sess := policy.Session{IP: ip, Username: rs.Username, Groups: groups, LastSeen: now}
	if err := state.ValidateSession(&sess); err != nil {
		return res, invalid("%v", err)
	}
	gj, err := json.Marshal(groups)
	if err != nil {
		return res, err
	}
	names, err := json.Marshal(rs.Groups)
	if err != nil {
		return res, err
	}
	err = s.write(ctx, a, false, func(m *mut) error {
		st, err := loadSettings(ctx, m.q)
		if err != nil {
			return err
		}
		var before any
		cur, err := m.q.GetSessionForUpdate(ctx, ip)
		switch {
		case err == nil:
			if cur.Source != SourceRadius && now.Before(cur.LastSeen.Add(st.SessionTTLDuration())) {
				return ErrOwnedByKerberos
			}
			old, err := sessionToPolicy(cur)
			if err != nil {
				return err
			}
			res.Created = cur.Source != SourceRadius
			res.Changed = res.Created || old.Username != sess.Username || !slices.Equal(old.Groups, sess.Groups)
			if res.Changed {
				if cur.Source == SourceRadius {
					p, _ := m.q.GetRadiusPersonByUsername(ctx, old.Username)
					before = radiusAudit(old.Username, p.DisplayName, old.Groups, p.ID)
				} else {
					before = map[string]any{"source": cur.Source, "username": old.Username, "groups": old.Groups,
						"last_seen": cur.LastSeen}
				}
			}
		case mapPgErr(err) == ErrNotFound:
			res.Created, res.Changed = true, true
		default:
			return err
		}
		id, err := m.q.UpsertRadiusPerson(ctx, dbq.UpsertRadiusPersonParams{Username: rs.Username,
			DisplayName: rs.DisplayName, Groups: names, LastSeen: now})
		if errors.Is(err, pgx.ErrNoRows) { // kişi değişmedi, satır yazılmadı
			err = nil
		}
		if err != nil {
			return err
		}
		p, err := m.q.GetRadiusPersonByUsername(ctx, rs.Username)
		if err != nil {
			return err
		}
		if id != 0 && id != p.ID {
			return errors.New("radius_people: kişi numarası tutarsız")
		}
		res.Person = personFromRow(p)
		if err := m.q.UpsertSession(ctx, dbq.UpsertSessionParams{Ip: ip, Username: sess.Username,
			Groups: gj, Source: SourceRadius, LastSeen: now}); err != nil {
			return err
		}
		if !res.Changed {
			return nil
		}
		action := "update"
		if res.Created {
			action = "create"
		}
		if err := m.audit(action, EntitySession, ip.String(), before,
			radiusAudit(sess.Username, p.DisplayName, groups, p.ID)); err != nil {
			return err
		}
		return m.bump(EntitySession, ip.String())
	})
	if err != nil {
		return RadiusChange{}, err
	}
	return res, nil
}

// DeleteRadiusSession IP'deki RADIUS oturumunu siler. Oturum yoksa
// ErrNotFound, RADIUS'a ait değilse ErrOwnedByKerberos döner.
func (s *Store) DeleteRadiusSession(ctx context.Context, a Actor, ip netip.Addr) (Person, error) {
	ip = ip.Unmap()
	var person Person
	err := s.write(ctx, a, false, func(m *mut) error {
		cur, err := m.q.GetSessionForUpdate(ctx, ip)
		if err != nil {
			return err
		}
		if cur.Source != SourceRadius {
			return ErrOwnedByKerberos
		}
		old, err := sessionToPolicy(cur)
		if err != nil {
			return err
		}
		p, err := m.q.GetRadiusPersonByUsername(ctx, old.Username)
		if err == nil {
			person = personFromRow(p)
		} else if mapPgErr(err) != ErrNotFound {
			return err
		} else {
			person = Person{Username: old.Username}
		}
		if _, err := m.q.DeleteSession(ctx, ip); err != nil {
			return err
		}
		if err := m.audit("delete", EntitySession, ip.String(),
			radiusAudit(old.Username, person.DisplayName, old.Groups, person.ID), nil); err != nil {
			return err
		}
		return m.bump(EntitySession, ip.String())
	})
	return person, err
}

func personFromRow(p dbq.RadiusPerson) Person {
	out := Person{ID: p.ID, Username: p.Username, DisplayName: p.DisplayName, LastSeen: p.LastSeen}
	if json.Unmarshal(p.Groups, &out.Groups) != nil || out.Groups == nil {
		out.Groups = []string{}
	}
	return out
}

// GetPerson bir RADIUS kişisini döner (tam kullanıcı adıyla).
func (s *Store) GetPerson(ctx context.Context, id int64) (Person, error) {
	p, err := s.q.GetRadiusPerson(ctx, id)
	if err != nil {
		return Person{}, mapPgErr(err)
	}
	return personFromRow(p), nil
}

// LookupPeople kullanıcı adlarından RADIUS kişisi olanları döner.
func (s *Store) LookupPeople(ctx context.Context, usernames []string) (map[string]Person, error) {
	if len(usernames) == 0 {
		return nil, nil
	}
	rows, err := s.q.LookupRadiusPeople(ctx, usernames)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Person, len(rows))
	for _, r := range rows {
		out[r.Username] = personFromRow(r)
	}
	return out, nil
}

// PrunePeople before'dan beri görülmeyen RADIUS kişilerini siler.
func (s *Store) PrunePeople(ctx context.Context, before time.Time) (int64, error) {
	return s.q.PruneRadiusPeople(ctx, before)
}

// foldTable migrations/00011'deki adfilter_fold ile aynıdır; ikisi birlikte
// değişmeli.
var foldTable = func() map[rune]rune {
	from, to := []rune("ABCDEFGHIJKLMNOPQRSTUVWXYZİıÖÜŞÇĞÂÎÛ"), []rune("abcdefghijklmnopqrstuvwxyziiöüşçğâîû")
	m := make(map[rune]rune, len(from))
	for i, r := range from {
		m[r] = to[i]
	}
	return m
}()

// FoldName ad aramasının katlamasıdır: Türkçe büyük harfler küçülür, I/İ/ı
// "i" olur (yerel ayardan bağımsız; PG'deki adfilter_fold'un eşi).
func FoldName(s string) string {
	return strings.Map(func(r rune) rune {
		if t, ok := foldTable[r]; ok {
			return t
		}
		return r
	}, s)
}

// PersonQuery RADIUS kişisi aramasıdır: ad parçaları (hepsi geçmeli) ve/veya
// kullanıcı adının son 4 karakteri.
type PersonQuery struct {
	Name  []string
	Last4 string
}

// SearchPeople aramaya uyan kişilerin tam kullanıcı adlarını en son görülen
// önce döner; limit'ten fazlaysa more true olur. Last4 ve kullanıcı adı
// karşılaştırmada katlanır (kullanıcı adı olduğu gibi saklanır).
func (s *Store) SearchPeople(ctx context.Context, q PersonQuery, limit int) (usernames []string, more bool, err error) {
	var names []string
	last4 := FoldName(q.Last4)
	switch {
	case len(q.Name) > 0:
		pats := make([]string, len(q.Name))
		for i, n := range q.Name {
			pats[i] = "%" + likeEscaper.Replace(FoldName(n)) + "%"
		}
		// En uzun parça (karakter sayısıyla) indeksle aranır: trigram indeksi
		// 3 karakterden kısa parçada seçici değildir.
		first := slices.MaxFunc(pats, func(a, b string) int {
			return utf8.RuneCountInString(a) - utf8.RuneCountInString(b)
		})
		names, err = s.q.SearchRadiusPeopleByName(ctx, dbq.SearchRadiusPeopleByNameParams{
			First: first, Patterns: pats, Last4: last4, Lim: int32(limit + 1)})
	case last4 != "":
		names, err = s.q.SearchRadiusPeopleByLast4(ctx, dbq.SearchRadiusPeopleByLast4Params{Last4: last4, Lim: int32(limit + 1)})
	}
	if err != nil {
		return nil, false, err
	}
	if len(names) > limit {
		return names[:limit], true, nil
	}
	return names, false, nil
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
