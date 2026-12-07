package api

// RADIUS kişileri panelde ve raporlarda "Ad Soyad (*******1234)" olarak
// görünür: API kullanıcı adını maskeler, ad soyadı ve kişi numarasını ekler.
// Tam kullanıcı adı (T.C. kimlik no) yalnızca logs yetkisiyle GET
// /api/v1/people/{id} ile açılır; her açma audit'e yazılır. Tam kullanıcı
// adıyla log araması ve CSV dışa aktarma tam hâli kullanır.

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/report"
	"github.com/a1is3n/adfilter/internal/store"
)

// EntityPerson RADIUS kişisinin audit varlık adıdır.
const EntityPerson = "radius_person"

// people kullanıcı adlarından RADIUS kişisi olanları döner (boş ve tekrar
// edenler atlanır).
func (s *Server) people(ctx context.Context, names []string) (map[string]store.Person, error) {
	return lookupPeople(ctx, s.Store, names)
}

func lookupPeople(ctx context.Context, st *store.Store, names []string) (map[string]store.Person, error) {
	uniq := make([]string, 0, len(names))
	for _, n := range names {
		if n != "" && !slices.Contains(uniq, n) {
			uniq = append(uniq, n)
		}
	}
	return st.LookupPeople(ctx, uniq)
}

// PeopleNames raporlar için RADIUS kişilerinin gösterimlerini çözer.
func PeopleNames(st *store.Store) report.Names {
	return func(ctx context.Context, usernames []string) (map[string]report.Name, error) {
		ps, err := lookupPeople(ctx, st, usernames)
		if err != nil {
			return nil, err
		}
		out := make(map[string]report.Name, len(ps))
		for u, p := range ps {
			out[u] = report.Name{Shown: store.MaskUsername(u), Display: p.DisplayName, Person: p.ID}
		}
		return out, nil
	}
}

// maskPerson kullanıcı adı bir RADIUS kişisiyse maskeli adı, ad soyadı ve
// kişi numarasını döner; değilse adı aynen döner.
func maskPerson(ps map[string]store.Person, username string) (masked, displayName string, id int64) {
	p, ok := ps[username]
	if !ok {
		return username, "", 0
	}
	return store.MaskUsername(username), p.DisplayName, p.ID
}

// revealPerson GET /api/v1/people/{id}: tam kullanıcı adı (logs yetkisi;
// audit'e yazılır).
func (s *Server) revealPerson(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "geçersiz kişi numarası")
		return
	}
	p, err := s.Store.GetPerson(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.Store.RecordAudit(r.Context(), actorFrom(r.Context()), "reveal", EntityPerson, strconv.FormatInt(id, 10),
		map[string]string{"display_name": p.DisplayName}); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// MaxPeopleMatch log aramasında bir kişi aramasının en çok eşleşeceği kişi
// sayısıdır.
const MaxPeopleMatch = 50

// peopleCacheTTL kişi aramasının sonucunun tekrar kullanıldığı süredir (canlı
// akış her yoklamada yeniden çözmesin). Eşleşme yoksa peopleMissTTL: yeni
// giriş yapan kişi uzun süre görünmez kalmasın.
const (
	peopleCacheTTL = 30 * time.Second
	peopleMissTTL  = 5 * time.Second
)

var (
	// Panel metni: "Ad Soyad (*******4471)"; parantez içi maskeli kullanıcı adı.
	panelRe = regexp.MustCompile(`^(.*?)\s*\(\s*\*+([^()*\s]*)\s*\)$`)
	// Maskeli kullanıcı adı: "*******4471".
	maskedRe = regexp.MustCompile(`^\*+([^*\s]{4})$`)
	last4Re  = regexp.MustCompile(`^\d{4}$`)
	// Tam RADIUS/AD kullanıcı adı gibi görünen: kişi araması yapılmaz.
	usernameRe = regexp.MustCompile(`^(\d+|y\d+)$`)
)

// parsePersonQuery kullanıcı filtresini RADIUS kişi aramasına çevirir. plain:
// girdi aynı zamanda bir kullanıcı adı olabilir ("ahmet"); o zaman kendisi de
// aranır. ok false ise kişi araması yapılmaz (tam T.C., "EXAMPLE\ahmet",
// "ahmet@example.internal").
func parsePersonQuery(s string) (q store.PersonQuery, plain, ok bool) {
	if s == "" || utf8.RuneCountInString(s) > 100 || strings.ContainsAny(s, `\@`) {
		return q, false, false
	}
	if m := panelRe.FindStringSubmatch(s); m != nil {
		switch utf8.RuneCountInString(m[2]) {
		case 0:
		case 4:
			q.Last4 = m[2]
		default:
			return q, false, false
		}
		q.Name = nameParts(m[1])
		return q, false, len(q.Name) > 0 || q.Last4 != ""
	}
	if m := maskedRe.FindStringSubmatch(s); m != nil {
		return store.PersonQuery{Last4: m[1]}, false, true
	}
	if last4Re.MatchString(s) {
		return store.PersonQuery{Last4: s}, true, true
	}
	if usernameRe.MatchString(strings.ToLower(s)) {
		return q, false, false
	}
	q.Name = nameParts(s)
	return q, true, len(q.Name) > 0
}

// MaxNameParts kullanıcı filtresindeki en çok kelime sayısıdır (parseLogQuery
// fazlasını reddeder).
const MaxNameParts = 5

// nameParts adın arama parçalarıdır.
func nameParts(s string) []string { return strings.Fields(s) }

// peopleMatch log aramasındaki kişi çözümüdür. ok false ise kişi araması
// yapılmadı ya da kimse eşleşmedi: kullanıcı filtresi bugünkü gibi
// uygulanır.
type peopleMatch struct {
	ok      bool
	users   []string // ClickHouse'ta aranacak tam kullanıcı adları
	matched int      // eşleşen kişi sayısı
	more    bool     // MaxPeopleMatch aşıldı
}

type peopleHit struct {
	m  peopleMatch
	at time.Time
}

func (h peopleHit) ttl() time.Duration {
	if h.m.ok {
		return peopleCacheTTL
	}
	return peopleMissTTL
}

// matchPeople kullanıcı filtresini (raw) ya da kişi numarasını tam kullanıcı
// adlarına çözer; sonuç kısa süre önbelleklenir. Bilinmeyen kişi numarası
// ErrNotFound döner.
func (s *Server) matchPeople(ctx context.Context, raw string, person int64) (peopleMatch, error) {
	key := "u:" + raw
	if person != 0 {
		key = "p:" + strconv.FormatInt(person, 10)
	}
	now := time.Now()
	s.liveMu.Lock()
	h, ok := s.peopleHits[key]
	s.liveMu.Unlock()
	if ok && now.Sub(h.at) < h.ttl() {
		return h.m, nil
	}

	var m peopleMatch
	if person != 0 {
		p, err := s.Store.GetPerson(ctx, person)
		if err != nil {
			return m, err
		}
		m = peopleMatch{ok: true, users: []string{p.Username}, matched: 1}
	} else if pq, plain, isPerson := parsePersonQuery(raw); isPerson {
		users, more, err := s.Store.SearchPeople(ctx, pq, MaxPeopleMatch)
		if err != nil {
			return m, err
		}
		if len(users) > 0 {
			m = peopleMatch{ok: true, users: users, matched: len(users), more: more}
			// "ahmet": RADIUS kişisi adları yanında AD kullanıcısı ahmet de.
			if u := policy.NormalizeUser(raw); plain && !slices.Contains(users, u) {
				m.users = append(slices.Clip(users), u)
			}
		}
	}

	s.liveMu.Lock()
	if s.peopleHits == nil || len(s.peopleHits) >= 1000 {
		s.peopleHits = map[string]peopleHit{}
	}
	for k, h := range s.peopleHits {
		if now.Sub(h.at) >= h.ttl() {
			delete(s.peopleHits, k)
		}
	}
	s.peopleHits[key] = peopleHit{m, now}
	s.liveMu.Unlock()
	return m, nil
}
