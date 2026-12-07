package domain

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// refIndex map tabanlı basit referans uygulamadır.
type refIndex struct {
	names []string
	m     map[string]CategorySet
}

func (r *refIndex) match(qname string, blocked *CategorySet) (string, string, bool) {
	var matched, cat string
	var ok bool
	walk(qname, func(suf string) bool {
		cs, found := r.m[suf]
		if !found {
			return false
		}
		hit := cs.intersect(blocked)
		if id := hit.first(); id >= 0 {
			matched, cat, ok = suf, r.names[id], true
			return true
		}
		return false
	})
	return matched, cat, ok
}

// Kompakt indeks, rastgele kategoriler, iç içe domainler ve çok kategorili
// domainlerle referans uygulamayla aynı sonuçları vermeli.
func TestIndexMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	b := NewBuilder()
	ref := &refIndex{m: map[string]CategorySet{}}
	const cats = 40
	for i := range cats {
		name := fmt.Sprint("k", i)
		id, _ := b.Category(name)
		ref.names = append(ref.names, name)
		if id != i {
			t.Fatal(id)
		}
	}
	var domains []string
	for i := range 200_000 {
		d := fmt.Sprintf("d%d.z%d.example", i, rng.IntN(300))
		if rng.IntN(5) == 0 {
			d = fmt.Sprintf("z%d.example", rng.IntN(300)) // üst domain (iç içe eşleşme)
		}
		domains = append(domains, d)
		for range 1 + rng.IntN(2) {
			c := rng.IntN(cats)
			b.Add(c, d)
			cs := ref.m[d]
			cs.Add(c)
			ref.m[d] = cs
		}
	}
	x := b.Build()
	if x.Len() != len(ref.m) {
		t.Fatalf("Len %d, referans %d", x.Len(), len(ref.m))
	}
	for q := range 100_000 {
		var blocked CategorySet
		for range 1 + rng.IntN(6) {
			blocked.Add(rng.IntN(cats))
		}
		var name string
		switch rng.IntN(3) {
		case 0:
			name = domains[rng.IntN(len(domains))]
		case 1:
			name = "www.a." + domains[rng.IntN(len(domains))]
		default:
			name = fmt.Sprintf("yok%d.z%d.example", q, rng.IntN(300))
		}
		m1, c1, ok1 := x.Match(name, &blocked)
		m2, c2, ok2 := ref.match(name, &blocked)
		if m1 != m2 || c1 != c2 || ok1 != ok2 {
			t.Fatalf("%s: (%s %s %v) != referans (%s %s %v)", name, m1, c1, ok1, m2, c2, ok2)
		}
		got := x.Lookup(name)
		var want []string
		walk(name, func(suf string) bool {
			if cs, ok := ref.m[suf]; ok {
				for id := range cats {
					if cs.Has(id) && !slices.Contains(want, ref.names[id]) {
						want = append(want, ref.names[id])
					}
				}
			}
			return false
		})
		if !slices.Equal(got, want) {
			t.Fatalf("Lookup %s: %v != %v", name, got, want)
		}
		// LookupSet aynı kümeyi ID sırasıyla verir.
		cs := x.LookupSet(name)
		set := cs.AppendNames(nil, x.Names())
		slices.SortFunc(want, func(a, b string) int { return x.ids[a] - x.ids[b] })
		if !slices.Equal(set, want) {
			t.Fatalf("LookupSet %s: %v != %v", name, set, want)
		}
	}
	if x.MemoryBytes() > len(ref.m)*12+(1<<20) {
		t.Errorf("bellek %d bayt, %d domain", x.MemoryBytes(), len(ref.m))
	}
}

func TestIndexEmpty(t *testing.T) {
	x := NewBuilder().Build()
	var all CategorySet
	all.Add(0)
	if _, _, ok := x.Match("a.b", &all); ok || x.Len() != 0 || x.Lookup("a.b") != nil || x.LookupSet("a.b") != (CategorySet{}) {
		t.Error("boş indeks")
	}
	var nilIdx *Index
	cs := nilIdx.LookupSet("a")
	if _, _, ok := nilIdx.Match("a", &all); ok || nilIdx.Len() != 0 || !cs.Empty() || nilIdx.Names() != nil {
		t.Error("nil indeks")
	}
}
