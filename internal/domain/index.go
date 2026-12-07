package domain

import (
	"fmt"
	"hash/maphash"
	"math/bits"
	"slices"
	"strings"
)

// MaxCategories, tek bir Index'te desteklenen kategori sayısıdır.
const MaxCategories = 256

// CategorySet, kategori ID'lerinden oluşan sabit boyutlu bir bit kümesidir.
type CategorySet [MaxCategories / 64]uint64

func (c *CategorySet) Add(id int)      { c[id/64] |= 1 << (id % 64) }
func (c *CategorySet) Has(id int) bool { return c[id/64]&(1<<(id%64)) != 0 }
func (c *CategorySet) Empty() bool     { return *c == CategorySet{} }
func (c *CategorySet) intersect(o *CategorySet) (r CategorySet) {
	for i := range c {
		r[i] = c[i] & o[i]
	}
	return r
}

// first en küçük ID'yi döner; küme boşsa -1.
func (c *CategorySet) first() int {
	for i, w := range c {
		if w != 0 {
			return i*64 + bits.TrailingZeros64(w)
		}
	}
	return -1
}

// Index, domain → kategori eşlemesidir. Milyonlarca domain için kompakttır:
// domain dizesi saklanmaz; her domainin 64 bit özeti (maphash, indekse özel
// rastgele tohum) sıralı bir dizide, aynı kategori kombinasyonunu paylaşan
// domainlerin ortak kombinasyon numarası (uint16) paralel dizide tutulur.
// Domain başına ~10 bayt (map tabanlı yapıda ~70 bayt).
//
// Arama: özetin üst 16 biti bir dizin tablosundan (65.537 × uint32) kovayı
// verir; kova içinde (ortalama n/65.536 eleman) ikili arama yapılır.
//
// İki farklı domainin özetinin çakışma olasılığı ihmal edilebilir: listede
// olmayan bir adın listedeki bir özetle çakışma olasılığı sorgu başına
// n/2^64 (6 milyon domainde ~3·10^-13). Listedeki iki domain çakışırsa
// kategorileri birleşir.
//
// Builder ile oluşturulur, sonra salt okunurdur.
type Index struct {
	names  []string
	ids    map[string]int
	combos []CategorySet
	seed   maphash.Seed
	keys   []uint64 // sıralı, tekrarsız özetler
	combo  []uint16 // keys[i]'nin kategori kombinasyonu
	dir    []uint32 // dir[b]: üst 16 biti >= b olan ilk anahtarın sırası; len 65537
}

const dirBits = 16

// MaxCombos farklı kategori kombinasyonu sayısının üst sınırıdır.
const MaxCombos = 1 << 16

// entry derleme sırasındaki (özet, kategori) çiftidir.
type entry struct {
	h   uint64
	cat uint8
}

// Builder, Index oluşturur. Eşzamanlı kullanım için güvenli değildir.
type Builder struct {
	idx     *Index
	entries []entry
}

// NewBuilder boş bir Index oluşturucusu döner.
func NewBuilder() *Builder {
	return &Builder{idx: &Index{ids: map[string]int{}, seed: maphash.MakeSeed()}}
}

// Category bir kategori adını kaydeder ve ID'sini döner.
func (b *Builder) Category(name string) (int, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return 0, fmt.Errorf("boş kategori adı")
	}
	if id, ok := b.idx.ids[name]; ok {
		return id, nil
	}
	if len(b.idx.names) >= MaxCategories {
		return 0, fmt.Errorf("en fazla %d kategori desteklenir", MaxCategories)
	}
	id := len(b.idx.names)
	b.idx.names = append(b.idx.names, name)
	b.idx.ids[name] = id
	return id, nil
}

// Grow, eklenecek yaklaşık domain sayısı biliniyorsa belleği önceden ayırır.
func (b *Builder) Grow(n int) { b.entries = slices.Grow(b.entries, n) }

// Add normalleştirilmiş bir domaini kategoriye ekler.
func (b *Builder) Add(category int, domain string) {
	b.entries = append(b.entries, entry{maphash.String(b.idx.seed, domain), uint8(category)})
}

// Build Index'i döner. Builder sonrasında kullanılmamalıdır.
func (b *Builder) Build() *Index {
	idx, es := b.idx, b.entries
	b.idx, b.entries = nil, nil
	slices.SortFunc(es, func(x, y entry) int {
		switch {
		case x.h < y.h:
			return -1
		case x.h > y.h:
			return 1
		}
		return int(x.cat) - int(y.cat)
	})
	n := 0
	for i := range es {
		if i == 0 || es[i].h != es[i-1].h {
			n++
		}
	}
	idx.keys = make([]uint64, 0, n)
	idx.combo = make([]uint16, 0, n)
	comboIDs := map[CategorySet]uint16{}
	for i := 0; i < len(es); {
		h := es[i].h
		var cs CategorySet
		for ; i < len(es) && es[i].h == h; i++ {
			cs.Add(int(es[i].cat))
		}
		id, ok := comboIDs[cs]
		if !ok {
			if len(idx.combos) < MaxCombos {
				id = uint16(len(idx.combos))
				idx.combos = append(idx.combos, cs)
				comboIDs[cs] = id
			} else {
				// 2^16 farklı kombinasyon yalnızca çok sayıda kategori ve
				// olağandışı örtüşmeyle olur; domain en küçük ID'li
				// kategorisinin tek başına kombinasyonuna (yoksa ilkine) düşer.
				single := CategorySet{}
				single.Add(cs.first())
				id = comboIDs[single]
			}
		}
		idx.keys = append(idx.keys, h)
		idx.combo = append(idx.combo, id)
	}
	idx.dir = make([]uint32, 1<<dirBits+1)
	j := 0
	for bkt := range 1 << dirBits {
		for j < len(idx.keys) && int(idx.keys[j]>>(64-dirBits)) < bkt {
			j++
		}
		idx.dir[bkt] = uint32(j)
	}
	idx.dir[1<<dirBits] = uint32(len(idx.keys))
	return idx
}

// find özetin kombinasyonunu döner.
func (x *Index) find(s string) (uint16, bool) {
	h := maphash.String(x.seed, s)
	b := h >> (64 - dirBits)
	lo, hi := int(x.dir[b]), int(x.dir[b+1])
	keys := x.keys[lo:hi]
	i, ok := slices.BinarySearch(keys, h)
	if !ok {
		return 0, false
	}
	return x.combo[lo+i], true
}

// MemoryBytes indeksin yaklaşık bellek kullanımını döner (metrik için).
func (x *Index) MemoryBytes() int {
	if x == nil {
		return 0
	}
	return cap(x.keys)*8 + cap(x.combo)*2 + cap(x.dir)*4 + len(x.combos)*len(CategorySet{})*8
}

// Categories kayıtlı kategori adlarını ID sırasıyla döner.
func (x *Index) Categories() []string { return slices.Clone(x.names) }

// Len indeksteki farklı domain sayısını döner.
func (x *Index) Len() int {
	if x == nil {
		return 0
	}
	return len(x.keys)
}

// Set kategori adlarını bir CategorySet'e çevirir. Bilinmeyen adlar döner.
func (x *Index) Set(names []string) (cs CategorySet, unknown []string) {
	for _, n := range names {
		id, ok := x.ids[strings.ToLower(strings.TrimSpace(n))]
		if !ok {
			unknown = append(unknown, n)
			continue
		}
		cs.Add(id)
	}
	return cs, unknown
}

// Match qname'i (veya bir üst domainini) blocked kümesindeki bir kategoride
// arar. En spesifik eşleşen domain kazanır; aynı domain birden fazla engelli
// kategoride ise en küçük ID'li kategori raporlanır.
func (x *Index) Match(qname string, blocked *CategorySet) (matched, category string, ok bool) {
	if x == nil || blocked.Empty() {
		return "", "", false
	}
	walk(qname, func(suf string) bool {
		c, found := x.find(suf)
		if !found {
			return false
		}
		hit := x.combos[c].intersect(blocked)
		if id := hit.first(); id >= 0 {
			matched, category, ok = suf, x.names[id], true
			return true
		}
		return false
	})
	return matched, category, ok
}

// Lookup qname için (engelli olup olmadığına bakmadan) eşleşen tüm
// kategorileri en spesifik domainden başlayarak döner. Simülasyon/arayüz içindir.
func (x *Index) Lookup(qname string) []string {
	var out []string
	seen := CategorySet{}
	walk(qname, func(suf string) bool {
		if c, ok := x.find(suf); ok {
			cs := x.combos[c]
			for id := range x.names {
				if cs.Has(id) && !seen.Has(id) {
					seen.Add(id)
					out = append(out, x.names[id])
				}
			}
		}
		return false
	})
	return out
}

// LookupSet qname ve üst domainlerinin eşleştiği tüm kategorileri (engelli
// olup olmadığına bakmadan) küme olarak döner. Bellek ayırmaz; sorgu logu
// içindir (adlar Names ile, log yazılırken çözülür).
func (x *Index) LookupSet(qname string) (cs CategorySet) {
	if x == nil || len(x.keys) == 0 {
		return cs
	}
	walk(qname, func(suf string) bool {
		if c, ok := x.find(suf); ok {
			for i, w := range x.combos[c] {
				cs[i] |= w
			}
		}
		return false
	})
	return cs
}

// Names kayıtlı kategori adlarını ID sırasıyla döner. Dilim paylaşılır,
// değiştirilmemelidir; Index'in kendisini tutmadığı için (yalnızca adlar)
// kuyruktaki log kayıtlarında saklanabilir.
func (x *Index) Names() []string {
	if x == nil {
		return nil
	}
	return x.names[:len(x.names):len(x.names)]
}

// AppendNames kümedeki kategorilerin adlarını ID sırasıyla dst'ye ekler.
// names, kümenin kurulduğu Index'in Names'idir.
func (c *CategorySet) AppendNames(dst, names []string) []string {
	for i, w := range c {
		for w != 0 {
			id := i*64 + bits.TrailingZeros64(w)
			w &= w - 1
			if id < len(names) {
				dst = append(dst, names[id])
			}
		}
	}
	return dst
}
