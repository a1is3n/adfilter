package domain

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// TestIndexMemory büyük bir indeksin bellek kullanımını ve arama süresini
// ölçer. Yalnızca ADFILTER_MEMTEST=<domain sayısı> verilirse çalışır:
//
//	make memtest   (varsayılan 6.000.000 domain)
func TestIndexMemory(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("ADFILTER_MEMTEST"))
	if n <= 0 {
		t.Skip("ADFILTER_MEMTEST tanımlı değil")
	}
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	base := heap()
	start := time.Now()
	b := NewBuilder()
	ids := make([]int, 8)
	for i := range ids {
		ids[i], _ = b.Category(fmt.Sprint("kategori", i))
	}
	for i := range n {
		// Gerçekçi uzunluk: ortalama ~20 karakter.
		d := fmt.Sprintf("h%x.ornek%d.com", i*2654435761, i%5000)
		b.Add(ids[i%len(ids)], d)
		if i%7 == 0 { // bazı domainler iki kategoride
			b.Add(ids[(i+3)%len(ids)], d)
		}
	}
	x := b.Build()
	build := time.Since(start)
	used := heap() - base
	cs, _ := x.Set([]string{"kategori0", "kategori5"})
	hits := 0
	start = time.Now()
	const q = 1_000_000
	for i := range q {
		if _, _, ok := x.Match(fmt.Sprintf("www.h%x.ornek%d.com", i*2654435761, i%5000), &cs); ok {
			hits++
		}
	}
	per := time.Since(start) / q
	t.Logf("%d domain: %.1f MB (%.1f bayt/domain), derleme %s, eşleşme başına %s (fmt dahil), isabet %d",
		x.Len(), float64(used)/1e6, float64(used)/float64(x.Len()), build.Round(time.Millisecond), per, hits)
	runtime.KeepAlive(x)
}
