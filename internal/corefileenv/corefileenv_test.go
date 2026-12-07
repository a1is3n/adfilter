package corefileenv

import (
	"strings"
	"testing"
)

func TestExpand(t *testing.T) {
	env := map[string]string{"A": "10.0.0.10", "LIST": "1.1.1.1 9.9.9.9", "BLANK": "  "}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	got, err := Expand("forward . {$A} {$B:-} {$BLANK:-}\nx {$LIST}\ny {$C:-varsayılan} {$A:-z}", lookup)
	if err != nil {
		t.Fatal(err)
	}
	want := "forward . 10.0.0.10  \nx 1.1.1.1 9.9.9.9\ny varsayılan 10.0.0.10"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	_, err = Expand("{$YOK} {$YOK} {$BLANK} {$A}", lookup)
	if err == nil || !strings.Contains(err.Error(), "YOK") || !strings.Contains(err.Error(), "BLANK") ||
		strings.Count(err.Error(), "YOK") != 1 {
		t.Fatalf("zorunlu değişken hataları: %v", err)
	}
	got, err = Expand("# {$X} yorum\nforward . {$A} # {$ZORUNLU_AMA_YORUMDA}\nx \"#{$A}\"", lookup)
	if err != nil || got != "# {$X} yorum\nforward . 10.0.0.10 # {$ZORUNLU_AMA_YORUMDA}\nx \"#10.0.0.10\"" {
		t.Fatalf("yorumlar genişletilmemeli: %q %v", got, err)
	}
	if got, _ := Expand("{$not valid} {not}", lookup); got != "{$not valid} {not}" {
		t.Fatalf("referans olmayan metin değişmemeli: %q", got)
	}
}
