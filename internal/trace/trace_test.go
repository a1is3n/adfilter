package trace

import (
	"context"
	"testing"
	"time"
)

func TestTrace(t *testing.T) {
	Add(context.Background(), "x", time.Second) // Trace yoksa etkisiz
	ctx, tr := New(context.Background())
	Add(ctx, "ldap_wait", 2*time.Millisecond)
	Add(context.WithoutCancel(ctx), "lookup", 5*time.Millisecond) // iptalden bağımsız context'te de görünür
	Add(ctx, "ldap_wait", 3*time.Millisecond)
	if got := tr.Get("ldap_wait"); got != 5*time.Millisecond {
		t.Errorf("toplam: %v", got)
	}
	if got := tr.String(); got != "ldap_wait=5ms lookup=5ms" {
		t.Errorf("String: %q", got)
	}
}
