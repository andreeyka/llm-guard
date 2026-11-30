package inspector

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
)

type revealKeys struct {
	unavailable bool
	reads       int
}

func (k *revealKeys) Current(ctx context.Context) (journal.Key, error) { return k.Lookup(ctx, "1") }
func (k *revealKeys) Lookup(context.Context, string) (journal.Key, error) {
	k.reads++
	if k.unavailable {
		return journal.Key{}, journal.ErrKeyUnavailable
	}
	return journal.Key{ID: "1", Bytes: bytes.Repeat([]byte{1}, 32)}, nil
}
func TestJournalDecryptOnlyAfterRevealAuthorization(t *testing.T) {
	keys := &revealKeys{}
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now, keys)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	err = store.Put(context.Background(), journal.Record{ID: "f", OriginalRequest: journal.Body{Available: true, Text: "reveal-canary"}, Hits: []journal.Hit{{ID: "h", RuleID: "r", Original: "reveal-canary"}}})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewServices(instance, "proxy", store, nil)
	keys.unavailable = true
	before := keys.reads
	req := console.FlowRequest{Meta: meta, Flow: "f"}
	if _, err = svc.Flow(as(t, console.ScopeRead), req); err != nil {
		t.Fatal(err)
	}
	req.Reveal = true
	if _, err = svc.Flow(as(t, console.ScopeRead), req); !errors.Is(err, console.ErrForbidden) {
		t.Fatal(err)
	}
	if keys.reads != before {
		t.Fatal("read or denied reveal consulted encryption keys")
	}
	if _, err = svc.Flow(as(t, console.ScopeRead, console.ScopeReveal), req); !errors.Is(err, console.ErrUnavailable) || !strings.Contains(err.Error(), "encryption key unavailable") {
		t.Fatal(err)
	}
	keys.unavailable = false
	out, err := svc.Body(as(t, console.ScopeRead, console.ScopeReveal), console.BodyRequest{FlowRequest: req, Kind: console.OriginalRequest})
	if err != nil || out.Body.Text != "reveal-canary" {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestJournalMaintenanceInHealthStatus(t *testing.T) {
	keys := &revealKeys{}
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now, keys)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	keys.unavailable = true
	if err = store.Rewrap(context.Background()); err == nil {
		t.Fatal("maintenance error missing")
	}
	svc := NewServices(instance, "proxy", store, func() Status { return Status{JournalMaintenanceError: store.MaintenanceError()} })
	health, err := svc.Status(as(t, console.ScopeRead), console.Request{Meta: meta})
	if err != nil || health.Healthy || len(health.Problems) != 1 || health.Problems[0].Code != "journal_maintenance_error" {
		t.Fatalf("%+v %v", health, err)
	}
}

func (k *revealKeys) FingerprintKey(context.Context) ([]byte, error) {
	return bytes.Repeat([]byte{93}, 32), nil
}
