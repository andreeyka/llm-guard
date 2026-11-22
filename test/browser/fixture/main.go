//go:build browserfixture

// This host-only Playwright fixture opens a disposable, synthetic SQLite journal.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"llm-guard/internal/inspector"
	"llm-guard/internal/journal"
)

func run() error {
	dir, err := os.MkdirTemp("", "llm-guard-browser-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	now := time.Now()
	dbDir := filepath.Join(dir, "db")
	db, err := journal.Open(dbDir, time.Hour, time.Now)
	if err != nil {
		return err
	}
	defer db.Close()
	const original = `{"first":"ёж ada@lab.test","second":"🙂 ada@lab.test повтор ada@lab.test <img src=x>","third":"leo@other.test"}`
	masked := strings.NewReplacer("ada@lab.test", "ALIAS@DOMAIN", "leo@other.test", "PEER@OTHER").Replace(original)
	old := journal.Record{ID: "synthetic", Endpoint: "synthetic.test", Format: "openai-responses", Method: "POST", Path: "/v1/responses", Status: "masked", Revision: "v1", Started: now, Finished: now, Partial: true, OriginalRequest: journal.Body{Text: original, Available: true}, SentRequest: journal.Body{Text: masked, Available: true}, RuleYAML: map[string]string{"email": "id: email\n# synthetic-before-reload"}}
	for _, entry := range []struct {
		id, path   string
		start, out int
	}{
		{"first", "/first", strings.Index(original, "ada@lab.test"), strings.Index(masked, "ALIAS@DOMAIN")},
		{"repeat", "/second", strings.Index(original, "🙂 ") + len("🙂 "), strings.Index(masked, "🙂 ") + len("🙂 ")},
		{"second", "/second", strings.LastIndex(original, "ada@lab.test"), strings.LastIndex(masked, "ALIAS@DOMAIN")},
	} {
		old.Hits = append(old.Hits, journal.Hit{ID: entry.id, FlowID: old.ID, Path: entry.path, RuleID: "email", Revision: "v1", Direction: "request", Type: "email", Original: "ada@lab.test", Replacement: "ALIAS@DOMAIN", Start: entry.start, End: entry.start + len("ada@lab.test"), OutputStart: entry.out, OutputEnd: entry.out + len("ALIAS@DOMAIN")})
	}
	if err := db.Put(context.Background(), old); err != nil {
		return err
	}
	current := journal.Record{ID: "current", Status: "blocked", Reason: "unsupported_operation", Revision: "v2", Finished: now.Add(time.Second), Started: now, RuleYAML: map[string]string{"email": "id: email\n# synthetic-after-reload"}}
	if err := db.Put(context.Background(), current); err != nil {
		return err
	}
	expired := journal.Record{ID: "expired", Finished: now.Add(-2 * time.Hour), Started: now.Add(-2 * time.Hour)}
	if err := db.Put(context.Background(), expired); err != nil {
		return err
	}
	safe := old
	safe.ID = "masked"
	safe.Partial = false
	hit := old.Hits[0]
	hit.FlowID, hit.ID, hit.RuleID = safe.ID, "masked-hit", "private-email"
	safe.Hits = []journal.Hit{hit}
	writer := journal.NewWriter(db, false)
	if !writer.TryRecord(safe) {
		return fmt.Errorf("fixture queue full")
	}
	if err := writer.Close(); err != nil {
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	reopened, err := journal.Open(dbDir, time.Hour, time.Now)
	if err != nil {
		return err
	}
	defer reopened.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := http.Server{Addr: "127.0.0.1:19081", Handler: inspector.NewHandler(reopened, func() uint64 { return 3 })}
	go func() { <-ctx.Done(); srv.Close() }()
	err = srv.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
