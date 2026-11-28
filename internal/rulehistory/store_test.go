package rulehistory

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryRecordsChangesAfterBaseline(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "h", "rules-history.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(100, 0)
	if n, err := s.Record(ctx, at, "startup", map[string]string{"a": "id: a\n", "b": "id: b\n"}); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if n, err := s.Record(ctx, at.Add(time.Second), "console", map[string]string{"a": "id: a\naction: disabled\n", "c": "id: c\n"}); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	s.Close()
	// The history survives a restart, and an unchanged catalog adds nothing.
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n, err := s.Record(ctx, at.Add(2*time.Second), "startup", map[string]string{"a": "id: a\naction: disabled\n", "c": "id: c\n"}); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	page, err := s.List(ctx, "", 2, 0)
	if err != nil || len(page.Items) != 2 || page.Next == 0 {
		t.Fatal(page, err)
	}
	rest, err := s.List(ctx, "", 2, page.Next)
	if err != nil || len(rest.Items) != 1 || rest.Next != 0 {
		t.Fatal(rest, err)
	}
	a, err := s.List(ctx, "a", 10, 0)
	if err != nil || len(a.Items) != 1 || a.Items[0].Change != "changed" || a.Items[0].Trigger != "console" ||
		a.Items[0].BeforeVersion == "" || a.Items[0].BeforeVersion == a.Items[0].AfterVersion {
		t.Fatalf("%+v %v", a, err)
	}
	b, _ := s.List(ctx, "b", 10, 0)
	if len(b.Items) != 1 || b.Items[0].Change != "removed" || b.Items[0].After != "" {
		t.Fatalf("%+v", b)
	}
}
