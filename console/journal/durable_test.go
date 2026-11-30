package journal

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// The audit path returns only after the record is visible in the store.
func TestRecordDurableIsVisibleOnReturn(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "j"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SetDurable(); err != nil {
		t.Fatal(err)
	}
	w := NewWriter(s, false, false)
	sink := NewSink(w)
	ev := engine.Event{Kind: "request", At: time.Now(), Correlation: engine.Correlation{ExchangeID: "x1"}}
	if err := sink.EmitDurable(WithOriginals(context.Background()), ev); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Flow(WithOriginals(context.Background()), "x1"); err != nil {
		t.Fatalf("record not stored on return: %v", err)
	}
	w.Close()
	if err := sink.EmitDurable(WithOriginals(context.Background()), ev); err == nil {
		t.Fatal("closed writer accepted an audit record")
	}
	ctx, cancel := context.WithCancel(WithOriginals(context.Background()))
	cancel()
	w2 := NewWriter(s, false, false)
	defer w2.Close()
	if err := NewSink(w2).EmitDurable(ctx, engine.Event{Correlation: engine.Correlation{ExchangeID: "x2"}, At: time.Now()}); err == nil {
		t.Fatal("expired deadline accepted")
	}
}
