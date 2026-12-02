package journal

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

func TestSinkRecordsEngineEventWithHostFields(t *testing.T) {
	ctx := WithOriginals(context.Background())
	store, err := Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := NewWriter(store, true, true)
	sink := NewSink(w)
	fp, err := w.Fingerprinter().Fingerprint(ctx, engine.FingerprintRequest{Original: "ada@lab.test"})
	if err != nil || fp.KeyID != FingerprintKeyID || fp.Value != store.Fingerprint("ada@lab.test") {
		t.Fatalf("fingerprint %+v %v", fp, err)
	}
	processing := 3 * time.Millisecond
	at := time.Unix(1_800_000_000, 0).UTC()
	ev := engine.Event{
		Correlation: engine.Correlation{ExchangeID: "flow-1"}, Revision: "rev-1", Mode: engine.MaskMode, At: at,
		Coverage: engine.Coverage{Complete: true, FieldsVisited: 1}, Timing: engine.Timing{Processing: &processing},
		RequestFindings: 1, ObservedFindings: 1,
		Shadowed: []engine.Shadowed{{Rule: "email", By: "url", Count: 2}},
		Findings: []engine.Finding{
			{ID: "h1", Direction: "request", RuleID: "email", Revision: "rev-1", EntityType: "EMAIL", Original: "ada@lab.test", Replacement: "<EMAIL_1>",
				Source: &engine.Span{Start: 10, End: 22}, Output: &engine.Span{Start: 10, End: 19}, Decoded: &engine.Span{Start: 1, End: 13},
				Fingerprint: fp.Value, FingerprintKeyID: fp.KeyID, FingerprintKnown: true},
			{ID: "h2", Direction: "request", RuleID: "name", Observed: true, CoveredBy: "email", Source: &engine.Span{Start: 10, End: 13}},
		},
		Capture: &engine.Capture{
			OriginalRequest:  engine.CapturedBody{Body: []byte(`{"input":"ada@lab.test"}`), Available: true, TotalBytes: 24, TotalBytesKnown: true},
			ProtectedRequest: engine.CapturedBody{Body: []byte(`{"input":"<EMAIL_1>"}`), Available: true},
		},
	}
	x := &Exchange{Started: at.Add(-time.Second), Method: "POST", Path: "/v1/responses", Endpoint: "openai", Format: "openai-responses", Status: "masked", MaskStyle: "classic",
		RuleSources: map[string]string{"email": "id: email"}}
	if err := sink.Emit(WithExchange(ctx, x), ev); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rec, err := store.Flow(ctx, "flow-1")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Method != "POST" || rec.Path != "/v1/responses" || rec.Status != "masked" || rec.Format != "openai-responses" || rec.Revision != "rev-1" || rec.MaskStyle != "classic" {
		t.Fatalf("host fields %+v", rec)
	}
	if rec.RequestBodyBytes == nil || *rec.RequestBodyBytes != 24 || rec.RequestProcessingNS == nil || *rec.RequestProcessingNS != processing.Nanoseconds() {
		t.Fatalf("metrics %+v", rec)
	}
	if rec.RequestFindings == nil || *rec.RequestFindings != 1 || rec.ObservedFindings == nil || *rec.ObservedFindings != 1 {
		t.Fatalf("counts %+v", rec)
	}
	if len(rec.Shadowed) != 1 || rec.Shadowed[0].Count != 2 || !rec.SentRequest.Available || !strings.Contains(rec.OriginalRequest.Text, "ada@") {
		t.Fatalf("captures %+v", rec)
	}
	if len(rec.Hits) != 2 {
		t.Fatalf("hits %+v", rec.Hits)
	}
	h, o := rec.Hits[0], rec.Hits[1]
	if h.Start != 10 || h.OutputEnd != 19 || h.DecodedEnd != 13 || h.Value != fp.Value || h.Original != "ada@lab.test" || h.Type != "EMAIL" {
		t.Fatalf("hit %+v", h)
	}
	if !o.Observed || o.CoveredBy != "email" || o.OutputStart != 0 || o.OutputEnd != 0 {
		t.Fatalf("observed %+v", o)
	}
	if v, err := store.RuleVersion(ctx, "email", "rev-1"); err != nil || v != "id: email" {
		t.Fatalf("rule source %q %v", v, err)
	}
}

func TestSinkUnscannedEventHasNoCounts(t *testing.T) {
	r := Translate(engine.Event{Correlation: engine.Correlation{ExchangeID: "x"}, Reason: "unsupported"}, &Exchange{Status: "blocked"})
	if r.RequestFindings != nil || r.ObservedFindings != nil || r.RequestBodyBytes != nil || r.RequestProcessingNS != nil {
		t.Fatalf("unknown metrics reported as zero: %+v", r)
	}
	// Without host fields the record keeps engine data only.
	r = Translate(engine.Event{Correlation: engine.Correlation{ExchangeID: "y"}}, exchangeFrom(WithOriginals(context.Background())))
	if r.ID != "y" || r.Method != "" {
		t.Fatalf("%+v", r)
	}
}

func TestSinkReportsDropWhenClosed(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := NewWriter(store, true, true)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sink := NewSink(w)
	if err := sink.Emit(WithOriginals(context.Background()), engine.Event{Correlation: engine.Correlation{ExchangeID: "late"}}); !errors.Is(err, ErrDropped) || sink.Dropped() != 1 {
		t.Fatalf("err=%v dropped=%d", err, sink.Dropped())
	}
}

func TestOpenRefusesForeignLayoutWithoutDroppingHistory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	s, err := Open(dir, time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO flows(id, finished, revision, status, endpoint, summary, bodies) VALUES('kept', 1, 'r', 'masked', 'e', x'7b7d', x'7b7d'); PRAGMA user_version = 1"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(dir, time.Hour, time.Now); err == nil || !strings.Contains(err.Error(), "layout 1") {
		t.Fatalf("foreign layout opened: %v", err)
	}
	db, err = sql.Open("sqlite3", filepath.Join(dir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM flows").Scan(&n); err != nil || n != 1 {
		t.Fatalf("history dropped: n=%d err=%v", n, err)
	}
}

// A host that overrides the engine result says what actually left it: the
// sent request is then nothing, or the original, never the unsent protected body.
func TestSinkSentFollowsHostOutcome(t *testing.T) {
	capture := &engine.Capture{
		OriginalRequest:  engine.CapturedBody{Body: []byte("original"), Available: true, TotalBytes: 8, TotalBytesKnown: true},
		ProtectedRequest: engine.CapturedBody{Body: []byte("protected"), Available: true, TotalBytes: 9, TotalBytesKnown: true},
	}
	ev := engine.Event{Correlation: engine.Correlation{ExchangeID: "x"}, Capture: capture}
	for sent, want := range map[Sent]string{SentProtected: "protected", SentNothing: "", SentOriginal: "original"} {
		r := Translate(ev, &Exchange{Sent: sent})
		if r.SentRequest.Text != want || r.SentRequest.Available != (want != "") {
			t.Errorf("sent %d: %+v", sent, r.SentRequest)
		}
	}
}

func TestSinkDerivesStatusAndSeparatesHitsTruncatedFromPartial(t *testing.T) {
	cases := []struct {
		ev   engine.Event
		want string
	}{
		{engine.Event{Mode: engine.MaskMode, RequestAction: engine.ForwardProtected, RequestFindings: 2}, "masked"},
		{engine.Event{Mode: engine.MaskMode, RequestAction: engine.ForwardProtected, RequestFindings: 0, ObservedFindings: 5}, "clean"},
		{engine.Event{Mode: engine.RedactMode, RequestAction: engine.ForwardProtected, RequestFindings: 1}, "redacted"},
		{engine.Event{Mode: engine.ObserveMode, RequestAction: engine.ForwardObserved, ObservedFindings: 3}, "observed"},
		{engine.Event{Mode: engine.ObserveMode, RequestAction: engine.ForwardObserved}, "clean"},
		{engine.Event{Mode: engine.MaskMode, RequestAction: engine.Reject, Reason: "body_limit"}, "blocked"},
	}
	for _, tc := range cases {
		tc.ev.Correlation.ExchangeID = "id"
		tc.ev.Capture = &engine.Capture{FindingsTruncated: true}
		r := Translate(tc.ev, &Exchange{})
		if r.Status != tc.want || r.Partial || !r.HitsTruncated {
			t.Fatalf("ev=%+v -> status=%q partial=%v hitsTruncated=%v, want status=%q", tc.ev, r.Status, r.Partial, r.HitsTruncated, tc.want)
		}
	}
}
