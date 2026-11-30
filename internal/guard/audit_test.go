package guard

import (
	"context"
	"encoding/json"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/maskcore"
	"github.com/google/uuid"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJournalSafeCapture(t *testing.T) {
	for _, originals := range []bool{true, false} {
		a, _ := fixtureAddon(t)
		store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		w := journal.NewWriter(store, originals, true)
		audit := withJournal(a, w, originals, true)
		f := flowFor("/v1/responses", `{"input":"ada@lab.test"}`)
		f.Id = uuid.New()
		f.StartTime = time.Now().Add(-time.Hour)
		audit.Requestheaders(f)
		audit.Request(f)
		var sent struct{ Input string }
		if err = json.Unmarshal(f.Request.Body, &sent); err != nil {
			t.Fatal(err)
		}
		raw := `{"status":"completed","id":"A","output":[{"type":"message","content":[{"type":"output_text","text":"` + sent.Input + `"}]}]}`
		f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(raw)}
		audit.Responseheaders(f)
		audit.Response(f)
		client := f.Response.Body
		if r := audit.StreamResponseModifier(f, nil); r != nil {
			client, err = io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
		}
		audit.FlowFinished(f, int64(len(client)), true)
		// Ordinary traffic is not journaled. A compatible AI path is protected
		// before its body is read: JSON of another shape is refused, and the
		// refusal is journaled.
		var refused *proxy.Flow
		for _, path := range []string{"/tracker", "/v1/responses"} {
			ordinary := flowFor(path, `{"tracker":"ada@lab.test"}`)
			ordinary.Id = uuid.New()
			audit.Requestheaders(ordinary)
			audit.Request(ordinary)
			audit.FlowFinished(ordinary, 0, true)
			if path == "/v1/responses" {
				refused = ordinary
			}
		}
		if refused.Response == nil || refused.Response.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("conflicting body on a compatible path: %+v", refused.Response)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		list, err := store.Flows(context.Background(), journal.FlowQuery{Limit: 10})
		if err != nil || len(list.Items) != 2 {
			t.Fatalf("journal size %d %v", len(list.Items), err)
		}
		if rec, err := store.Flow(context.Background(), refused.Id.String()); err != nil || rec.Status != "blocked" || rec.Reason != "format_conflict" || rec.SentRequest.Available {
			t.Fatalf("refusal record %+v err=%v", rec, err)
		}
		rec, err := store.Flow(context.Background(), f.Id.String())
		if err != nil || rec.Status != "masked" || len(rec.Hits) != 4 || !rec.SentRequest.Available {
			t.Fatalf("record %+v err=%v", rec, err)
		}
		if rec.RequestBodyBytes == nil || *rec.RequestBodyBytes != int64(len(`{"input":"ada@lab.test"}`)) {
			t.Fatalf("unexpected original request size %v (originals enabled: %v)", rec.RequestBodyBytes, originals)
		}
		if rec.RequestFindings == nil || *rec.RequestFindings != 2 || rec.RequestProcessingNS == nil ||
			*rec.RequestProcessingNS <= 0 || time.Duration(*rec.RequestProcessingNS) >= time.Hour {
			t.Fatal("expected two request findings and local request processing time")
		}
		if originals {
			if rec.OriginalRequest.Text != `{"input":"ada@lab.test"}` || rec.ClientResponse.Text != string(client) || rec.ReceivedResponse.Text != raw {
				t.Fatal("mismatched bodies", rec)
			}
			for _, hit := range rec.Hits {
				if hit.Direction == "response" && (hit.SourceFlowID != rec.ID || hit.SourceID == "") {
					t.Fatal("missing origin", hit)
				}
			}
		} else {
			data, _ := json.Marshal(rec)
			if strings.Contains(string(data), "ada@lab.test") || rec.ClientResponse.Available {
				t.Fatal("unsafe data", string(data))
			}
		}
		store.Close()
	}
}

// The journal names the mask style of a masking flow, and no style when the
// proxy only observes.
func TestJournalRecordsMaskStyle(t *testing.T) {
	for _, tc := range []struct{ mode, style, want string }{
		{"mask", "classic", "classic"}, {"mask", "enhanced", "enhanced"}, {"observe", "classic", ""},
	} {
		a, _ := fixtureAddon(t)
		a.cfg.Mode, a.cfg.MaskStyle = tc.mode, tc.style
		store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		w := journal.NewWriter(store, true, true)
		audit := withJournal(a, w, true, true)
		f := flowFor("/v1/responses", `{"input":"ada@lab.test"}`)
		f.Id = uuid.New()
		audit.Requestheaders(f)
		audit.Request(f)
		audit.FlowFinished(f, 0, true)
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		rec, err := store.Flow(context.Background(), f.Id.String())
		if err != nil || rec.Mode != tc.mode || rec.MaskStyle != tc.want {
			t.Fatalf("%s/%s: mode %q style %q, %v", tc.mode, tc.style, rec.Mode, rec.MaskStyle, err)
		}
		store.Close()
	}
}

func TestJournalDecodedRequestSize(t *testing.T) {
	a, _ := fixtureAddon(t)
	a.cfg.Unsupported = "pass"
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	writer := journal.NewWriter(store, false, true)
	audit := withJournal(a, writer, false, true)
	body := `{"input":"` + strings.Repeat("ё", journal.BodyLimit/2) + `"}`
	zipped, err := encode([]byte(body), "gzip")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		id, encoding, wire string
		stream, readToEOF  bool
		want               int64 // -1 for a body whose decoded size is unknown.
	}{
		{"gzip", "gzip", string(zipped), false, false, int64(len(body))},
		{"opaque", "gzip", "invalid", false, false, -1},
		{"empty", "", "", false, false, 0},
		{"chunked", "", body, true, true, int64(len(body))},
		{"interrupted", "", body, true, false, -1},
		{"compressed-stream", "gzip", string(zipped), true, true, -1},
	}
	ids := make(map[string]string, len(cases))
	for _, tc := range cases {
		f := flowFor("/v1/responses", tc.wire)
		f.Id = uuid.New()
		ids[tc.id] = f.Id.String()
		f.Request.URL.Host = "api.openai.com"
		f.Request.Header.Set("Content-Encoding", tc.encoding)
		audit.Requestheaders(f)
		if tc.stream {
			f.Stream = true
			f.Request.Body = nil
			r := audit.StreamRequestModifier(f, strings.NewReader(tc.wire))
			if tc.readToEOF {
				if _, err := io.Copy(io.Discard, r); err != nil {
					t.Fatal(err)
				}
			} else if _, err := io.CopyN(io.Discard, r, 4); err != nil {
				t.Fatal(err)
			}
		} else {
			audit.Request(f)
		}
		audit.FlowFinished(f, 0, true)
		a.release(f)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		r, err := store.Flow(context.Background(), ids[tc.id])
		if err != nil {
			t.Fatal(err)
		}
		if tc.want < 0 {
			if r.RequestBodyBytes != nil {
				t.Errorf("%s: expected unknown size, got %d", tc.id, *r.RequestBodyBytes)
			}
		} else if r.RequestBodyBytes == nil || *r.RequestBodyBytes != tc.want {
			t.Errorf("%s: expected size %d, got %v", tc.id, tc.want, r.RequestBodyBytes)
		}
		if tc.stream == (r.RequestProcessingNS != nil) {
			t.Errorf("%s: expected timing only for locally processed bodies", tc.id)
		}
		if tc.id == "gzip" {
			if r.RequestFindings == nil || *r.RequestFindings != 0 {
				t.Error("expected a completed scan with no findings")
			}
		} else if r.RequestFindings != nil {
			t.Errorf("%s: an unscanned request has a finding count", tc.id)
		}
	}
}

func TestPrivateCopyChecksKeysAndUntouchedMetadata(t *testing.T) {
	a, _ := fixtureAddon(t)
	for _, text := range []string{`{"metadata":{"geohash":"u4pruydqqvj"}}`, `{"metadata":{"coords":"55, 37"}}`, `{"metadata":{"lat":55.7,"lon":37.61}}`, `{"input":"ok","metadata":{"owner":"leo@other.test"}}`, `{"input":"ok","metadata":{"leo\u0040other.test":true}}`, `{"metadata":"{\"owner\":\"leo\\u0040other.test\"}"}`} {
		if b := privateCopy(context.Background(), a.rules.Engine(), textBody([]byte(text), false), nil); b.Available {
			t.Fatalf("unsafe copy retained: %s", b.Body)
		}
	}
}

func TestJournalBlockedAndObserved(t *testing.T) {
	for _, mode := range []string{"block", "observe"} {
		a, _ := fixtureAddon(t)
		a.cfg.Unsupported = "block"
		store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		w := journal.NewWriter(store, true, true)
		audit := withJournal(a, w, true, true)
		f := flowFor("/v1/responses", `{"input":"ada@lab.test"}`)
		f.Id = uuid.New()
		f.Request.URL.Host = "api.openai.com"
		if mode == "block" {
			f.Request.Body = []byte("malformed")
		} else {
			a.cfg.Mode = "observe"
		}
		audit.Requestheaders(f)
		audit.Request(f)
		if mode == "block" {
			if f.Response == nil {
				t.Fatal("request allowed")
			}
		} else {
			f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte("{}")}
			audit.Responseheaders(f)
			audit.Response(f)
		}
		audit.FlowFinished(f, int64(len(f.Response.Body)), true)
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		rec, err := store.Flow(context.Background(), f.Id.String())
		if err != nil {
			t.Fatal(err)
		}
		if mode == "block" {
			if rec.Status != "blocked" || rec.SentRequest.Available || !rec.ClientResponse.Available || len(rec.Hits) != 0 {
				t.Fatal("blocked data", rec)
			}
			if rec.RequestFindings != nil {
				t.Fatal("malformed body has a finding count")
			}
		} else {
			if rec.Status != "observed" || rec.SentRequest.Text != rec.OriginalRequest.Text || len(rec.Hits) != 2 {
				t.Fatal(rec)
			}
			if rec.RequestFindings == nil || *rec.RequestFindings != 2 {
				t.Fatal("observe mode lost the request findings")
			}
			for _, h := range rec.Hits {
				if h.Start != h.OutputStart || h.End != h.OutputEnd || !strings.HasPrefix(h.Replacement, "[dlp:") {
					t.Fatal(h)
				}
			}
		}
		store.Close()
	}
}

func TestJournalFindingCountBeforeCaptureLimits(t *testing.T) {
	a, _ := fixtureAddon(t)
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := journal.NewWriter(store, false, true)
	audit := withJournal(a, w, false, true)
	const emails = journal.HitLimit/2 + 20
	f := flowFor("/v1/responses", `{"input":"`+strings.Repeat("ada@lab.test ", emails)+`"}`)
	f.Id = uuid.New()
	audit.Requestheaders(f)
	audit.Request(f)
	f.Response = &proxy.Response{StatusCode: 204}
	audit.Responseheaders(f)
	audit.FlowFinished(f, 0, true)
	a.release(f)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := store.Flow(t.Context(), f.Id.String())
	if err != nil {
		t.Fatal(err)
	}
	if r.RequestFindings == nil || *r.RequestFindings != emails*2 || len(r.Hits) != journal.HitLimit {
		t.Fatalf("expected %d occurrences before truncation to %d, got count %v and %d stored details", emails*2, journal.HitLimit, r.RequestFindings, len(r.Hits))
	}
}

func TestJournalMetadataOnly(t *testing.T) {
	a, _ := fixtureAddon(t)
	const rule = `id: local_part
category: PII
action: enforce
pattern: ada
layout: {value: $match, parts: [{hide: {capture: $value, type: email_local_part}}]}`
	if _, err := a.rules.SaveRule([]byte(rule), ""); err != nil {
		t.Fatal(err)
	}
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := journal.NewWriter(store, true, false)
	audit := withJournal(a, w, true, false)
	f := flowFor("/v1/responses", `{"input":"ada@lab.test"}`)
	f.Id = uuid.New()
	audit.Requestheaders(f)
	audit.Request(f)
	c := audit.capture(f)
	if c == nil || c.bodies.OriginalRequest.Available || c.bodies.ProtectedRequest.Available {
		t.Fatal("metadata-only journal buffered a request body")
	}
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(`{"status":"completed","id":"A","output":[]}`)}
	audit.Responseheaders(f)
	audit.Response(f)
	if c.bodies.ReceivedResponse.Available || c.bodies.ClientResponse.Available {
		t.Fatal("metadata-only journal buffered a response body")
	}
	audit.FlowFinished(f, int64(len(f.Response.Body)), true)
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	rec, err := store.Flow(context.Background(), f.Id.String())
	if err != nil || !rec.BodiesOmitted || rec.Status != "masked" || len(rec.Hits) == 0 || rec.RequestFindings == nil || *rec.RequestFindings == 0 {
		t.Fatalf("record %+v err=%v", rec, err)
	}
	if len(rec.Shadowed) != 1 || rec.Shadowed[0] != (domain.Shadowed{Rule: "local_part", By: "email", Count: 1}) {
		t.Fatalf("metadata-only shadow counts: %+v", rec.Shadowed)
	}
	for _, h := range rec.Hits {
		if h.Original != "" || !strings.HasPrefix(h.Replacement, "[dlp:") {
			t.Fatalf("hit %+v", h)
		}
	}
}

// The journal keeps every shadowed-rule pair a turn reports.
func TestShadowedLimitFitsJournal(t *testing.T) {
	if maskcore.ShadowedLimit > journal.ShadowedLimit {
		t.Fatalf("turns keep %d shadowed pairs, the journal stores %d", maskcore.ShadowedLimit, journal.ShadowedLimit)
	}
}

// withJournal wires the adapter to the console journal the way the proxy does.
func withJournal(a *Addon, w *journal.Writer, originals, bodies bool) *Audited {
	return WithEvents(a, journal.NewSink(w), w.Fingerprinter(), originals, bodies)
}
