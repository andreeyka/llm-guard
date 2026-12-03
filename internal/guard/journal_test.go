package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/google/uuid"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
)

func TestJournalSafeCapture(t *testing.T) {
	for _, originals := range []bool{true, false} {
		dir := filepath.Join(t.TempDir(), "journal")
		store, err := journal.Open(dir, time.Hour, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		w := journal.NewWriter(store, originals, true)
		audit := journaled(t, nil, w, originals, true)
		f := flowFor("/v1/responses", `{"input":"ada@lab.test"}`)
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
		if rec, err := store.Flow(journal.WithOriginals(context.Background()), refused.Id.String()); err != nil || rec.Status != "blocked" || rec.Reason != "format_conflict" || rec.SentRequest.Available {
			t.Fatalf("refusal record %+v err=%v", rec, err)
		}
		rec, err := store.Flow(journal.WithOriginals(context.Background()), f.Id.String())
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
		for _, suffix := range []string{"", "-wal"} {
			b, e := os.ReadFile(filepath.Join(dir, "journal.db") + suffix)
			if os.IsNotExist(e) {
				continue
			}
			if e != nil {
				t.Fatal(e)
			}
			if bytes.Contains(b, []byte("ada@lab.test")) {
				t.Fatal("proxy journal contains plaintext", suffix)
			}
		}
		store.Close()
		b, e := os.ReadFile(filepath.Join(dir, "journal.db"))
		if e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(b, []byte("ada@lab.test")) {
			t.Fatal("proxy checkpoint contains plaintext")
		}
	}
}

// The journal derives flow status from findings: clean, masked, redacted, or observed.
func TestJournalDerivesStatuses(t *testing.T) {
	for _, tc := range []struct {
		name      string
		actions   map[string]string
		masks     map[string]string
		input     string
		originals bool
		bodies    bool
		want      string
	}{
		{name: "clean", input: `{"input":"hello"}`, originals: true, bodies: true, want: "clean"},
		{name: "masked", input: `{"input":"ada@lab.test"}`, originals: true, bodies: true, want: "masked"},
		{name: "redacted", masks: map[string]string{"*": policystore.MaskRedact}, input: `{"input":"ada@lab.test"}`, originals: true, bodies: true, want: "redacted"},
		{name: "redacted-metadata-only", masks: map[string]string{"*": policystore.MaskRedact}, input: `{"input":"ada@lab.test"}`, originals: false, bodies: false, want: "redacted"},
		{name: "observed", actions: map[string]string{"*": policystore.ActionObserve}, input: `{"input":"ada@lab.test"}`, originals: true, bodies: true, want: "observed"},
		{name: "observed-clean", actions: map[string]string{"*": policystore.ActionObserve}, input: `{"input":"hello"}`, originals: true, bodies: true, want: "clean"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			w := journal.NewWriter(store, tc.originals, tc.bodies)
			audit := journaled(t, nil, w, tc.originals, tc.bodies, func(c *config.Config) {
				c.Bootstrap.GroupActions = tc.actions
				c.Bootstrap.GroupMasks = tc.masks
			})
			f := flowFor("/v1/responses", tc.input)
			audit.Requestheaders(f)
			audit.Request(f)
			f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(`{"id":"A","status":"completed","output":[]}`)}
			audit.Responseheaders(f)
			audit.Response(f)
			audit.FlowFinished(f, int64(len(f.Response.Body)), true)
			if err = w.Close(); err != nil {
				t.Fatal(err)
			}
			rec, err := store.Flow(journal.WithOriginals(context.Background()), f.Id.String())
			if err != nil || rec.Status != tc.want {
				t.Fatalf("status=%q, want %q (err=%v)", rec.Status, tc.want, err)
			}
		})
	}
}

func TestJournalDecodedRequestSize(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	writer := journal.NewWriter(store, false, true)
	audit := journaled(t, nil, writer, false, true, func(c *config.Config) { c.Bootstrap.OnUnsupported = "pass" })
	body := `{"input":"` + strings.Repeat("ё", journal.BodyLimit/2) + `"}`
	zipped, err := encode([]byte(body), []string{"gzip"})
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
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		r, err := store.Flow(journal.WithOriginals(context.Background()), ids[tc.id])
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

// Without originals a sent request is kept only when no rule finds anything
// in any JSON name or value of what was sent. Metadata is masked, names and
// values; metadata that is not an object of strings is refused and not sent.
func TestPrivateCopyChecksKeysAndMaskedMetadata(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := journal.NewWriter(store, false, true)
	a := journaled(t, nil, w, false, true)
	ids := map[string]string{}
	// kept: the request was sent, and nothing a rule finds is left in it.
	kept := map[string]bool{
		`{"input":"ok","metadata":{"n":"1"}}`:                              true,
		`{"input":"ok","metadata":{"owner":"leo@other.test"}}`:             true,
		`{"input":"ok","metadata":{"leo\u0040other.test":"x"}}`:            true,
		`{"input":"ok","metadata":{"geohash":"u4pruydqqvj"}}`:              false, // sent as is: the rules find it only by its JSON name
		`{"input":"ok","metadata":{"coords":"55, 37"}}`:                    false, // as above
		`{"input":"ok","metadata":{"n":1}}`:                                false,
		`{"input":"ok","metadata":{"lat":55.7,"lon":37.61}}`:               false,
		`{"input":"ok","metadata":{"leo\u0040other.test":true}}`:           false,
		`{"input":"ok","metadata":"{\"owner\":\"leo\\u0040other.test\"}"}`: false,
		`{"input":"ok","tools_hint":{"leo\u0040other.test":1}}`:            true, // outside the registry: read whole, the key masked
	}
	for text := range kept {
		f := startTurn(a, "/v1/responses", text)
		ids[text] = f.Id.String()
		a.FlowFinished(f, 0, true)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for text, id := range ids {
		rec, err := store.Flow(journal.WithOriginals(t.Context()), id)
		if err != nil {
			t.Fatal(err)
		}
		if rec.SentRequest.Available != kept[text] || strings.Contains(rec.SentRequest.Text, "other.test") {
			t.Errorf("%s: sent copy kept %v (status %s): %s", text, rec.SentRequest.Available, rec.Status, rec.SentRequest.Text)
		}
	}
}

func TestJournalBlockedAndObserved(t *testing.T) {
	for _, mode := range []string{"block", "observe"} {
		store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		w := journal.NewWriter(store, true, true)
		audit := journaled(t, nil, w, true, true, func(c *config.Config) {
			c.Bootstrap.OnUnsupported = "block"
		})
		if mode == "observe" {
			ctl := controllerOf(t, audit)
			if _, err := ctl.SetGroupAction(context.Background(), ctl.Current().Version, "*", policystore.ActionObserve); err != nil {
				t.Fatal(err)
			}
		}
		f := flowFor("/v1/responses", `{"input":"ada@lab.test"}`)
		f.Request.URL.Host = "api.openai.com"
		if mode == "block" {
			f.Request.Body = []byte("malformed")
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
		rec, err := store.Flow(journal.WithOriginals(context.Background()), f.Id.String())
		if err != nil {
			t.Fatal(err)
		}
		if mode == "block" {
			// The local refusal is described by status and reason; the
			// engine never saw a response to capture.
			if rec.Status != "blocked" || rec.Reason != "invalid_json" || rec.SentRequest.Available || rec.ClientResponse.Available || len(rec.Hits) != 0 ||
				rec.OriginalRequest.Text != "malformed" {
				t.Fatal("blocked data", rec)
			}
			if rec.RequestFindings != nil {
				t.Fatal("malformed body has a finding count")
			}
		} else {
			if rec.Status != "observed" || rec.SentRequest.Text != rec.OriginalRequest.Text || len(rec.Hits) != 2 {
				t.Fatal(rec)
			}
			if rec.RequestFindings == nil || *rec.RequestFindings != 0 || rec.ObservedFindings == nil || *rec.ObservedFindings != 2 {
				t.Fatalf("expected 0 request / 2 observed findings, got %v / %v", rec.RequestFindings, rec.ObservedFindings)
			}
			for _, h := range rec.Hits {
				if !h.Observed || h.Replacement != "" || h.End <= h.Start {
					t.Fatal(h)
				}
			}
		}
		store.Close()
	}
}

func TestJournalFindingCountBeforeCaptureLimits(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := journal.NewWriter(store, false, true)
	audit := journaled(t, nil, w, false, true)
	const emails = journal.HitLimit/2 + 20
	f := flowFor("/v1/responses", `{"input":"`+strings.Repeat("ada@lab.test ", emails)+`"}`)
	audit.Requestheaders(f)
	audit.Request(f)
	f.Response = &proxy.Response{StatusCode: 204}
	audit.Responseheaders(f)
	audit.FlowFinished(f, 0, true)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := store.Flow(journal.WithOriginals(t.Context()), f.Id.String())
	if err != nil {
		t.Fatal(err)
	}
	if r.RequestFindings == nil || *r.RequestFindings != emails*2 || len(r.Hits) != journal.HitLimit {
		t.Fatalf("expected %d occurrences before truncation to %d, got count %v and %d stored details", emails*2, journal.HitLimit, r.RequestFindings, len(r.Hits))
	}
}

func TestJournalMetadataOnly(t *testing.T) {
	rules := fixtureRules(t)
	const rule = `id: local_part
category: PII
action: enforce
pattern: ada
layout: {value: $match, parts: [{hide: {capture: $value, type: email_local_part}}]}`
	if _, err := rules.SaveRule([]byte(rule), ""); err != nil {
		t.Fatal(err)
	}
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := journal.NewWriter(store, true, false)
	audit := journaled(t, rules, w, true, false)
	f := flowFor("/v1/responses", `{"input":"ada@lab.test"}`)
	audit.Requestheaders(f)
	audit.Request(f)
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(`{"status":"completed","id":"A","output":[]}`)}
	audit.Responseheaders(f)
	audit.Response(f)
	audit.FlowFinished(f, int64(len(f.Response.Body)), true)
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	hidden, err := store.Flow(journal.WithoutOriginals(context.Background()), f.Id.String())
	if err != nil || len(hidden.Hits) == 0 {
		t.Fatalf("hidden record %+v err=%v", hidden, err)
	}
	for _, h := range hidden.Hits {
		if h.Original != "" || h.Path != "" || !strings.HasPrefix(h.Replacement, "[dlp:") {
			t.Fatalf("undisclosed hit %+v", h)
		}
	}
	rec, err := store.Flow(journal.WithOriginals(context.Background()), f.Id.String())
	if err != nil || !rec.BodiesOmitted || rec.Status != "masked" || len(rec.Hits) == 0 || rec.RequestFindings == nil || *rec.RequestFindings == 0 ||
		rec.OriginalRequest.Available || rec.SentRequest.Available || rec.ReceivedResponse.Available || rec.ClientResponse.Available {
		t.Fatalf("record %+v err=%v", rec, err)
	}
	if len(rec.Shadowed) != 1 || rec.Shadowed[0].Rule != "local_part" || rec.Shadowed[0].By != "email" || rec.Shadowed[0].Count != 1 {
		t.Fatalf("metadata-only shadow counts: %+v", rec.Shadowed)
	}
	// With store_originals=true and store_bodies=false, bodies are omitted while
	// encrypted finding originals and placeholders remain available on reveal.
	for _, h := range rec.Hits {
		if h.Original == "" || !strings.HasPrefix(h.Replacement, "[dlp:") || h.RuleID == "" || h.End <= h.Start {
			t.Fatalf("hit %+v", h)
		}
	}

	// With store_originals=false and store_bodies=false, finding values are omitted too.
	storeNoOrig, err := journal.Open(filepath.Join(t.TempDir(), "journal-no-orig"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer storeNoOrig.Close()
	wNoOrig := journal.NewWriter(storeNoOrig, false, false)
	auditNoOrig := journaled(t, rules, wNoOrig, false, false)
	f2 := flowFor("/v1/responses", `{"input":"ada@lab.test"}`)
	auditNoOrig.Requestheaders(f2)
	auditNoOrig.Request(f2)
	f2.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(`{"status":"completed","id":"A","output":[]}`)}
	auditNoOrig.Responseheaders(f2)
	auditNoOrig.Response(f2)
	auditNoOrig.FlowFinished(f2, int64(len(f2.Response.Body)), true)
	if err = wNoOrig.Close(); err != nil {
		t.Fatal(err)
	}
	recNoOrig, err := storeNoOrig.Flow(journal.WithOriginals(context.Background()), f2.Id.String())
	if err != nil || !recNoOrig.BodiesOmitted || !recNoOrig.OriginalsOmitted || len(recNoOrig.Hits) == 0 {
		t.Fatalf("no-originals metadata record %+v err=%v", recNoOrig, err)
	}
	for _, h := range recNoOrig.Hits {
		if h.Original != "" || h.Replacement != "" || h.RuleID == "" || h.End <= h.Start {
			t.Fatalf("no-originals hit %+v", h)
		}
	}
}

// journaled is the factory proxy (on rules, or fresh ones) writing its
// journal the way cmd/llm-guard does.
func journaled(t *testing.T, rules *testRules, w *journal.Writer, originals, bodies bool, edits ...func(*config.Config)) *Addon {
	t.Helper()
	if rules == nil {
		rules = fixtureRules(t)
	}
	return newAddon(t, fixtureConfig(t, edits...), rules, Services{State: memoryStore(t, nil), Journal: journal.NewSink(w),
		Fingerprinter: w.Fingerprinter(), Capture: JournalCapture(originals, bodies)})
}

// A response the host cannot decode reaches the client as upstream bytes,
// and the record says so: partial, with the host's reason.
func TestJournalUninspectedResponse(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := journal.NewWriter(store, true, true)
	a := journaled(t, nil, w, true, true)
	f := startTurn(a, "/v1/responses", `{"input":"ada@lab.test"}`)
	got := respond(t, a, f, 200, http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}}, "not gzip")
	if got != "not gzip" {
		t.Fatal(got)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rec, err := store.Flow(journal.WithOriginals(t.Context()), f.Id.String())
	if err != nil || rec.Status != "masked" || !rec.Partial || rec.Reason != "uninspected_response" || rec.ConfirmedThrough != nil {
		t.Fatalf("record %+v err=%v", rec, err)
	}
}
