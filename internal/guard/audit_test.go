package guard

import (
	"context"
	"encoding/json"
	"github.com/google/uuid"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"io"
	"llm-guard/internal/journal"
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
		w := journal.NewWriter(store, originals)
		audit := WithJournal(a, w, originals)
		f := flowFor("/v1/responses", `{"input":"ada@lab.test"}`)
		f.Id = uuid.New()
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
		for _, path := range []string{"/tracker", "/v1/responses"} {
			ordinary := flowFor(path, `{"tracker":"ada@lab.test"}`)
			ordinary.Id = uuid.New()
			audit.Requestheaders(ordinary)
			audit.Request(ordinary)
			audit.FlowFinished(ordinary, 0, true)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		list, err := store.List(context.Background(), 10, 0)
		if err != nil || len(list) != 1 {
			t.Fatalf("journal size %d %v", len(list), err)
		}
		rec, err := store.Flow(context.Background(), f.Id.String())
		if err != nil || rec.Status != "masked" || len(rec.Hits) != 4 || !rec.SentRequest.Available {
			t.Fatalf("record %+v err=%v", rec, err)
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

func TestPrivateCopyChecksKeysAndUntouchedMetadata(t *testing.T) {
	a, _ := fixtureAddon(t)
	for _, text := range []string{`{"input":"ok","metadata":{"owner":"leo@other.test"}}`, `{"input":"ok","metadata":{"leo\u0040other.test":true}}`, `{"metadata":"{\"owner\":\"leo\\u0040other.test\"}"}`} {
		if b := privateCopy(context.Background(), a.rules.Engine(), journal.LimitedBody(text)); b.Available {
			t.Fatalf("unsafe copy retained: %s", b.Text)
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
		w := journal.NewWriter(store, true)
		audit := WithJournal(a, w, true)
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
		} else {
			if rec.Status != "observed" || rec.SentRequest.Text != rec.OriginalRequest.Text || len(rec.Hits) != 2 {
				t.Fatal(rec)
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
