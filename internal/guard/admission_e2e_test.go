package guard

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
)

// A compatible AI path on a host outside the catalog is protected before
// its body is read. Through the real proxy, with the factory policy and a
// small body limit: a small request is masked, and every body the guard
// cannot mask is refused, journaled, and never reaches the provider.
func TestCompatibleGatewayFailsClosed(t *testing.T) {
	plain := []byte(`{"model":"m","messages":[{"role":"user","content":"` + canaryEmail + `"}]}`)
	padded := append(bytes.Clone(plain[:len(plain)-1]), []byte(strings.Repeat(" ", 512)+"}")...)
	gzipped, err := encode(padded, []string{"gzip"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, encoding, media string
		body                  []byte
		chunked               bool
		status                int
		reason                string
	}{
		{name: "small", body: plain, status: http.StatusOK},
		{name: "fixed over limit", body: padded, status: http.StatusRequestEntityTooLarge, reason: "body_limit"},
		{name: "chunked over limit", body: padded, chunked: true, status: http.StatusRequestEntityTooLarge, reason: "body_limit"},
		{name: "gzip over decoded limit", body: gzipped, encoding: "gzip", status: http.StatusRequestEntityTooLarge, reason: "body_limit"},
		{name: "corrupt gzip", body: []byte(canaryEmail), encoding: "gzip", status: http.StatusUnprocessableEntity, reason: "invalid_encoding"},
		{name: "unknown encoding", body: plain, encoding: "fixture", status: http.StatusUnprocessableEntity, reason: "unsupported_encoding"},
		{name: "invalid json", body: plain[:len(plain)-1], status: http.StatusUnprocessableEntity, reason: "invalid_json"},
		{name: "format conflict", body: []byte(`{"input":"` + canaryEmail + `"}`), status: http.StatusUnprocessableEntity, reason: "format_conflict"},
		{name: "not json", body: plain, media: "text/plain", status: http.StatusUnprocessableEntity, reason: "unsupported_media_type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := newRecordingProvider(t)
			store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			w := journal.NewWriter(store, true, true)
			a := guardWithEndpoint(t, "max_body_bytes: 256", provider, w)
			addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
			pu, _ := url.Parse("http://" + addr)
			tr := &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			// Registered for this provider are /v1/messages and /v1/responses only.
			req, err := http.NewRequest(http.MethodPost, provider.URL+"/v1/chat/completions", bytes.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if tc.media != "" {
				req.Header.Set("Content-Type", tc.media)
			}
			if tc.encoding != "" {
				req.Header.Set("Content-Encoding", tc.encoding)
			}
			if tc.chunked {
				req.ContentLength = -1
			}
			res, err := testClient(t, tr).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			reply, _ := io.ReadAll(res.Body)
			res.Body.Close()
			n, bodies := provider.received()
			if tc.reason == "" {
				if res.StatusCode != tc.status || n != 1 || bytes.Contains(bodies[0], []byte(canaryEmail)) {
					t.Fatalf("small request: %d, provider %d", res.StatusCode, n)
				}
				return
			}
			if res.StatusCode != tc.status || !strings.Contains(string(reply), `"reason":"`+tc.reason+`"`) || n != 0 {
				t.Fatalf("client %d %s, provider received %d requests", res.StatusCode, reply, n)
			}
			// The record is written after delivery; wait for it as long as
			// the test may run.
			for {
				list, err := store.Flows(context.Background(), journal.FlowQuery{Limit: 10})
				if err == nil && len(list.Items) == 1 {
					rec, err := store.Flow(journal.WithOriginals(context.Background()), list.Items[0].ID)
					if err != nil || rec.Status != "blocked" || rec.Reason != tc.reason {
						t.Fatalf("journal %+v err=%v", rec, err)
					}
					break
				}
				select {
				case <-t.Context().Done():
					t.Fatalf("refusal not journaled: %v", err)
				case <-time.After(20 * time.Millisecond):
				}
			}
		})
	}
}
