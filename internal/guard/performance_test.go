package guard

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/state"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
)

// Each history replays a finite set of previously seen JSON items plus a
// 20 KiB final message whose bytes differ on every timed iteration.
func BenchmarkMaskingHistory(b *testing.B) {
	for _, mib := range []int{1, 10, 32} {
		b.Run(fmt.Sprintf("%dMiB", mib), func(b *testing.B) {
			cfg, err := config.Read(strings.NewReader(`
work:
  max_scan_bytes: {base: 1073741824, per_kib: 0, hard_cap: 1073741824}
  max_candidates: {base: 262144, per_kib: 0, hard_cap: 262144}
  max_field_hash_bytes: 2097152
  max_new_text_bytes: 2097152
cache: {max_bytes: 67108864, max_entries: 16384, ttl: 1h}`))
			if err != nil {
				b.Fatal(err)
			}
			m, err := rulesmgr.NewWithEndpoints(b.TempDir(), false, b.TempDir(), false)
			if err != nil {
				b.Fatal(err)
			}
			a := New(cfg, m, state.NewMemoryHistory(time.Hour, time.Now), domain.NewSessionKey([32]byte{}))
			b.Cleanup(a.Close)
			u, err := url.Parse("https://api.openai.com/v1/responses")
			if err != nil {
				b.Fatal(err)
			}
			mask := func(body []byte) {
				f := &proxy.Flow{Request: &proxy.Request{Method: "POST", URL: u, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}}
				a.Requestheaders(f)
				a.Request(f)
				ok := f.Response == nil && a.flow(f) != nil && a.flow(f).status == "masked"
				a.RequestError(f, nil)
				if !ok {
					b.Fatal("benchmark input did not pass masking")
				}
			}
			var data bytes.Buffer
			data.Grow(mib << 20)
			data.WriteString(`{"input":[`)
			piece := strings.Repeat("a short synthetic note. ", 340)
			for i := 0; data.Len()+len(piece)+21000 < mib<<20; i++ {
				fmt.Fprintf(&data, `{"role":"user","content":"part %d %s ada@lab.test"},`, i%16, piece)
			}
			last := data.Len()
			data.WriteString(`{"role":"user","content":"`)
			prefix := data.Len()
			data.WriteString("0000000000000000 " + strings.Repeat("study data ", 1850) + ` ada@lab.test"}]}`)
			body := data.Bytes()
			parent := append(bytes.Clone(body[:last-1]), ']', '}')
			mask(parent)
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				// Fixed-width decimal suffix preserves outer JSON and references.
				serial := strconv.FormatInt(int64(i+1), 10)
				copy(body[prefix+16-len(serial):prefix+16], serial)
				mask(body)
			}
		})
	}
}

// BenchmarkMaskingCorpus measures one cold request through the proxy addon,
// masking plus the observe-mode pass, with the factory configuration.
//
//	go test ./internal/guard/ -run '^$' -bench BenchmarkMaskingCorpus -benchtime 5x -count 3
func BenchmarkMaskingCorpus(b *testing.B) {
	cfg, err := config.Read(strings.NewReader("{}"))
	if err != nil {
		b.Fatal(err)
	}
	m, err := rulesmgr.New(b.TempDir(), false)
	if err != nil {
		b.Fatal(err)
	}
	a := New(cfg, m, state.NewMemoryHistory(time.Hour, time.Now), domain.SessionKey{})
	u, err := url.Parse("https://api.anthropic.com/v1/messages")
	if err != nil {
		b.Fatal(err)
	}
	for _, kind := range []corpusKind{corpusCode, corpusLogs} {
		for _, kib := range []int{100, 1600} {
			body := corpusRequest(kind, kib<<10)
			b.Run(fmt.Sprintf("%s/%dKiB", kind, kib), func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				for b.Loop() {
					f := &proxy.Flow{Request: &proxy.Request{Method: "POST", URL: u, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}}
					a.Requestheaders(f)
					a.Request(f)
					if x := a.flow(f); x == nil || x.status != "masked" {
						b.Fatal("benchmark input did not pass masking")
					}
					a.RequestError(f, nil)
				}
			})
		}
	}
}
