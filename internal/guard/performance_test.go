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

	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
	"llm-guard/internal/domain"
	"llm-guard/internal/rulesmgr"
	"llm-guard/internal/state"
)

// Each history replays a finite set of previously seen JSON items plus a
// 20 KiB final message whose bytes differ on every timed iteration.
func BenchmarkMaskingHistory(b *testing.B) {
	for _, mib := range []int{1, 10, 32} {
		b.Run(fmt.Sprintf("%dMiB", mib), func(b *testing.B) {
			cfg, err := config.Read(strings.NewReader(`
on_unsupported: block
work:
  accounting: measured
  max_scan_bytes: 1073741824
  max_input_tokens: 4096
  max_candidates: 262144
  max_item_hash_bytes: 33554432
  max_field_hash_bytes: 2097152
  max_new_text_bytes: 2097152
  max_occurrences: 65536
  max_output_bytes: 35651584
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
