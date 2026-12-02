//go:build linux && acceptance && loadtest

package acceptance

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"context"
	"encoding/json"

	"github.com/andreeyka/llm-guard/engine"
)

type zeroKey struct{}

func (zeroKey) Current(context.Context, engine.Scope) (engine.KeyMaterial, error) {
	return engine.KeyMaterial{ID: "zero", Bytes: make([]byte, 32)}, nil
}

// zeroKeyEmail is what the zero marker key makes of ada@lab.test, through
// the public engine API.
func zeroKeyEmail(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	p, err := engine.Compile(ctx, engine.PolicySpec{Mode: engine.MaskMode, Budget: engine.DefaultBudget()})
	must(t, err)
	e, err := engine.New(p, engine.Options{}, engine.Dependencies{Keys: zeroKey{}})
	must(t, err)
	b := e.Begin(ctx, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.OpenAIResponses, Operation: engine.Generate, EndpointID: engine.CompatibleEndpoint})
	if b.Fault != nil {
		t.Fatal(b.Fault)
	}
	r := b.Exchange.Mask(ctx, engine.Document{Format: engine.OpenAIResponses, Operation: engine.Generate, Body: []byte(`{"input":"ada@lab.test"}`)})
	var out struct{ Input string }
	if r.Fault != nil || json.Unmarshal(r.Body, &out) != nil {
		t.Fatal("masking the sample failed", r.Fault)
	}
	return out.Input
}

// Generate synthetic material exclusively. A one-word difference would be
// sufficient for a miss; unique also varies every word of the larger body.
func sampleBody(mib int, kind string, tail int) []byte {
	var b bytes.Buffer
	b.Grow(mib << 20)
	b.WriteString(`{"input":[`)
	text := strings.Repeat("an ordinary synthetic note ", 480)
	for i := 0; b.Len()+len(text)+19000 < mib<<20; i++ {
		switch kind {
		case "unique", "unique-ample":
			// A deterministic sequence of printable lowercase words with spaces.
			line := make([]byte, len(text))
			q := uint32(i+1) * 777139
			for j := range line {
				q = q*1664525 + 1013904223
				if j%7 == 6 {
					line[j] = ' '
				} else {
					line[j] = byte('a' + q>>24%26)
				}
			}
			fmt.Fprintf(&b, `{"role":"user","content":"%s ada@lab.test"},`, line)
		case "dense":
			fmt.Fprintf(&b, `{"role":"user","content":"%s"},`, strings.Repeat("ada@lab.test ", 960))
		default:
			fmt.Fprintf(&b, `{"role":"user","content":"group %d %s ada@lab.test"},`, i%16, text)
		}
	}
	fmt.Fprintf(&b, `{"role":"user","content":"last %09d %s ada@lab.test"}],"stream":true,"store":false}`, tail, strings.Repeat("synthetic tail ", 1100))
	return b.Bytes()
}
func peak() (int64, time.Duration) {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		panic(err)
	}
	rss := u.Maxrss
	if status, e := os.ReadFile("/proc/self/status"); e == nil {
		for line := range strings.SplitSeq(string(status), "\n") {
			if strings.HasPrefix(line, "VmHWM:") {
				fmt.Sscanf(line, "VmHWM: %d kB", &rss)
				break
			}
		}
	}
	return rss, time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
func TestMaskingLoadTLS(t *testing.T) {
	val := func(name string) int {
		n, e := strconv.Atoi(os.Getenv(name))
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	m, c := val("LOAD_MIB"), val("LOAD_CLIENTS")
	kind, mode, rev := os.Getenv("LOAD_KIND"), os.Getenv("LOAD_MODE"), os.Getenv("LOAD_REV")
	reps := val("LOAD_REPS")
	if m != 1 && m != 10 && m != 32 || c < 1 || c > 4 || reps < 1 || reps > 1000 {
		t.Fatal("LOAD_MIB must be 1, 10 or 32, LOAD_CLIENTS 1..4 and LOAD_REPS 1..1000")
	}
	profile := acceptanceWorkProfile
	if kind == "unique-ample" {
		profile = strings.Replace(profile, "max_new_text_bytes: 2097152", "max_new_text_bytes: 35651584", 1)
		profile = strings.Replace(profile, "max_field_hash_bytes: 2097152", "max_field_hash_bytes: 35651584", 1)
	}
	if rev == "base" {
		profile = ""
	}
	if mode == "eviction" {
		profile = strings.Replace(profile, "max_entries: 16384", "max_entries: 1", 1)
	}
	token := zeroKeyEmail(t)
	var calls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		h := sha256.New()
		if _, e := io.Copy(h, r.Body); e != nil {
			t.Error(e)
			return
		}
		if fmt.Sprintf("%x", h.Sum(nil)) != r.Header.Get("X-Test-Digest") {
			t.Error("upstream byte-level digest mismatch")
			w.WriteHeader(400)
			return
		}
		if r.Header.Get("X-Test-Pass") == "yes" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		emit := streamWriter(w)
		emit("response.created", obj{"response": responseObject("reply", "in_progress", []obj{})})
		mid := len(token) / 2
		for _, part := range []string{token[:mid], token[mid:]} {
			emit("response.output_text.delta", obj{"output_index": 0, "item_id": "msg", "content_index": 0, "delta": part})
		}
		emit("response.output_text.done", obj{"output_index": 0, "item_id": "msg", "content_index": 0, "text": token})
		emit("response.completed", obj{"response": responseObject("reply", "completed", []obj{})})
	})
	yaml := "bootstrap: {on_unsupported: block}\n" + profile
	if strings.HasPrefix(rev, "published") {
		cfg, e := os.ReadFile("../../config.example.yaml")
		must(t, e)
		activeWork := false
		var settings strings.Builder
		for _, line := range strings.Split(string(cfg), "\n") {
			if line == "# work:" || strings.HasPrefix(line, "#   ") && activeWork || strings.HasPrefix(line, "# cache:") {
				line = strings.TrimPrefix(line, "# ")
			}
			settings.WriteString(line)
			settings.WriteByte('\n')
			if line == "work:" {
				activeWork = true
			}
			if strings.HasPrefix(line, "cache:") {
				activeWork = false
			}
		}
		yaml = settings.String()
		// The published example blocks; "published" keeps measuring the
		// explicit pass policy.
		if rev == "published" {
			yaml = strings.Replace(yaml, "on_unsupported: block", "on_unsupported: pass", 1)
		}
	}
	s := newLimitsTLS(t, yaml, true, handler)
	digest := func(raw []byte) string {
		return fmt.Sprintf("%x", sha256.Sum256(bytes.ReplaceAll(raw, []byte(userAddress), []byte(token))))
	}
	send := func(body []byte, digest string) (int, time.Duration, time.Duration, error) {
		start := time.Now()
		req, e := http.NewRequest("POST", s.base+"/v1/responses", bytes.NewReader(body))
		if e != nil {
			return 0, 0, 0, e
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test-Digest", digest)
		if rev == "published" && kind == "dense" {
			// Over the budget, the explicit pass policy forwards the original.
			req.Header.Set("X-Test-Digest", fmt.Sprintf("%x", sha256.Sum256(body)))
			req.Header.Set("X-Test-Pass", "yes")
		}
		res, e := s.client.Do(req)
		if e != nil {
			return 0, 0, 0, e
		}
		defer res.Body.Close()
		var data bytes.Buffer
		r := bufio.NewReader(res.Body)
		for {
			line, err := r.ReadString('\n')
			data.WriteString(line)
			if line == "\n" || err == io.EOF {
				break
			}
			if err != nil {
				return 0, 0, 0, err
			}
		}
		first := time.Since(start)
		if _, e := io.Copy(&data, r); e != nil {
			return 0, 0, 0, e
		}
		full := time.Since(start)
		if res.StatusCode == 200 && (!bytes.Contains(data.Bytes(), []byte(userAddress)) || bytes.Contains(data.Bytes(), []byte("[dlp:"))) {
			return 0, 0, 0, fmt.Errorf("unexpected SSE response")
		}
		return res.StatusCode, first, full, nil
	}
	if mode == "warm" || mode == "eviction" {
		// The warm chain touches naturally admissible 1 MiB, 10 MiB and 32 MiB
		// prefixes. An eviction request intentionally uses the same tight profile.
		for _, n := range []int{1, 10, 32} {
			if n > m {
				break
			}
			body := sampleBody(n, "history", 1)
			status, _, _, e := send(body, digest(body))
			must(t, e)
			if status != 200 && (rev != "base" && mode != "eviction") {
				t.Fatalf("warm chain failed at %d MiB: %d", n, status)
			}
		}
	}
	raw := sampleBody(m, kind, 2)
	marker := bytes.LastIndex(raw, []byte("last 000000002 ")) + len("last ")
	if marker < len("last ") {
		t.Fatal("last message missing")
	}
	set := func(i int) { copy(raw[marker:], fmt.Sprintf("%09d", i+2)) }
	hashes := make([]string, reps)
	for i := range hashes {
		set(i)
		hashes[i] = digest(raw)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, startCPU := peak()
	beforeCalls := calls.Load()
	type metric struct {
		status       int
		first, total time.Duration
		err          error
	}
	var times, firsts []time.Duration
	statuses := map[int]int{}
	wall := time.Now()
	for i := 0; i < reps; i++ {
		set(i)
		hash := hashes[i]
		ch := make(chan metric, c)
		var wg sync.WaitGroup
		gate := make(chan struct{})
		for j := 0; j < c; j++ {
			wg.Add(1)
			go func() { defer wg.Done(); <-gate; st, a, b, e := send(raw, hash); ch <- metric{st, a, b, e} }()
		}
		close(gate)
		wg.Wait()
		close(ch)
		for r := range ch {
			must(t, r.err)
			statuses[r.status]++
			times = append(times, r.total)
			firsts = append(firsts, r.first)
		}
	}
	elapsed := time.Since(wall)
	rss, endCPU := peak()
	runtime.ReadMemStats(&after)
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	sort.Slice(firsts, func(i, j int) bool { return firsts[i] < firsts[j] })
	mid := (len(times) - 1) / 2
	// The factory limits scale with the body and mask unique histories up to
	// max_body_bytes; the explicit profile caps new text at 2 MiB.
	factory := rev == "base" || strings.HasPrefix(rev, "published")
	want := 200
	if kind == "unique" && m > 2 && !factory || kind == "dense" {
		want = 422
	}
	if mode == "eviction" && m > 2 {
		want = 422
	}
	if rev == "published" && kind == "dense" {
		want = 204
	}
	if len(statuses) != 1 || statuses[want] != len(times) || calls.Load()-beforeCalls != int32(statuses[200]+statuses[204]) {
		t.Errorf("unexpected statuses=%v upstream=%d expected=%d", statuses, calls.Load()-beforeCalls, want)
	}
	n := len(times)
	p95 := ((n*95 + 99) / 100) - 1
	fmt.Printf("MEASURE rev=%s mib=%d bytes=%d clients=%d kind=%s mode=%s reps=%d ok=%d blocked=%d passed=%d upstream=%d first_ms=%.3f total_ms=%.3f p95_ms=%.3f cpu_ms=%.3f wall_ms=%.3f alloc_mib=%.2f rss_mib=%.2f\n", rev, m, len(raw), c, kind, mode, reps, statuses[200], statuses[422], statuses[204], calls.Load()-beforeCalls, float64(firsts[mid])/1e6, float64(times[mid])/1e6, float64(times[p95])/1e6, float64(endCPU-startCPU)/float64(n)/1e6, float64(elapsed)/1e6, float64(after.TotalAlloc-before.TotalAlloc)/float64(n)/(1<<20), float64(rss)/1024)
}
