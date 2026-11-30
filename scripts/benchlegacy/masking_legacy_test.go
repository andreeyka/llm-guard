//go:build benchlegacy

// BenchmarkMaskingCorpus for trees before the engine module (main 2069500
// and the start of the engine extraction). scripts/bench-masking.sh copies
// this file into internal/guard of such a base, with the engine's corpus and
// CPU-time helpers renamed to package guard, and measures the same work as
// BenchmarkMaskingCorpus/core of the engine: one cold request, masking plus
// the observe-mode pass, no cache.
//
// The base runs with legacy accounting and limits raised so that masking
// completes: with its factory limits these bodies were forwarded unmasked,
// which is the leak the engine fixed, and a refusal is no time to compare.

package guard

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"llm-guard/internal/catalog"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
)

func BenchmarkMaskingCorpus(b *testing.B) {
	ctx := context.Background()
	c, err := catalog.Load()
	if err != nil {
		b.Fatal(err)
	}
	e, err := detect.New(c)
	if err != nil {
		b.Fatal(err)
	}
	limits := domain.WorkLimits{ScanBytes: 1 << 40, Tokens: 1 << 30, Candidates: 1 << 30}
	for _, kind := range []corpusKind{corpusCode, corpusLogs, corpusRussian} {
		for _, kib := range []int{100, 1600} {
			body := corpusRequest(kind, kib<<10)
			b.Run(fmt.Sprintf("core/%s/%dKiB", kind, kib), func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				measureCPU(b, func() {
					for b.Loop() {
						budget, err := domain.NewWorkBudget(limits)
						if err != nil {
							b.Fatal(err)
						}
						t := Turn{Key: domain.NewSessionKey([32]byte{}), endpoint: "anthropic-messages", budget: budget, revision: "bench"}
						out, err := t.Mask(ctx, e, domain.Mask, domain.WireFormatClaude, body)
						if err != nil || bytes.Contains(out, []byte(canaryEmail)) {
							b.Fatalf("benchmark input did not pass masking: %v", err)
						}
						if _, err := t.ObserveRules(ctx, e.Observer(), domain.WireFormatClaude, body, limits); err != nil {
							b.Fatal(err)
						}
					}
				})
			})
		}
	}
}
