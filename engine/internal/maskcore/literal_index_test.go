package maskcore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestLiteralIndexLinearBeforeSuffixArray(t *testing.T) {
	r := &literalIndex{}
	r.add(strings.Repeat("padding ", 8192) + "needle")
	for _, form := range []string{"absent", "NEEDLE", "missing"} {
		got, err := r.contains(t.Context(), map[string]string{form: form})
		want := bytes.Contains(r.text, []byte(strings.ToLower(form)))
		if err != nil || got != want {
			t.Fatalf("%q: got %v, %v; want %v", form, got, err, want)
		}
		if r.suffixes != nil {
			t.Fatal("built a suffix array for only a few lookups")
		}
	}
}

func TestLiteralIndexBuildsAfterManyLookups(t *testing.T) {
	r := &literalIndex{}
	r.add(strings.Repeat("padding ", 8192) + "needle")
	for i := range 20 {
		form := fmt.Sprintf("absent-%d", i)
		got, err := r.contains(t.Context(), map[string]string{form: form})
		if err != nil || got {
			t.Fatalf("%q: got %v, %v", form, got, err)
		}
	}
	if r.suffixes == nil {
		t.Fatal("did not index repeated lookups")
	}
	for _, form := range []string{"needle", "NEEDLE", "absent"} {
		got, err := r.contains(t.Context(), map[string]string{form: form})
		want := bytes.Contains(r.text, []byte(strings.ToLower(form)))
		if err != nil || got != want {
			t.Fatalf("%q: got %v, %v; want %v", form, got, err, want)
		}
	}
}

func TestLiteralIndexHonorsContext(t *testing.T) {
	r := &literalIndex{}
	r.add(strings.Repeat("padding ", 8192))
	// Exhaust the linear allowance, then cancel before the next lookup.
	for range 8 {
		if _, err := r.contains(t.Context(), map[string]string{"absent": "absent"}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := r.contains(ctx, map[string]string{"absent": "absent"})
	if got || !errors.Is(err, context.Canceled) || r.suffixes != nil {
		t.Fatalf("got %v, error %v, index built %v", got, err, r.suffixes != nil)
	}
}

// Count full-buffer work instead of wall time: shared CI load cannot hide
// quadratic growth. Indexed lookups do not scan the body; count construction
// once and each lookup separately. Do not use the saturated scanned counter.
func TestLiteralIndexManyAliasesScalesLinearly(t *testing.T) {
	work := func(size, forms int) int64 {
		r := &literalIndex{}
		r.add(strings.Repeat("x", size))
		var fullBufferBytes int64
		for i := range forms {
			form := fmt.Sprintf("absent-alias-%08d", i)
			indexed := r.suffixes != nil
			got, err := r.contains(t.Context(), map[string]string{form: form})
			if err != nil || got {
				t.Fatalf("lookup %d: %v, %v", i, got, err)
			}
			if !indexed {
				fullBufferBytes += int64(len(r.text))
			}
		}
		t.Logf("body=%d forms=%d full-buffer bytes=%d indexed=%v", size, forms, fullBufferBytes, r.suffixes != nil)
		return fullBufferBytes + int64(forms)
	}
	small := work(900<<10, 6000)
	large := work(1800<<10, 12000)
	// Doubling both input dimensions must not quadruple the full-buffer work.
	if large > small*5/2 {
		t.Fatalf("superlinear work: half=%d full=%d ratio=%.2f", small, large, float64(large)/float64(small))
	}
}
