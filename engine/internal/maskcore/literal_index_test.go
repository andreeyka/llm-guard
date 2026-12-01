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

func TestLiteralIndexLargeTextStaysLinear(t *testing.T) {
	r := &literalIndex{}
	r.add(strings.Repeat("padding ", 200*1024) + "needle")
	for range 32 {
		if got, err := r.contains(t.Context(), map[string]string{"absent": "absent"}); err != nil || got {
			t.Fatalf("got %v, %v", got, err)
		}
	}
	if r.suffixes != nil {
		t.Fatal("built an unbounded suffix array for a large request")
	}
	if got, err := r.contains(t.Context(), map[string]string{"NEEDLE": "needle"}); err != nil || !got {
		t.Fatalf("missed literal after repeated scans: %v, %v", got, err)
	}
}
