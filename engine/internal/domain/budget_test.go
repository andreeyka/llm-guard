package domain

import (
	"math"
	"testing"
)

func TestWorkLimits(t *testing.T) {
	lim := WorkLimits{ScanBytes: 8, Tokens: 1, Candidates: 3, ItemHashBytes: 4, FieldHashBytes: 5, NewTextBytes: 8, Occurrences: 2, OutputBytes: 12}
	b, err := NewWorkBudget(lim)
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{b.ChargeVerification(3, 2), b.ChargeItemHash(3), b.ChargeFieldHash(4), b.ChargeNewText(7), b.ChargeOccurrences(1), b.CheckOutput(12), b.Replay(WorkLimits{ScanBytes: 1000, Candidates: 3, Tokens: 1, Occurrences: 1})} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if b.ChargeVerification(0, 1) == nil || b.CheckOutput(1) == nil || b.Failure().Counter != "max_scan_bytes" {
		t.Fatal(b.Failure())
	}
	for _, call := range []func(*WorkBudget) error{func(b *WorkBudget) error { return b.ChargeItemHash(4) }, func(b *WorkBudget) error { return b.ChargeFieldHash(5) }, func(b *WorkBudget) error { return b.ChargeNewText(8) }, func(b *WorkBudget) error { return b.ChargeOccurrences(3) }, func(b *WorkBudget) error { return b.CheckOutput(13) }} {
		b, _ := NewWorkBudget(lim)
		if call(b) == nil || b.Failure().Counter == "" || b.ChargeCandidates(0) == nil {
			t.Fatal(b.Failure())
		}
	}
	for _, bad := range []WorkLimits{{}, {ScanBytes: 1, Tokens: 1, Candidates: 1, ItemHashBytes: 1, FieldHashBytes: 1, NewTextBytes: 1, Occurrences: 1}} {
		if bad.Validate() == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestScalingLimit(t *testing.T) {
	s := ScalingLimit{Base: 100, PerKiB: 10, HardCap: 1000}
	for size, want := range map[int]int{-1: 100, 0: 100, 1: 110, 1024: 110, 1025: 120, 90 << 10: 1000, 89 << 10: 990, math.MaxInt: 1000} {
		if got := s.For(size); got != want {
			t.Errorf("For(%d) = %d, want %d", size, got, want)
		}
	}
	// Saturation: the product would overflow int long before the cap.
	huge := ScalingLimit{Base: 1, PerKiB: math.MaxInt / 2, HardCap: math.MaxInt - 1}
	if got := huge.For(math.MaxInt); got != huge.HardCap {
		t.Fatal(got)
	}
	if (ScalingLimit{Base: 5, HardCap: 5}).For(1<<30) != 5 {
		t.Fatal("a zero per_kib is an absolute limit")
	}
	for _, bad := range []ScalingLimit{{}, {Base: 1, PerKiB: -1, HardCap: 1}, {Base: 2, HardCap: 1}, {Base: 1, HardCap: math.MaxInt}} {
		if bad.Validate() == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestDefaultWorkPolicy(t *testing.T) {
	p := DefaultWorkPolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	small, large := p.Limits(100<<10), p.Limits(2<<20)
	if small.Candidates >= large.Candidates || small.ScanBytes >= large.ScanBytes || small.Occurrences != large.Occurrences {
		t.Fatal(small, large)
	}
	if c := p.Ceiling(); c.ScanBytes != p.ScanBytes.HardCap || c.Candidates != p.Candidates.HardCap || DefaultWorkLimits() != c {
		t.Fatal(c)
	}
	var zero WorkBudget
	if zero.ChargeCandidates(p.Candidates.HardCap) != nil || zero.ChargeCandidates(1) == nil {
		t.Fatal("a zero budget is bounded by the default ceilings")
	}
}
