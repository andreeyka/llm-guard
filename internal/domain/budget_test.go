package domain

import "testing"

func TestMeasuredWorkLimits(t *testing.T) {
	lim := WorkLimits{Accounting: "measured", ScanBytes: 8, Tokens: 1, Candidates: 3, ItemHashBytes: 4, FieldHashBytes: 5, NewTextBytes: 8, Occurrences: 2, OutputBytes: 12}
	b, err := NewWorkBudget(lim)
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{b.ChargeScans(1000, 4), b.ChargeVerification(3, 2), b.ChargeItemHash(3), b.ChargeFieldHash(4), b.ChargeNewText(7), b.ChargeOccurrences(1), b.CheckOutput(12), b.Replay(WorkLimits{ScanBytes: 1000, Candidates: 3, Tokens: 1, Occurrences: 1})} {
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
}
