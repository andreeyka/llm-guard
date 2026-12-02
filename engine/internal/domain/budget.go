package domain

import "math"

// WorkLimits bounds the physical work spent on one request. ScanBytes counts
// the bytes the detector reads, Candidates the raw matches, open compound
// targets and the fragments emitted by overlap resolution. Every counter is
// checked; a WorkPolicy derives the limits from the size of the body.
type WorkLimits struct {
	ScanBytes      int
	Tokens         int
	Candidates     int
	ItemHashBytes  int
	FieldHashBytes int
	NewTextBytes   int
	Occurrences    int
	OutputBytes    int
}

// DefaultWorkLimits are the ceilings of the default policy. They bound work
// that has no request of its own, such as a sample checked in the console.
func DefaultWorkLimits() WorkLimits { return DefaultWorkPolicy().Ceiling() }

func (l WorkLimits) Validate() error {
	for _, n := range []int{l.ScanBytes, l.Tokens, l.Candidates, l.ItemHashBytes, l.FieldHashBytes, l.NewTextBytes, l.Occurrences, l.OutputBytes} {
		if n <= 0 || n >= math.MaxInt {
			return &Error{Code: ErrorCodeInvalidInput}
		}
	}
	return nil
}

// Delta returns replayable charges only. Hashing, physical scans and output
// bytes are accounted for by the operation actually doing that work.
func (l WorkLimits) Delta(before WorkLimits) WorkLimits {
	return WorkLimits{Tokens: l.Tokens - before.Tokens, Candidates: l.Candidates - before.Candidates, Occurrences: l.Occurrences - before.Occurrences}
}

type BudgetFailure struct {
	Counter                string
	Used, Requested, Limit int
}

type WorkBudget struct {
	limits, used WorkLimits
	initialized  bool
	failure      BudgetFailure
}

func NewWorkBudget(l WorkLimits) (*WorkBudget, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return &WorkBudget{limits: l, initialized: true}, nil
}
func (b *WorkBudget) Used() WorkLimits       { return b.used }
func (b *WorkBudget) Failure() BudgetFailure { return b.failure }

// ready retains zero-value defaults for tests. Production callers must create
// budgets with NewWorkBudget and the limits of their policy.
func (b *WorkBudget) ready() error {
	if b == nil {
		return &Error{Code: ErrorCodeInvalidInput}
	}
	if !b.initialized {
		b.limits = DefaultWorkLimits()
		b.initialized = true
	}
	if b.failure.Counter != "" {
		return &Error{Code: ErrorCodeWorkBudgetExceeded}
	}
	return nil
}
func (b *WorkBudget) fail(name string, used, n, limit int) error {
	b.failure = BudgetFailure{Counter: name, Used: used, Requested: n, Limit: limit}
	return &Error{Code: ErrorCodeWorkBudgetExceeded}
}
func (b *WorkBudget) charge(name string, used *int, n, limit int) error {
	if n < 0 || n > limit-*used {
		return b.fail(name, *used, n, limit)
	}
	*used += n
	return nil
}
func (b *WorkBudget) scans(bytes, scans int) error {
	if bytes < 0 || scans < 0 || bytes == math.MaxInt || scans != 0 && bytes+1 > math.MaxInt/scans {
		return b.fail("max_scan_bytes", b.used.ScanBytes, math.MaxInt, b.limits.ScanBytes)
	}
	return b.charge("max_scan_bytes", &b.used.ScanBytes, (bytes+1)*scans, b.limits.ScanBytes)
}

// ChargeVerification charges bytes read by each of scans passes.
func (b *WorkBudget) ChargeVerification(bytes, scans int) error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.scans(bytes, scans)
}

// RemainingScanBytes reports the scan bytes still allowed.
func (b *WorkBudget) RemainingScanBytes() (int, error) {
	if err := b.ready(); err != nil {
		return 0, err
	}
	return b.limits.ScanBytes - b.used.ScanBytes, nil
}

// ChargeScanBytes charges exactly n bytes read by a metered search.
func (b *WorkBudget) ChargeScanBytes(n int) error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.charge("max_scan_bytes", &b.used.ScanBytes, n, b.limits.ScanBytes)
}

func (b *WorkBudget) RemainingCandidates() (int, error) {
	if err := b.ready(); err != nil {
		return 0, err
	}
	return b.limits.Candidates - b.used.Candidates, nil
}
func (b *WorkBudget) ChargeCandidates(n int) error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.charge("max_candidates", &b.used.Candidates, n, b.limits.Candidates)
}
func (b *WorkBudget) RemainingTokens() (int, error) {
	if err := b.ready(); err != nil {
		return 0, err
	}
	return b.limits.Tokens - b.used.Tokens, nil
}
func (b *WorkBudget) ChargeTokens(n int) error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.charge("max_input_tokens", &b.used.Tokens, n, b.limits.Tokens)
}

// Reject is used when bounded placeholder collection finds a one-over sentinel.
func (b *WorkBudget) Reject() error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.fail("max_input_tokens", b.used.Tokens, b.limits.Tokens-b.used.Tokens+1, b.limits.Tokens)
}
func (b *WorkBudget) chargeBytes(name string, used *int, n, limit int) error {
	if n == math.MaxInt {
		return b.fail(name, *used, n, limit)
	}
	if n < 0 {
		return b.fail(name, *used, n, limit)
	}
	return b.charge(name, used, n+1, limit)
}
func (b *WorkBudget) ChargeItemHash(n int) error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.chargeBytes("max_item_hash_bytes", &b.used.ItemHashBytes, n, b.limits.ItemHashBytes)
}
func (b *WorkBudget) ChargeFieldHash(n int) error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.chargeBytes("max_field_hash_bytes", &b.used.FieldHashBytes, n, b.limits.FieldHashBytes)
}
func (b *WorkBudget) ChargeNewText(n int) error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.chargeBytes("max_new_text_bytes", &b.used.NewTextBytes, n, b.limits.NewTextBytes)
}
func (b *WorkBudget) ChargeOccurrences(n int) error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.charge("max_occurrences", &b.used.Occurrences, n, b.limits.Occurrences)
}
func (b *WorkBudget) CheckOutput(n int) error {
	if err := b.ready(); err != nil {
		return err
	}
	if n < 0 || n > b.limits.OutputBytes {
		return b.fail("max_output_bytes", b.used.OutputBytes, n, b.limits.OutputBytes)
	}
	b.used.OutputBytes = max(b.used.OutputBytes, n)
	return nil
}
func (b *WorkBudget) Replay(cost WorkLimits) error {
	if err := b.ready(); err != nil {
		return err
	}
	if err := b.ChargeTokens(cost.Tokens); err != nil {
		return err
	}
	if err := b.ChargeCandidates(cost.Candidates); err != nil {
		return err
	}
	return b.ChargeOccurrences(cost.Occurrences)
}
