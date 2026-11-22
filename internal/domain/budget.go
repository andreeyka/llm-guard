package domain

import "math"

// WorkLimits bounds the selected fields of one request. Candidates include raw
// matches, open compound targets and the fragments emitted by overlap resolution.
type WorkLimits struct {
	Accounting     string `yaml:"accounting"`
	ScanBytes      int    `yaml:"max_scan_bytes"`
	Tokens         int    `yaml:"max_input_tokens"`
	Candidates     int    `yaml:"max_candidates"`
	ItemHashBytes  int    `yaml:"max_item_hash_bytes"`
	FieldHashBytes int    `yaml:"max_field_hash_bytes"`
	NewTextBytes   int    `yaml:"max_new_text_bytes"`
	Occurrences    int    `yaml:"max_occurrences"`
	OutputBytes    int    `yaml:"max_output_bytes"`
}

const (
	DefaultMaxScanBytes  = 32 << 20
	DefaultMaxTokens     = 4096
	DefaultMaxCandidates = 8192
)

func DefaultWorkLimits() WorkLimits {
	return WorkLimits{ScanBytes: DefaultMaxScanBytes, Tokens: DefaultMaxTokens, Candidates: DefaultMaxCandidates}
}

func (l WorkLimits) Validate() error {
	if l.Accounting != "" && l.Accounting != "legacy" && l.Accounting != "measured" {
		return &Error{Code: ErrorCodeInvalidInput}
	}
	for _, n := range []int{l.ScanBytes, l.Tokens, l.Candidates} {
		if n <= 0 || n >= math.MaxInt {
			return &Error{Code: ErrorCodeInvalidInput}
		}
	}
	for _, n := range []int{l.ItemHashBytes, l.FieldHashBytes, l.NewTextBytes, l.Occurrences, l.OutputBytes} {
		if l.Accounting == "measured" {
			if n <= 0 || n >= math.MaxInt {
				return &Error{Code: ErrorCodeInvalidInput}
			}
		} else if n != 0 {
			return &Error{Code: ErrorCodeInvalidInput}
		}
	}
	return nil
}

// Delta returns replayable charges only. Hashing, physical verifier scans and
// output bytes are accounted for by the operation actually doing that work.
func (l WorkLimits) Delta(before WorkLimits) WorkLimits {
	return WorkLimits{ScanBytes: l.ScanBytes - before.ScanBytes, Tokens: l.Tokens - before.Tokens, Candidates: l.Candidates - before.Candidates, Occurrences: l.Occurrences - before.Occurrences}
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
func (b *WorkBudget) Measured() bool         { return b != nil && b.limits.Accounting == "measured" }
func (b *WorkBudget) Used() WorkLimits       { return b.used }
func (b *WorkBudget) Failure() BudgetFailure { return b.failure }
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
func (b *WorkBudget) ChargeScans(bytes, scans int) error {
	if err := b.ready(); err != nil || b.Measured() {
		return err
	}
	return b.scans(bytes, scans)
}
func (b *WorkBudget) ChargeVerification(bytes, scans int) error {
	if err := b.ready(); err != nil || !b.Measured() {
		return err
	}
	return b.scans(bytes, scans)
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
	if err := b.ready(); err != nil || !b.Measured() {
		return err
	}
	return b.chargeBytes("max_item_hash_bytes", &b.used.ItemHashBytes, n, b.limits.ItemHashBytes)
}
func (b *WorkBudget) ChargeFieldHash(n int) error {
	if err := b.ready(); err != nil || !b.Measured() {
		return err
	}
	return b.chargeBytes("max_field_hash_bytes", &b.used.FieldHashBytes, n, b.limits.FieldHashBytes)
}
func (b *WorkBudget) ChargeNewText(n int) error {
	if err := b.ready(); err != nil || !b.Measured() {
		return err
	}
	return b.chargeBytes("max_new_text_bytes", &b.used.NewTextBytes, n, b.limits.NewTextBytes)
}
func (b *WorkBudget) ChargeOccurrences(n int) error {
	if err := b.ready(); err != nil || !b.Measured() {
		return err
	}
	return b.charge("max_occurrences", &b.used.Occurrences, n, b.limits.Occurrences)
}
func (b *WorkBudget) CheckOutput(n int) error {
	if err := b.ready(); err != nil || !b.Measured() {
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
	if !b.Measured() {
		if err := b.charge("max_scan_bytes", &b.used.ScanBytes, cost.ScanBytes, b.limits.ScanBytes); err != nil {
			return err
		}
	}
	if err := b.ChargeTokens(cost.Tokens); err != nil {
		return err
	}
	if err := b.ChargeCandidates(cost.Candidates); err != nil {
		return err
	}
	return b.ChargeOccurrences(cost.Occurrences)
}
