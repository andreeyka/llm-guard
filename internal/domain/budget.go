package domain

import "math"

// WorkLimits bounds ephemeral request processing, never persistent session data.
// Candidates counts raw matches, open compound targets, and emitted
// original-byte fragments.
type WorkLimits struct {
	ScanBytes  int
	Tokens     int
	Candidates int
}

const (
	DefaultMaxScanBytes  = 32 << 20
	DefaultMaxTokens     = 4096
	DefaultMaxCandidates = 8192
)

func DefaultWorkLimits() WorkLimits {
	return WorkLimits{
		ScanBytes:  DefaultMaxScanBytes,
		Tokens:     DefaultMaxTokens,
		Candidates: DefaultMaxCandidates,
	}
}

// WorkBudget belongs to one request's selected leaves and both request hooks.
// It is caller-owned and not safe for concurrent use. Exhaustion is terminal.
// A zero value is safe and uses the same limits as standalone APIs.
type WorkBudget struct {
	limits      WorkLimits
	used        WorkLimits
	initialized bool
	failed      bool
}

func NewWorkBudget(limits WorkLimits) (*WorkBudget, error) {
	for _, n := range []int{limits.ScanBytes, limits.Tokens, limits.Candidates} {
		// Reserve one sentinel slot for bounded FindAll without integer overflow.
		if n <= 0 || n >= math.MaxInt {
			return nil, &Error{Code: ErrorCodeInvalidInput}
		}
	}
	return &WorkBudget{limits: limits, initialized: true}, nil
}

func (b *WorkBudget) ready() error {
	if b == nil {
		return &Error{Code: ErrorCodeInvalidInput}
	}
	if !b.initialized {
		b.limits = DefaultWorkLimits()
		b.initialized = true
	}
	if b.failed {
		return &Error{Code: ErrorCodeWorkBudgetExceeded}
	}
	return nil
}

func (b *WorkBudget) exhaust() error {
	b.failed = true
	return &Error{Code: ErrorCodeWorkBudgetExceeded}
}

func (b *WorkBudget) charge(used *int, limit, n int) error {
	if n < 0 || n > limit-*used {
		return b.exhaust()
	}
	*used += n
	return nil
}

func (b *WorkBudget) product(used *int, limit, a, c int) error {
	if a < 0 || c < 0 || c != 0 && a > (limit-*used)/c {
		return b.exhaust()
	}
	return b.charge(used, limit, a*c)
}

// ChargeScans reserves work for the pre-pass and the rule scans it selects.
// The extra unit per scan also bounds work on empty leaves.
func (b *WorkBudget) ChargeScans(bytes, scans int) error {
	if err := b.ready(); err != nil {
		return err
	}
	if bytes < 0 || bytes == math.MaxInt {
		return b.exhaust()
	}
	return b.product(&b.used.ScanBytes, b.limits.ScanBytes, bytes+1, scans)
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
	return b.charge(&b.used.Candidates, b.limits.Candidates, n)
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
	return b.charge(&b.used.Tokens, b.limits.Tokens, n)
}

// Reject latches a bounded collector's one-over sentinel into the shared state.
func (b *WorkBudget) Reject() error {
	if err := b.ready(); err != nil {
		return err
	}
	return b.exhaust()
}
