package domain

import "math"

// DefaultMaxTokens bounds the markers and aliases already in one input, and
// the placeholders restored in one response text.
const DefaultMaxTokens = 4096

// ScalingLimit grows with the size of the decoded request body:
// min(HardCap, Base + PerKiB × ceil(bytes/1024)). The arithmetic saturates,
// so no body size can overflow past HardCap.
type ScalingLimit struct {
	Base    int `yaml:"base"`
	PerKiB  int `yaml:"per_kib"`
	HardCap int `yaml:"hard_cap"`
}

func (s ScalingLimit) Validate() error {
	if s.Base <= 0 || s.PerKiB < 0 || s.HardCap < s.Base || s.HardCap >= math.MaxInt {
		return &Error{Code: ErrorCodeInvalidInput}
	}
	return nil
}

// For returns the limit for a body of the given size in bytes.
func (s ScalingLimit) For(bodyBytes int) int {
	kib := 0
	if bodyBytes > 0 {
		kib = (bodyBytes-1)/1024 + 1
	}
	headroom := s.HardCap - s.Base
	if s.PerKiB > 0 && kib > headroom/s.PerKiB {
		return s.HardCap
	}
	return min(s.HardCap, s.Base+s.PerKiB*kib)
}

// WorkPolicy is the configured budget of one request. The detector work that
// grows with the input, scanned bytes and candidates, scales with the body;
// the remaining counters are absolute bounds.
type WorkPolicy struct {
	ScanBytes      ScalingLimit `yaml:"max_scan_bytes"`
	Candidates     ScalingLimit `yaml:"max_candidates"`
	Tokens         int          `yaml:"max_input_tokens"`
	ItemHashBytes  int          `yaml:"max_item_hash_bytes"`
	FieldHashBytes int          `yaml:"max_field_hash_bytes"`
	NewTextBytes   int          `yaml:"max_new_text_bytes"`
	Occurrences    int          `yaml:"max_occurrences"`
	OutputBytes    int          `yaml:"max_output_bytes"`
}

// DefaultWorkPolicy masks typical coding histories of about 2 MiB, code or
// tool logs, with a wide margin, and stops pathological input at the caps.
// Generated corpora (internal/guard/corpus_test.go) use about 12 KiB of scan
// and 9 candidates per KiB of code, and 24 KiB and 90 candidates per KiB of
// logs with addresses, host:port pairs, e-mail and key=value fields. Russian
// text with names, addresses and document numbers (engine/corpus_ru_test.go)
// uses about 19 KiB and 21 candidates per KiB.
func DefaultWorkPolicy() WorkPolicy {
	return WorkPolicy{
		ScanBytes:      ScalingLimit{Base: 4 << 20, PerKiB: 64 << 10, HardCap: 256 << 20},
		Candidates:     ScalingLimit{Base: 8192, PerKiB: 256, HardCap: 512 << 10},
		Tokens:         DefaultMaxTokens,
		ItemHashBytes:  64 << 20,
		FieldHashBytes: 64 << 20,
		NewTextBytes:   64 << 20,
		Occurrences:    256 << 10,
		OutputBytes:    64 << 20,
	}
}

func (p WorkPolicy) Validate() error {
	if err := p.ScanBytes.Validate(); err != nil {
		return err
	}
	if err := p.Candidates.Validate(); err != nil {
		return err
	}
	return p.Ceiling().Validate()
}

// Limits returns the limits of a request whose decoded body has bodyBytes.
func (p WorkPolicy) Limits(bodyBytes int) WorkLimits {
	return WorkLimits{
		ScanBytes:      p.ScanBytes.For(bodyBytes),
		Candidates:     p.Candidates.For(bodyBytes),
		Tokens:         p.Tokens,
		ItemHashBytes:  p.ItemHashBytes,
		FieldHashBytes: p.FieldHashBytes,
		NewTextBytes:   p.NewTextBytes,
		Occurrences:    p.Occurrences,
		OutputBytes:    p.OutputBytes,
	}
}

// Ceiling returns the limits at the hard caps.
func (p WorkPolicy) Ceiling() WorkLimits { return p.Limits(math.MaxInt) }
