package detect

import "github.com/andreeyka/llm-guard/engine/internal/domain"

// scanChunk is the largest number of bytes the fast matcher reads before it
// charges them. A search therefore stops at most one chunk past the scan
// limit, however long the field is.
const scanChunk = 4096

// scanMeter charges the request budget for every byte the fast matcher
// reads: run splitting, rune-start indexing, prefix skipping and regexp
// windows. A full-field retry is reserved before it runs.
type scanMeter struct {
	budget  *domain.WorkBudget
	left    int // bytes the budget still allows after pending
	pending int // bytes read and not charged yet
	err     error
}

func (m *scanMeter) start(budget *domain.WorkBudget) error {
	left, err := budget.RemainingScanBytes()
	*m = scanMeter{budget: budget, left: left, err: err}
	return err
}

// spend records n bytes already read. It reports false once the budget is
// exhausted; the caller must stop searching.
func (m *scanMeter) spend(n int) bool {
	m.pending += n
	m.left -= n
	if m.pending >= scanChunk || m.left < 0 {
		return m.flush()
	}
	return m.err == nil
}

// reserve charges n bytes before they are read.
func (m *scanMeter) reserve(n int) bool {
	m.pending += n
	m.left -= n
	return m.flush()
}

func (m *scanMeter) flush() bool {
	if m.err == nil && m.pending > 0 {
		m.err = m.budget.ChargeScanBytes(m.pending)
		m.pending = 0
	}
	return m.err == nil
}

// allowance bounds a single read so that it cannot pass the budget.
func (m *scanMeter) allowance() int { return max(0, m.left) }
