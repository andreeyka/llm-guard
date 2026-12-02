package guard

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// Journal is a durable event consumer the plugin opens from its config
// (journal.store). The console journal of S8 implements it (package
// internal/journal); it is attached to the event fan-out like any sink.
type Journal interface {
	engine.EventSink
	// EmitDurable records an event synchronously: nil means it is committed
	// to stable storage (the audit path, failure.audit_required).
	EmitDurable(context.Context, engine.Event) error
	// Fingerprinter keys finding values for the journal (may be nil).
	Fingerprinter() engine.Fingerprinter
	Dropped() uint64
	Close() error
}

// JournalSpec is what a journal is opened from.
type JournalSpec struct {
	DataDir string
	Config  JournalConfig
}

// ResolvePath maps journal.dir like other configured paths.
func (j JournalSpec) ResolvePath(p string) (string, error) {
	return Config{DataDir: j.DataDir}.resolve(p)
}

// JournalFactory opens a journal.
type JournalFactory func(context.Context, JournalSpec) (Journal, error)

var (
	journalsMu sync.RWMutex
	journals   = map[string]JournalFactory{}
)

// RegisterJournal makes a journal selectable as journal.store; "off" is reserved.
func RegisterJournal(name string, f JournalFactory) error {
	if name == "" || name == journalOff || f == nil {
		return fmt.Errorf("journal %q cannot be registered", name)
	}
	journalsMu.Lock()
	defer journalsMu.Unlock()
	journals[name] = f
	return nil
}

const (
	journalOff       = "off"
	journalSinkName  = "journal"
	defaultJournalTT = 30 * 24 * time.Hour // same retention as the proxy journal
)

// journalCandidate owns a fresh journal until the runtime accepts it.
type journalCandidate struct {
	j                  Journal
	key, fault         string
	ignored, committed bool
	once               sync.Once
}

func (p *Plugin) prepareJournal(ctx context.Context, cfg Config) (*journalCandidate, engine.Fingerprinter, error) {
	p.journalMu.Lock()
	defer p.journalMu.Unlock()
	c := &journalCandidate{key: cfg.Journal.Store + "\x00" + cfg.DataDir + "\x00" + cfg.Journal.Dir}
	if cfg.Journal.Store == journalOff {
		return c, nil, nil
	}
	if p.journal != nil {
		c.ignored = p.journalKey != c.key
		return c, p.journal.Fingerprinter(), nil
	}
	journalsMu.RLock()
	f, ok := journals[cfg.Journal.Store]
	journalsMu.RUnlock()
	if !ok {
		c.fault = "journal_unknown_store"
	} else {
		var err error
		c.j, err = f(ctx, JournalSpec{DataDir: cfg.DataDir, Config: cfg.Journal})
		if err != nil || c.j == nil {
			c.fault = "journal_unavailable"
			p.counters.inc("journal_unavailable")
		}
	}
	if c.fault != "" {
		c.discard()
		c.j = nil
		if p.auditRequired(cfg) {
			return c, nil, &engine.Fault{Code: "journal_unavailable"}
		}
		return c, nil, nil
	}
	return c, c.j.Fingerprinter(), nil
}

// commitJournal runs under p.gate and attaches only an accepted candidate.
func (p *Plugin) commitJournal(c *journalCandidate, cfg Config) {
	if c == nil {
		return
	}
	p.journalMu.Lock()
	defer p.journalMu.Unlock()
	p.journalFault = c.fault
	if c.j != nil {
		p.journal, p.journalKey = c.j, c.key
		p.events.add(journalSinkName, c.j, cfg.Journal.Queue)
	} else if p.journal != nil && !c.ignored {
		if rc, ok := p.journal.(interface{ Reconfigure(JournalConfig) }); ok {
			rc.Reconfigure(cfg.Journal)
		}
	}
	c.committed = true
}

func (c *journalCandidate) discard() {
	if c == nil {
		return
	}
	c.once.Do(func() {
		if c.j != nil && !c.committed {
			guarded(func() { _ = c.j.Close() })
		}
	})
}

// hasJournal reports whether a journal handle is currently open.
func (p *Plugin) hasJournal() bool {
	p.journalMu.Lock()
	defer p.journalMu.Unlock()
	return p.journal != nil
}

// applyAudit updates the event fan-out's synchronous audit settings for an
// accepted configuration without closing the journal.
func (p *Plugin) applyAudit(cfg Config) {
	p.events.setAudit(p.auditRequired(cfg), cfg.Journal.AuditTimeout, cfg.Journal.AuditConcurrency)
}

// auditRequired is security.audit_required of the running policy, or the
// bootstrap setting before a policy runs.
func (p *Plugin) auditRequired(cfg Config) bool {
	if c := p.Controller(); c != nil {
		return c.Current().Security.AuditRequired
	}
	return cfg.Bootstrap.AuditRequired
}

// detachJournal detaches the journal from the plugin and event fan-out, lets
// its async queue drain, and returns the detached handle so the caller can
// close it once any draining portal readers have finished.
func (p *Plugin) detachJournal() Journal {
	p.journalMu.Lock()
	defer p.journalMu.Unlock()
	j := p.journal
	if j == nil {
		return nil
	}
	p.events.remove(journalSinkName)
	p.journal = nil
	p.journalKey = ""
	return j
}

func closeJournalHandle(j Journal) {
	if j != nil {
		guarded(func() { _ = j.Close() })
	}
}

// closeJournal detaches the journal from the fan-out, lets its queue drain
// and closes it.
func (p *Plugin) closeJournal() {
	closeJournalHandle(p.detachJournal())
}

// JournalStatus is the secret-free journal summary of the status page.
type JournalStatus struct {
	MaintenanceError string `json:"maintenance_error,omitempty"`
	Store            string `json:"store"`
	Open             bool   `json:"open"`
	Fault            string `json:"fault,omitempty"`
	Dropped          uint64 `json:"dropped"`
}

func (p *Plugin) journalStatus(cfg Config) JournalStatus {
	p.journalMu.Lock()
	defer p.journalMu.Unlock()
	s := JournalStatus{Store: cfg.Journal.Store, Open: p.journal != nil, Fault: p.journalFault}
	if p.journal != nil {
		s.Dropped = p.journal.Dropped()
		if h, ok := p.journal.(interface{ MaintenanceError() string }); ok {
			s.MaintenanceError = h.MaintenanceError()
		}
	}
	return s
}

// ExchangeState reports the mutable host outcome known when an event is emitted.
type ExchangeState struct {
	Partial     bool
	Rejected    bool
	Reason      string
	MaskStyle   string
	RuleSources map[string]string
}

// ExchangeInfo is what the host knows about an exchange beyond the engine
// event (transport fields and dynamic outcome for the journal record).
type ExchangeInfo struct {
	Started   time.Time
	Method    string
	Path      string
	Endpoint  string
	Format    string
	Stream    bool
	MaskStyle string
	State     func() ExchangeState
}

// exchangeNote tracks mutable host decisions for one exchange's journal context.
type exchangeNote struct {
	mu       sync.Mutex
	partial  bool
	rejected bool
	reason   string
	style    string
	sources  map[string]string
}

func (n *exchangeNote) setMaskStyle(style string) {
	n.mu.Lock()
	n.style = style
	n.mu.Unlock()
}

func (n *exchangeNote) setSources(s map[string]string) {
	if n == nil || len(s) == 0 {
		return
	}
	n.mu.Lock()
	n.sources = s
	n.mu.Unlock()
}

func (n *exchangeNote) markPartial() {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.partial = true
	n.mu.Unlock()
}

func (n *exchangeNote) refuse(reason string) {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.rejected = true
	if n.reason == "" {
		n.reason = reason
	}
	n.mu.Unlock()
}

func (n *exchangeNote) snapshot() ExchangeState {
	if n == nil {
		return ExchangeState{}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return ExchangeState{Partial: n.partial, Rejected: n.rejected, Reason: n.reason, MaskStyle: n.style, RuleSources: n.sources}
}
