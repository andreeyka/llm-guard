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

// openJournal opens the configured journal once per plugin instance. The
// journal outlives reconfiguration; changing journal.store or journal.dir
// takes effect after a restart (counted as journal_reconfigure_ignored).
// A journal that cannot be opened leaves traffic running unless audit is
// required: events are observability, the protection does not depend on them.
func (p *Plugin) openJournal(ctx context.Context, cfg Config) (engine.Fingerprinter, bool) {
	p.journalMu.Lock()
	defer p.journalMu.Unlock()
	want := cfg.Journal.Store + "\x00" + cfg.DataDir + "\x00" + cfg.Journal.Dir
	if cfg.Journal.Store == journalOff {
		return nil, true
	}
	if p.journal != nil {
		if p.journalKey != want {
			p.counters.inc("journal_reconfigure_ignored")
		}
		return p.journal.Fingerprinter(), true
	}
	journalsMu.RLock()
	f, ok := journals[cfg.Journal.Store]
	journalsMu.RUnlock()
	if !ok {
		p.journalFault = "journal_unknown_store"
		return nil, !cfg.Failure.AuditRequired
	}
	j, err := f(ctx, JournalSpec{DataDir: cfg.DataDir, Config: cfg.Journal})
	if err != nil || j == nil {
		p.journalFault = "journal_unavailable"
		p.counters.inc("journal_unavailable")
		return nil, !cfg.Failure.AuditRequired
	}
	p.journal, p.journalKey, p.journalFault = j, want, ""
	p.events.add(journalSinkName, j, cfg.Journal.Queue)
	return j.Fingerprinter(), true
}

// applyJournal follows the accepted configuration: the audit mode of the
// event fan-out, and closing (with drain) a journal the configuration
// turned off. It runs only after a reconfiguration was accepted.
func (p *Plugin) applyJournal(cfg Config) {
	p.events.setAudit(cfg.Failure.AuditRequired, cfg.Journal.AuditTimeout, cfg.Journal.AuditConcurrency)
	if cfg.Journal.Store == journalOff {
		p.closeJournal()
	}
}

// closeJournal detaches the journal from the fan-out, lets its queue drain
// and closes it.
func (p *Plugin) closeJournal() {
	p.journalMu.Lock()
	defer p.journalMu.Unlock()
	if p.journal == nil {
		return
	}
	p.events.remove(journalSinkName)
	guarded(func() { _ = p.journal.Close() })
	p.journal = nil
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

// ExchangeInfo is what the host knows about an exchange beyond the engine
// event (transport fields for the journal record).
type ExchangeInfo struct {
	Started  time.Time
	Method   string
	Path     string
	Endpoint string
	Format   string
	Stream   bool
}
