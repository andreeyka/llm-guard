package rulesmgr

import (
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/andreeyka/llm-guard/console/rulebundle"
)

// Sources names the inputs of a manager.
type Sources struct {
	RuleDir           string
	OptionalRules     bool
	EndpointDir       string
	OptionalEndpoints bool
	Packs             []rulebundle.Pack
	Remote            *rulebundle.Remote
}

// Prepare builds the first catalog without publishing it or notifying listeners.
// The caller must close the returned transaction, including on failure.
func Prepare(s Sources, listeners ...func(Change)) (*Manager, *ReloadTx, error) {
	m := &Manager{ruleDir: s.RuleDir, optionalRules: s.OptionalRules, endpointDir: s.EndpointDir, optionalEndpoints: s.OptionalEndpoints, now: time.Now, listeners: listeners}
	if err := m.initRevisionSalt(); err != nil {
		return nil, nil, err
	}
	if err := m.initSources(s.Packs, s.Remote); err != nil {
		return nil, nil, err
	}
	tx := m.BeginReload(TriggerStartup)
	if tx.diskErr != nil {
		tx.Close()
		return nil, nil, tx.diskErr
	}
	return m, tx, nil
}

// diskEffects owns rollback of only its own writes, never external edits.
type diskEffects struct{ stage, rollback func() error }

// ReloadTx holds the manager lock until Close. Call Stage, Commit, Close in
// that order on the initiating goroutine. Close alone aborts without a trace.
// The publisher is bypassed: Commit's apply callback replaces it.
type ReloadTx struct {
	stageErr                                    error
	rollbackFailed                              bool
	m                                           *Manager
	next                                        *Snapshot
	changes                                     []Change
	effects                                     diskEffects
	diskErr                                     error
	files                                       map[string]string
	trigger                                     Trigger
	expiryFailure                               bool
	migrated                                    bool
	ownsLock, staged, committed, closed, failed bool
}

// BeginReload rereads the disk catalog without publication or status changes.
// It holds m.mu until Close; a disk error falls back to the running snapshot.
func (m *Manager) BeginReload(trigger Trigger) (tx *ReloadTx) {
	m.mu.Lock()
	defer func() {
		// No transaction owns the lock if catalog preparation panics before
		// returning its handle. Let the caller recover after releasing it.
		if tx == nil {
			m.mu.Unlock()
		}
	}()
	tx = m.prepareReload(trigger, Audit{})
	tx.ownsLock = true
	return tx
}

func (m *Manager) prepareReload(trigger Trigger, audit Audit) *ReloadTx {
	tx := &ReloadTx{m: m, trigger: trigger}
	in, legacy, err := m.readInputs()
	if err == nil && !m.remoteOnly {
		err = m.recoverPromotion(&in)
	}
	var loaded, next *Snapshot
	if err == nil {
		loaded, err = m.build(in)
	}
	if err == nil && legacy != nil {
		loaded, err = m.migrateActions(loaded, legacy)
	}
	if err == nil {
		next, err = m.expiredSnapshot(loaded)
		tx.expiryFailure = err != nil
	}
	// These are recovery/cache effects independent of accepting this candidate.
	if err == nil && m.bootstrap && !m.readOnly {
		err = m.persistBootstrap()
	}
	tx.files, tx.diskErr = in.files, err
	if err != nil {
		tx.next = m.Snapshot()
		return tx
	}
	tx.next = next
	tx.changes = []Change{{Trigger: trigger, Previous: m.Snapshot(), Next: loaded, Audit: audit}}
	if next != loaded {
		tx.changes = append(tx.changes, expiryChange(loaded, next))
	}
	if !m.readOnly && (next != loaded || legacy != nil) {
		tx.migrated = legacy != nil
		// Preserve the actual disk bytes, which may differ from the running catalog.
		before := &Snapshot{in: in}
		wrote, removed := false, false
		tx.effects = diskEffects{
			stage: func() error {
				if err := m.writeConsole(next); err != nil {
					tx.expiryFailure = next != loaded
					return err
				}
				wrote = true
				if legacy != nil {
					path := filepath.Join(m.ruleDir, ActionsFile)
					if err := checkFileHash(path, digest(legacy), ErrConsoleChanged); err != nil {
						return err
					}
					if err := os.Remove(path); err != nil {
						return err
					}
					removed = true
					syncInstalledDir(m.ruleDir)
					delete(next.in.files, rulesPrefix+ActionsFile)
				}
				return nil
			},
			rollback: func() error {
				var err error
				if wrote {
					err = m.restoreConsole(before, next)
					wrote = false
				}
				if removed {
					path := filepath.Join(m.ruleDir, ActionsFile)
					if e := checkFileHash(path, "", ErrConsoleChanged); e != nil {
						err = errors.Join(err, e)
					} else {
						err = errors.Join(err, writeAtomic(m.ruleDir, ActionsFile, legacy))
					}
					removed = false
				}
				return err
			},
		}
	}
	return tx
}

// Snapshot returns the candidate after expiry cleanup, or the running snapshot
// when DiskErr is non-nil.
func (tx *ReloadTx) Snapshot() *Snapshot { return tx.next }

// DiskErr is recorded as a failed reload attempt only after a successful commit.
func (tx *ReloadTx) DiskErr() error { return tx.diskErr }

var errTxState = errors.New("rules transaction is closed, failed, or out of order")

// Stage performs reversible disk effects. A failure rolls them back and leaves
// the transaction eligible only for Close or an explicit Fallback.
func (tx *ReloadTx) Stage() error {
	if tx.closed || tx.failed || tx.committed || tx.staged {
		return errTxState
	}
	tx.staged = true
	if tx.effects.stage != nil {
		if err := tx.effects.stage(); err != nil {
			tx.failed = true
			tx.stageErr = err
			rollbackErr := tx.rollback()
			tx.rollbackFailed = rollbackErr != nil
			return errors.Join(err, rollbackErr)
		}
	}
	return nil
}

// Fallback discards a disk candidate after a failed Stage and successful
// rollback, retaining the manager lock. Snapshot becomes the running catalog;
// the caller must prepare its policy again, then Stage, Commit and Close.
// The stage error is recorded only on committed Close, just like a read error.
// Startup transactions and failures with an incomplete rollback cannot fall back.
func (tx *ReloadTx) Fallback() error {
	if tx.closed || tx.committed || !tx.failed || tx.stageErr == nil || tx.rollbackFailed || tx.m.Snapshot() == nil {
		return errTxState
	}
	tx.next = tx.m.Snapshot()
	tx.diskErr = tx.stageErr
	tx.stageErr = nil
	tx.changes, tx.effects = nil, diskEffects{}
	tx.failed, tx.migrated = false, false
	return nil
}

func (tx *ReloadTx) rollback() error {
	if tx.staged && tx.effects.rollback != nil {
		tx.staged = false
		return tx.effects.rollback()
	}
	tx.staged = false
	return nil
}

// Commit only publishes memory on success; apply must not perform I/O.
func (tx *ReloadTx) Commit(apply func() error) error {
	if tx.closed || tx.failed || tx.committed || !tx.staged || tx.next == nil {
		return errTxState
	}
	if apply != nil {
		if err := apply(); err != nil {
			tx.failed = true
			return errors.Join(err, tx.rollback())
		}
	}
	tx.m.current.Store(tx.next)
	for _, c := range tx.changes {
		if c.Applied != nil {
			*c.Applied = tx.next.Revision
		}
	}
	tx.committed = true
	return nil
}

// problemLogAttrs returns structured slog attributes for a reload or expiry
// failure without exposing rule patterns, YAML snippets, or ConfigError.Detail.
func problemLogAttrs(p *Problem, err error) []any {
	var attrs []any
	if p != nil {
		attrs = append(attrs, "kind", p.Kind, "file", p.File, "rule", p.Rule, "field", p.Field)
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		attrs = append(attrs, "op", pathErr.Op, "path", pathErr.Path, "os_err", pathErr.Err)
	}
	return attrs
}

func (tx *ReloadTx) recordDiskError() {
	m := tx.m
	m.retryExpiryReload = ""
	if tx.expiryFailure {
		m.retryExpiryReload = tx.trigger
		m.setExpiryError(tx.diskErr, tx.files)
		return
	}
	m.failed(tx.trigger, tx.files, tx.diskErr)
	p := Describe(tx.diskErr)
	m.reportProblem(p)
	attrs := append([]any{"trigger", tx.trigger}, problemLogAttrs(p, tx.diskErr)...)
	slog.Warn("rules not reloaded, the running catalog stays", attrs...)
}

// Close completes notifications outside the plugin admission gate, then
// releases m.mu. An aborted transaction changes no status or listeners.
func (tx *ReloadTx) Close() {
	if tx.closed {
		return
	}
	tx.closed = true
	if tx.ownsLock {
		defer tx.m.mu.Unlock()
	}
	if !tx.committed {
		if err := tx.rollback(); err != nil {
			slog.Error("rules transaction rollback failed", "error", err)
		}
		return
	}
	if tx.diskErr != nil {
		tx.recordDiskError()
		return
	}
	if tx.trigger != "" {
		tx.m.retryExpiryReload = ""
		tx.m.setExpiryError(nil, nil)
	}
	for _, c := range tx.changes {
		tx.m.recordChange(c)
	}
	if tx.migrated {
		slog.Info("console switches moved into the console rules file", "from", ActionsFile, "to", RulesFile)
	}
	if tx.trigger != "" {
		previous := tx.changes[0].Previous
		if previous == nil || previous.Revision != tx.next.Revision {
			slog.Info("rules loaded", "trigger", tx.trigger, "rules", len(tx.next.Catalog.Rules), "revision", tx.next.Revision[:12])
		}
	}
}

func (m *Manager) consoleEffects(previous, next *Snapshot) diskEffects {
	if m.readOnly {
		return diskEffects{}
	}
	// Files is mutable during staging; never mutate a published snapshot.
	next.in.files = maps.Clone(next.in.files)
	wrote := false
	return diskEffects{stage: func() error { err := m.writeConsole(next); wrote = err == nil; return err }, rollback: func() error {
		if !wrote {
			return nil
		}
		wrote = false
		return m.restoreConsole(previous, next)
	}}
}
