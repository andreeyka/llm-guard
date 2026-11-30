package rulesmgr

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
)

const promotionFile = ".console-promotion.json"

// Two renames cannot be atomic together. Fingerprints authorize finishing
// exactly the reviewed console edit if the process stops between renames.
type pendingPromotion struct {
	Target                 string
	OldTarget, NewTarget   string
	OldConsole, NewConsole string
	IDs                    []domain.RuleID
	Audit                  Audit
}

func optionalHash(data []byte) string {
	if data == nil {
		return ""
	}
	return digest(data)
}

func (m *Manager) rememberPromotion(target string, before *Snapshot, p *promotion, audit Audit) error {
	record := pendingPromotion{Target: target, OldTarget: optionalHash(p.before), NewTarget: digest(p.after),
		OldConsole: before.in.files[rulesPrefix+RulesFile], NewConsole: optionalHash(p.next.in.console), IDs: p.ids, Audit: audit}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return writeAtomic(m.ruleDir, promotionFile, data)
}

func (m *Manager) forgetPromotion() {
	if err := os.Remove(filepath.Join(m.ruleDir, promotionFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("could not remove completed promotion record", "error", err)
	}
}

// Keep the record until the console rename is durable.
func (m *Manager) finishPromotion(dir *os.File) {
	if err := dir.Sync(); err != nil {
		slog.Warn("promotion recovery record retained", "error", err)
		return
	}
	m.forgetPromotion()
}

func (m *Manager) recoverPromotion(in *inputs) error {
	data, err := os.ReadFile(filepath.Join(m.ruleDir, promotionFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var record pendingPromotion
	if err := json.Unmarshal(data, &record); err != nil {
		return &catalog.LayerError{File: promotionFile, Err: err}
	}
	target, console := in.files[rulesPrefix+record.Target], in.files[rulesPrefix+RulesFile]
	if target != record.NewTarget || console != record.OldConsole || target == "" || console == "" {
		// Never replay over a hand edit. Discard a completed or unstarted record.
		if !m.readOnly {
			switch {
			case target == record.NewTarget && console == record.NewConsole:
				logPromotion(record.Target, record.IDs, record.Audit)
				m.forgetPromotion()
			case target == record.OldTarget && console == record.OldConsole:
				m.forgetPromotion()
			}
		}
		return nil
	}
	doc, err := parseConsole(in.console)
	if err != nil {
		return err
	}
	selected := make(map[domain.RuleID]bool, len(record.IDs))
	for _, id := range record.IDs {
		selected[id] = true
	}
	doc.entries = slices.DeleteFunc(doc.entries, func(entry *yaml.Node) bool {
		id, _ := entryInfo(entry)
		return selected[id]
	})
	candidate, err := doc.encode()
	if err != nil {
		return err
	}
	if optionalHash(candidate) != record.NewConsole {
		return fmt.Errorf("%s: console content differs from the prepared promotion", promotionFile)
	}
	in.console = candidate
	if m.readOnly {
		return nil
	}
	next, err := m.build(*in)
	if err != nil {
		return err
	}
	dir, err := os.Open(m.ruleDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = m.finishPromotionFiles(next, record.Target, target); err != nil {
		return err
	}
	logPromotion(record.Target, record.IDs, record.Audit)
	m.finishPromotion(dir)
	return nil
}

func logPromotion(target string, ids []domain.RuleID, audit Audit) {
	slog.Info("console rules promoted", "trigger", TriggerPromote, "target", target, "rules", ids, "actor", audit.Actor, "reason", audit.Reason, "remote", audit.Remote)
}
