package rulesmgr

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/rules"
)

var (
	ErrRemotePromotion   = errors.New("Правила загружаются из общего источника. Измените репозиторий и соберите набор заново.")
	ErrTargetChanged     = errors.New("project file changed on disk since load")
	ErrPromotionPreview  = errors.New("preview changed")
	ErrPromotionTarget   = errors.New("invalid project filename")
	ErrPromotionConflict = errors.New("Перенос изменил бы рабочий каталог")
	ErrPromotionReadOnly = errors.New("promotion requires a writable file and directory")
	projectFilename      = regexp.MustCompile(`^[a-z0-9_-][a-z0-9_.-]*\.yaml$`)
)

type promotion struct {
	next          *Snapshot
	before, after []byte
	ids           []rules.RuleID
}

type PromotionPreview struct {
	Patch string
	ETag  string
}

// PromotionPatch previews the same candidate Promote would publish. A nil
// selection means every console rule entry, in its original precedence order.
func (m *Manager) PromotionPatch(target string, ids []rules.RuleID) (PromotionPreview, error) {
	p, err := m.preparePromotion(m.Snapshot(), target, ids)
	if err != nil {
		return PromotionPreview{}, err
	}
	return PromotionPreview{Patch: promotionDiff(target, p.before, p.after), ETag: p.etag(target)}, nil
}

// Bind both file edits: redundant console patches can produce an empty target diff.
func (p *promotion) etag(target string) string {
	parts := []string{target, p.next.in.files[rulesPrefix+target], digest(p.after),
		p.next.in.files[rulesPrefix+RulesFile], optionalHash(p.next.in.console)}
	return strconv.Quote(digest([]byte(strings.Join(parts, "\x00"))))
}

func (m *Manager) preparePromotion(snap *Snapshot, target string, ids []rules.RuleID) (*promotion, error) {
	if m.remoteOnly {
		return nil, ErrRemotePromotion
	}
	in := snap.in
	i, exists := slices.BinarySearchFunc(in.layers, target, func(l rules.LayerFile, name string) int { return strings.Compare(l.Name, name) })
	if target == RulesFile || slices.Contains(m.excluded, target) || (!exists && !projectFilename.MatchString(target)) {
		return nil, ErrPromotionTarget
	}
	var before []byte
	if exists {
		before = in.layers[i].Data
	}
	console, err := m.consoleOf(snap)
	if err != nil {
		return nil, err
	}
	requested := make(map[rules.RuleID]bool, len(ids))
	for _, id := range ids {
		requested[id] = true
	}
	var moved []*yaml.Node
	var selected []rules.RuleID
	var remaining []*yaml.Node
	for _, entry := range console.entries {
		id, _ := entryInfo(entry)
		if ids != nil && !requested[id] {
			remaining = append(remaining, entry)
			continue
		}
		if _, timed := snap.Expires[id]; timed {
			return nil, fmt.Errorf("%w: %s: в %s действует временное переключение для %s", ErrPromotionConflict, target, RulesFile, id)
		}
		if _, ok := snap.Sources[id]; !ok {
			return nil, fmt.Errorf("%w: %s: для записи из %s отсутствует исходное правило %s", ErrPromotionConflict, target, RulesFile, id)
		}
		delete(requested, id)
		moved = append(moved, entry)
		selected = append(selected, id)
	}
	for _, id := range ids {
		if requested[id] {
			return nil, fmt.Errorf("%s: %w", id, ErrNotConsole)
		}
	}
	if len(moved) == 0 {
		return nil, ErrNotConsole
	}
	console.entries = remaining
	after, err := projectWithEntries(before, moved)
	if err != nil {
		return nil, err
	}
	in.console, err = console.encode()
	if err != nil {
		return nil, err
	}
	in.files = maps.Clone(in.files)
	in.layers = slices.Clone(in.layers)
	layer := rules.LayerFile{Name: target, Data: after}
	if exists {
		in.layers[i] = layer
	} else {
		in.layers = slices.Insert(in.layers, i, layer)
	}
	next, err := m.build(in)
	if err != nil {
		var ce *rules.ConfigError
		if errors.As(err, &ce) {
			return nil, fmt.Errorf("%w: %s: проверьте правило %s в слоях %s (поле %s)", ErrPromotionConflict, target, ce.RuleID, strings.Join(snap.Sources[ce.RuleID].Layers, ", "), ce.Field)
		}
		return nil, err
	}
	if next.Revision != snap.Revision {
		for pos, r := range snap.Catalog.Rules {
			if snap.RuleYAML[r.ID] != next.RuleYAML[r.ID] || r.ID != next.Catalog.Rules[pos].ID {
				return nil, fmt.Errorf("%w: %s изменит определение или порядок правила %s (%s)", ErrPromotionConflict, target, r.ID, strings.Join(snap.Sources[r.ID].Layers, ", "))
			}
		}
		return nil, ErrPromotionConflict
	}
	return &promotion{next: next, before: before, after: after, ids: selected}, nil
}

// A rename needs only directory access. Also honor the permissions on the
// existing file and reject links rather than replacing them with regular files.
func writableProjectFile(path, expected string, changed error) (os.FileMode, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if expected == "" {
			return 0600, nil
		}
		return 0, changed
	}
	if err != nil {
		return 0, err
	}
	if expected == "" {
		return 0, changed
	}
	if !info.Mode().IsRegular() {
		return 0, &rules.LayerError{File: filepath.Base(path), Err: ErrPromotionTarget}
	}
	if info.Mode().Perm()&0222 == 0 {
		return 0, &rules.LayerError{File: filepath.Base(path), Err: ErrPromotionReadOnly}
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return 0, err
	}
	return info.Mode().Perm(), f.Close()
}

func installProjectFile(dir, target string, data []byte, mode os.FileMode, expected string, changed error) error {
	staged, err := stageFile(dir, data, mode)
	if err != nil {
		return err
	}
	defer removeStaged(staged)
	path := filepath.Join(dir, target)
	if expected == "" {
		// Link is a create-if-absent operation, even if an editor races this write.
		if err = os.Link(staged, path); errors.Is(err, os.ErrExist) {
			return changed
		}
		if err == nil {
			syncInstalledDir(dir)
		}
		return err
	}
	if err = checkFileHash(path, expected, changed); err != nil {
		return err
	}
	if err := os.Rename(staged, path); err != nil {
		return err
	}
	syncInstalledDir(dir)
	return nil
}

// Check both files after staging the remaining console entries. In particular,
// a checkout racing the first rename must not cost the console its only copy.
func (m *Manager) finishPromotionFiles(next *Snapshot, target, hash string) error {
	return m.installConsole(next, func() error {
		if _, err := writableProjectFile(filepath.Join(m.ruleDir, RulesFile), next.in.files[rulesPrefix+RulesFile], ErrConsoleChanged); err != nil {
			return err
		}
		return checkFileHash(filepath.Join(m.ruleDir, target), hash, &rules.LayerError{File: target, Err: ErrTargetChanged})
	})
}

// Promote installs the project file first so the last copy of a rule always
// survives. A failed console write restores the project file before returning.
func (m *Manager) Promote(target string, ids []rules.RuleID, audit Audit, preview ...string) (err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	defer func() {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) {
			err = fmt.Errorf("%w: %w", ErrPromotionReadOnly, err)
		}
	}()
	snap := m.Snapshot()
	if err := audit.expect(snap); err != nil {
		return err
	}
	p, err := m.preparePromotion(snap, target, ids)
	if err != nil {
		return err
	}
	if len(preview) > 0 && preview[0] != "" && preview[0] != p.etag(target) {
		return ErrPromotionPreview
	}
	path := filepath.Join(m.ruleDir, target)
	consolePath := filepath.Join(m.ruleDir, RulesFile)
	dir, err := os.Open(m.ruleDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0222 == 0 {
		return &rules.LayerError{File: m.ruleDir, Err: ErrPromotionReadOnly}
	}
	consoleHash := snap.in.files[rulesPrefix+RulesFile]
	if _, err = writableProjectFile(consolePath, consoleHash, ErrConsoleChanged); err != nil {
		return err
	}
	if err = checkFileHash(consolePath, consoleHash, ErrConsoleChanged); err != nil {
		return err
	}
	changed := &rules.LayerError{File: target, Err: ErrTargetChanged}
	expected := snap.in.files[rulesPrefix+target]
	mode, err := writableProjectFile(path, expected, changed)
	if err != nil {
		return err
	}
	targetWritten, consoleWritten, remembered := false, false, false
	effects := diskEffects{
		stage: func() error {
			if err := m.rememberPromotion(target, snap, p, audit); err != nil {
				return err
			}
			remembered = true
			if err := dir.Sync(); err != nil {
				return err
			}
			if err := installProjectFile(m.ruleDir, target, p.after, mode, expected, changed); err != nil {
				return err
			}
			targetWritten = true
			if err := dir.Sync(); err != nil {
				return err
			}
			if err := m.finishPromotionFiles(p.next, target, digest(p.after)); err != nil {
				return err
			}
			consoleWritten = true
			p.next.in.files[rulesPrefix+target] = digest(p.after)
			return nil
		},
		rollback: func() error {
			var rollback error
			if consoleWritten {
				rollback = m.restoreConsole(snap, p.next)
			}
			if targetWritten {
				if e := checkFileHash(path, digest(p.after), changed); e != nil {
					return errors.Join(rollback, e)
				}
				if p.before == nil {
					rollback = errors.Join(rollback, os.Remove(path))
				} else {
					rollback = errors.Join(rollback, replaceAtomic(m.ruleDir, target, p.before, mode))
				}
			}
			if remembered && rollback == nil && dir.Sync() == nil {
				m.forgetPromotion()
			}
			return rollback
		},
	}
	if err = m.apply(Change{Trigger: TriggerPromote, Previous: snap, Next: p.next, Audit: audit}, effects); err != nil {
		return err
	}
	logPromotion(target, p.ids, audit)
	m.finishPromotion(dir)
	return nil
}
