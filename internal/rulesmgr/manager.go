package rulesmgr

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"llm-guard/internal/catalog"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/endpoints"
	"llm-guard/rules"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// Snapshot is immutable after publication. Consumers retain it for a whole flow.
type Snapshot struct {
	Engine    *detect.Engine
	Endpoints *endpoints.Catalog
	Revision  string
	RuleYAML  map[domain.RuleID]string
	// Configured holds the file-defined action of each rule switched from the console.
	Configured map[domain.RuleID]domain.RuleAction
	// Sources tells which layer defines each rule.
	Sources map[domain.RuleID]catalog.Source
}
type Manager struct {
	ruleDir, endpointDir             string
	optionalRules, optionalEndpoints bool
	mu                               sync.Mutex
	current                          atomic.Pointer[Snapshot]
}

// ActionsFile keeps console switches next to the project rules. Its extension
// keeps it out of the YAML overlay layers, so it applies after all of them.
const ActionsFile = "console-actions.json"

type actionsDoc struct {
	Version int                                 `json:"version"`
	Actions map[domain.RuleID]domain.RuleAction `json:"actions"`
}

// ErrUnknownRule reports a switch for a rule absent from the catalog.
var ErrUnknownRule = errors.New("rule is not in the catalog")

func New(dir string, optionalDir bool) (*Manager, error) {
	return NewWithEndpoints(dir, optionalDir, "./endpoints.d", true)
}
func NewWithEndpoints(ruleDir string, optionalRules bool, endpointDir string, optionalEndpoints bool) (*Manager, error) {
	m := &Manager{ruleDir: ruleDir, optionalRules: optionalRules, endpointDir: endpointDir, optionalEndpoints: optionalEndpoints}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}
func (m *Manager) Snapshot() *Snapshot    { return m.current.Load() }
func (m *Manager) Engine() *detect.Engine { return m.Snapshot().Engine }
func directory(path string, optional bool) (fs.FS, error) {
	_, err := os.Stat(path)
	if optional && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return os.DirFS(path), err
}

func (m *Manager) actionsPath() string { return filepath.Join(m.ruleDir, ActionsFile) }

func (m *Manager) readActions() (map[domain.RuleID]domain.RuleAction, error) {
	raw, err := os.ReadFile(m.actionsPath())
	if errors.Is(err, os.ErrNotExist) {
		return map[domain.RuleID]domain.RuleAction{}, nil
	}
	if err != nil {
		return nil, err
	}
	var doc actionsDoc
	if err = json.Unmarshal(raw, &doc); err != nil || doc.Version != 1 {
		return nil, fmt.Errorf("%s: invalid console actions", m.actionsPath())
	}
	for id, a := range doc.Actions {
		if a.Validate() != nil {
			return nil, fmt.Errorf("%s: invalid action for %s", m.actionsPath(), id)
		}
	}
	if doc.Actions == nil {
		doc.Actions = map[domain.RuleID]domain.RuleAction{}
	}
	return doc.Actions, nil
}

// writeActions replaces the file atomically so a crash never leaves half a document.
func (m *Manager) writeActions(actions map[domain.RuleID]domain.RuleAction) error {
	raw, err := json.MarshalIndent(actionsDoc{Version: 1, Actions: actions}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(m.ruleDir, ActionsFile, append(raw, '\n'))
}

func (m *Manager) Reload() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	actions, err := m.readActions()
	if err != nil {
		return err
	}
	next, _, err := m.build(actions)
	if err != nil {
		return err
	}
	m.current.Store(next)
	return nil
}

// SetAction switches one rule at runtime and keeps the switch across restarts.
// Choosing the file-defined action drops the switch. Nothing changes on error.
func (m *Manager) SetAction(id domain.RuleID, action domain.RuleAction) error {
	if err := action.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	actions, err := m.readActions()
	if err != nil {
		return err
	}
	actions[id] = action
	next, configured, err := m.build(actions)
	if err != nil {
		return err
	}
	base, ok := configured[id]
	if !ok {
		return ErrUnknownRule
	}
	if base == action {
		delete(actions, id)
	}
	if err = m.writeActions(actions); err != nil {
		return err
	}
	m.current.Store(next)
	return nil
}

// build compiles a snapshot and reports the file-defined action of every rule.
func (m *Manager) build(actions map[domain.RuleID]domain.RuleAction) (*Snapshot, map[domain.RuleID]domain.RuleAction, error) {
	layers, err := m.layers()
	if err != nil {
		return nil, nil, err
	}
	return m.compile(actions, layers)
}

// compile builds a snapshot from project layers already read.
func (m *Manager) compile(actions map[domain.RuleID]domain.RuleAction, layers []catalog.LayerFile) (*Snapshot, map[domain.RuleID]domain.RuleAction, error) {
	ed, err := directory(m.endpointDir, m.optionalEndpoints)
	if err != nil {
		return nil, nil, err
	}
	c, err := catalog.LoadLayerFiles(rules.FS, layers)
	if err != nil {
		return nil, nil, err
	}
	configured := make(map[domain.RuleID]domain.RuleAction, len(c.Rules))
	switched := map[domain.RuleID]domain.RuleAction{}
	for i, r := range c.Rules {
		configured[r.ID] = r.Action
		// Switches for rules no longer in the catalog wait in the file until they return.
		if a, ok := actions[r.ID]; ok && a != r.Action {
			switched[r.ID] = r.Action
			c.Rules[i].Action = a
		}
	}
	routes, err := endpoints.Load(endpoints.Builtin, ed)
	if err != nil {
		return nil, nil, err
	}
	engine, err := detect.New(c)
	if err != nil {
		return nil, nil, err
	}
	source, err := c.EffectiveYAML()
	if err != nil {
		return nil, nil, err
	}
	h := sha256.New()
	enc := json.NewEncoder(h)
	// Rule order participates in detection precedence.
	for _, r := range c.Rules {
		if err = enc.Encode(source[r.ID]); err != nil {
			return nil, nil, err
		}
	}
	if err = enc.Encode(routes.Entries()); err != nil {
		return nil, nil, err
	}
	return &Snapshot{Engine: engine, Endpoints: routes, Revision: hex.EncodeToString(h.Sum(nil)), RuleYAML: source, Configured: switched, Sources: c.Sources}, configured, nil
}
