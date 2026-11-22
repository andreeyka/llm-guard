package rulesmgr

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"llm-guard/internal/catalog"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/endpoints"
	"llm-guard/rules"
	"os"
	"sync"
	"sync/atomic"
)

// Snapshot is immutable after publication. Consumers retain it for a whole flow.
type Snapshot struct {
	Engine    *detect.Engine
	Endpoints *endpoints.Catalog
	Revision  string
	RuleYAML  map[domain.RuleID]string
}
type Manager struct {
	ruleDir, endpointDir             string
	optionalRules, optionalEndpoints bool
	mu                               sync.Mutex
	current                          atomic.Pointer[Snapshot]
}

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
func (m *Manager) Reload() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rd, err := directory(m.ruleDir, m.optionalRules)
	if err != nil {
		return err
	}
	ed, err := directory(m.endpointDir, m.optionalEndpoints)
	if err != nil {
		return err
	}
	c, err := catalog.LoadLayers(rules.FS, rd)
	if err != nil {
		return err
	}
	routes, err := endpoints.Load(endpoints.Builtin, ed)
	if err != nil {
		return err
	}
	engine, err := detect.New(c)
	if err != nil {
		return err
	}
	source, err := c.EffectiveYAML()
	if err != nil {
		return err
	}
	h := sha256.New()
	enc := json.NewEncoder(h)
	// Rule order participates in detection precedence.
	for _, r := range c.Rules {
		if err = enc.Encode(source[r.ID]); err != nil {
			return err
		}
	}
	if err = enc.Encode(routes.Entries()); err != nil {
		return err
	}
	m.current.Store(&Snapshot{Engine: engine, Endpoints: routes, Revision: hex.EncodeToString(h.Sum(nil)), RuleYAML: source})
	return nil
}
