package rulesmgr

import (
	"errors"
	"io/fs"
	"llm-guard/internal/catalog"
	"llm-guard/internal/detect"
	"llm-guard/rules"
	"os"
	"sync"
	"sync/atomic"
)

type Manager struct {
	dir      string
	optional bool
	mu       sync.Mutex
	engine   atomic.Pointer[detect.Engine]
}

func New(dir string, optionalDir bool) (*Manager, error) {
	m := &Manager{dir: dir, optional: optionalDir}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}
func (m *Manager) Engine() *detect.Engine { return m.engine.Load() }
func (m *Manager) Reload() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var extra fs.FS = os.DirFS(m.dir)
	_, err := os.Stat(m.dir)
	if m.optional && errors.Is(err, os.ErrNotExist) {
		extra = nil
	} else if err != nil {
		return err
	}
	c, err := catalog.LoadLayers(rules.FS, extra)
	if err != nil {
		return err
	}
	e, err := detect.New(c)
	if err != nil {
		return err
	}
	m.engine.Store(e)
	return nil
}
