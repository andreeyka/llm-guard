package rulesmgr

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/andreeyka/llm-guard/engine/catalog"
	"llm-guard/internal/config"
	"llm-guard/internal/rulebundle"
)

// Only content addresses reach filesystem paths. Versions are publisher-supplied labels.
type bundleRef struct {
	Hash    string `json:"hash"`
	Version string `json:"version"`
}

func (r bundleRef) label(name string) string {
	return fmt.Sprintf("%s@%s (%s)", name, r.Version, r.Hash[:12])
}

type installation struct {
	Current   bundleRef  `json:"current"`
	Previous  *bundleRef `json:"previous,omitempty"`
	Available *bundleRef `json:"available,omitempty"`
	// Seen is the last accepted upstream object. Hold preserves an explicit rollback.
	Hold      bool      `json:"hold,omitempty"`
	Seen      string    `json:"seen"`
	LastFetch time.Time `json:"last_fetch"`
}

type managedSource struct {
	config              config.RemoteConfig
	id, display, update string
	remote              bool
	// Mutable fields below are protected by the manager lock.
	installation
	active   *rulebundle.Artifact
	etag     string
	problem  *Problem
	failedAt time.Time
}

func reference(a *rulebundle.Artifact) bundleRef {
	return bundleRef{Hash: digest([]byte(digest(a.Data) + digest(a.Sig))), Version: a.Bundle.Version}
}

func (m *Manager) packDir() string { return filepath.Join(m.ruleDir, ".packs") }

func (m *Manager) readBundle(s *managedSource, ref bundleRef) (*rulebundle.Artifact, error) {
	raw, err := hex.DecodeString(ref.Hash)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("Некорректный хеш установленного набора.")
	}
	path := filepath.Join(m.packDir(), ref.Hash+".yaml")
	data, err := rulebundle.ReadFile(path, rulebundle.MaxBytes)
	if err != nil {
		return nil, err
	}
	sig, err := rulebundle.ReadFile(path+".sig", rulebundle.MaxSignatureBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	a, err := rulebundle.Verify(s.config.Location, data, sig)
	if err != nil {
		return nil, err
	}
	if reference(a) != ref {
		return nil, errors.New("Установленная копия набора отличается от указанной в installed.json.")
	}
	return a, nil
}

func (m *Manager) storeBundle(a *rulebundle.Artifact) error {
	name := reference(a).Hash + ".yaml"
	if a.Sig != nil {
		if err := writeAtomic(m.packDir(), name+".sig", a.Sig); err != nil {
			return err
		}
	}
	return writeAtomic(m.packDir(), name, a.Data)
}

// The manifest rename commits all sources together, after the new objects exist.
func (m *Manager) saveManifest(replace *managedSource, next installation) error {
	records := make(map[string]installation, len(m.sources))
	for _, s := range m.sources {
		records[s.id] = s.installation
		if s == replace {
			records[s.id] = next
		}
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	dir, err := os.Open(m.packDir())
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = dir.Sync(); err != nil {
		return err
	}
	if err = writeAtomic(m.packDir(), "installed.json", data); err != nil {
		return err
	}
	// The rename has committed even if the filesystem cannot confirm durability.
	if err = dir.Sync(); err != nil {
		slog.Warn("cannot sync rule bundle manifest directory", "error", err)
	}
	return nil
}

func (m *Manager) addSource(c config.RemoteConfig, mode string, remote bool) error {
	display := c.Location.Source
	if u, err := url.Parse(display); err == nil && u.Host != "" {
		u.RawQuery = ""
		u.ForceQuery = false
		display = u.String()
	} else {
		path, err := filepath.Abs(display)
		if err != nil {
			return err
		}
		dir, err := filepath.Abs(m.ruleDir)
		if err != nil {
			return err
		}
		if filepath.Dir(path) == dir {
			name := filepath.Base(path)
			if name == RulesFile || name == ActionsFile {
				return fmt.Errorf("Имя файла %s зарезервировано для консоли.", name)
			}
			m.excluded = append(m.excluded, name)
		}
	}
	m.sources = append(m.sources, &managedSource{config: c, id: digest([]byte(c.Location.Source)), display: display, update: mode, remote: remote})
	return nil
}

func (m *Manager) initSources(packs []config.PackConfig, remote *config.RemoteConfig) error {
	for _, p := range packs {
		if err := m.addSource(p.RemoteConfig, p.Update, false); err != nil {
			return err
		}
	}
	if remote != nil {
		m.remoteOnly = true
		if err := m.addSource(*remote, "auto", true); err != nil {
			return err
		}
	}
	if len(m.sources) == 0 {
		return nil
	}
	path := filepath.Join(m.packDir(), "installed.json")
	data, err := rulebundle.ReadFile(path, rulebundle.MaxBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	records := map[string]installation{}
	if err == nil {
		if err = json.Unmarshal(data, &records); err != nil || records == nil {
			return errors.New("Некорректный файл .packs/installed.json.")
		}
	}
	names := map[string]bool{}
	for _, s := range m.sources {
		record, ok := records[s.id]
		if ok {
			s.active, err = m.readBundle(s, record.Current)
		} else {
			s.active, err = rulebundle.Fetch(context.Background(), nil, s.config.Location, "")
			if err == nil {
				m.bootstrap = true
				record.Current = reference(s.active)
				record.Seen = record.Current.Hash
				record.LastFetch = m.now().UTC()
				s.etag = s.active.ETag
			}
		}
		if err != nil {
			return &catalog.LayerError{File: s.display, Err: err}
		}
		name := s.active.Bundle.Name
		if names[name] {
			return fmt.Errorf("Имя набора %s уже использует другой источник.", name)
		}
		names[name] = true
		s.installation = record
	}
	return nil
}

func (m *Manager) persistBootstrap() error {
	for _, s := range m.sources {
		if err := m.storeBundle(s.active); err != nil {
			return err
		}
	}
	if err := m.saveManifest(nil, installation{}); err != nil {
		return err
	}
	m.bootstrap = false
	return nil
}
