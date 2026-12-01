package rulesmgr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/console/rulebundle"
	"github.com/andreeyka/llm-guard/engine/rules"
)

var ErrPackPreview = errors.New("Набор или каталог изменился. Просмотрите изменения заново.")

type PackStatus struct {
	ID        string     `json:"id"`
	Source    string     `json:"source"`
	Name      string     `json:"name"`
	Version   string     `json:"version"`
	Signed    bool       `json:"signed"`
	Update    string     `json:"update"`
	Previous  string     `json:"previous,omitempty"`
	Available string     `json:"available,omitempty"`
	LastFetch *time.Time `json:"last_fetch,omitempty"`
	Error     *Problem   `json:"error,omitempty"`
}

func (s *managedSource) trigger() Trigger {
	if s.remote {
		return TriggerRemote
	}
	return TriggerPack
}

func (m *Manager) bundleStatus(out *Status) {
	diskFailure := out.Error != nil
	for _, s := range m.sources {
		v := PackStatus{ID: s.id, Source: s.display, Update: s.update, Error: s.problem}
		if s.active != nil {
			v.Name = s.active.Bundle.Name
			v.Version = s.Current.Version
			v.Signed = s.active.Sig != nil
		}
		if !s.LastFetch.IsZero() {
			t := s.LastFetch
			v.LastFetch = &t
		}
		if s.Previous != nil {
			v.Previous = s.Previous.Version
		}
		if s.Available != nil {
			v.Available = s.Available.Version
		}
		if !diskFailure && s.problem != nil && (out.Error == nil || s.failedAt.After(out.AttemptAt)) {
			out.Error = s.problem
			out.AttemptAt = s.failedAt
			out.AttemptBy = s.trigger()
		}
		if s.remote {
			out.Remote = &v
		} else {
			out.Packs = append(out.Packs, v)
		}
	}
}

func (m *Manager) bundleLayers(replace *managedSource, candidate *rulebundle.Artifact) []rules.LayerFile {
	var layers []rules.LayerFile
	for _, s := range m.sources {
		a := s.active
		if s == replace {
			a = candidate
		}
		label := a.Bundle.Name + "@" + a.Bundle.Version
		for _, f := range a.Bundle.Files {
			l := rules.LayerFile{Name: label + "/" + f.Name, Data: []byte(f.Content)}
			if !s.remote {
				l.Pack = label
			}
			layers = append(layers, l)
		}
	}
	return layers
}

func (m *Manager) buildBundle(s *managedSource, a *rulebundle.Artifact) (*Snapshot, error) {
	if a.Bundle.Name != s.active.Bundle.Name {
		return nil, errors.New("Имя набора отличается от установленного.")
	}
	in := m.Snapshot().in
	in.bundles = m.bundleLayers(s, a)
	return m.build(in)
}

func (m *Manager) setSourceProblem(s *managedSource, err error) {
	prev := s.problem
	s.problem = Describe(err)
	if err != nil {
		s.failedAt = m.now().UTC()
		if s.problem.File == "" {
			s.problem.File = s.display
		}
		if prev == nil || *prev != *s.problem {
			slog.Warn("rule bundle update failed", "trigger", s.trigger(), "file", s.problem.File, "rule", s.problem.Rule, "field", s.problem.Field)
			m.reportProblem(s.problem)
		}
	} else if prev != nil {
		m.reportProblem(nil)
	}
}

// Download outside the writer lock. Compile against the latest published inputs.
func (m *Manager) refreshSource(ctx context.Context, s *managedSource) {
	m.mu.Lock()
	etag := s.etag
	m.mu.Unlock()
	a, err := rulebundle.Fetch(ctx, nil, s.config.Location, etag)
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if err == nil {
		err = m.acceptSource(s, a)
		if err == nil && a != nil {
			s.etag = a.ETag
		}
	}
	m.setSourceProblem(s, err)
}

func (m *Manager) acceptSource(s *managedSource, a *rulebundle.Artifact) error {
	next := s.installation
	next.LastFetch = m.now().UTC()
	if a == nil { // HTTP 304
		return m.commitInstallation(s, next, nil, nil, Audit{})
	}
	ref := reference(a)
	if ref.Hash == s.Seen && (ref.Hash == s.Current.Hash || s.update == "manual" || s.Hold) {
		return m.commitInstallation(s, next, nil, nil, Audit{})
	}
	next.Seen = ref.Hash
	next.Hold = false
	if ref.Hash == s.Current.Hash {
		next.Available = nil
		return m.commitInstallation(s, next, nil, nil, Audit{})
	}
	candidate, err := m.buildBundle(s, a)
	if err != nil {
		return err
	}
	if err = m.storeBundle(a); err != nil {
		return err
	}
	if s.update == "manual" {
		next.Available = &ref
		return m.commitInstallation(s, next, nil, nil, Audit{})
	}
	previous := s.Current
	next.Previous = &previous
	next.Available = nil
	next.Current = ref
	return m.commitInstallation(s, next, a, candidate, Audit{})
}

func (m *Manager) commitInstallation(s *managedSource, next installation, a *rulebundle.Artifact, candidate *Snapshot, audit Audit) error {
	if candidate == nil {
		if err := m.saveManifest(s, next); err != nil {
			return err
		}
		s.installation = next
		return nil
	}
	before := s.Current
	previousInstallation, previousActive := s.installation, s.active
	saved := false
	effects := diskEffects{
		stage: func() error {
			if err := m.saveManifest(s, next); err != nil {
				return err
			}
			saved = true
			s.installation, s.active = next, a
			return nil
		},
		rollback: func() error {
			if !saved {
				return nil
			}
			s.installation, s.active = previousInstallation, previousActive
			return m.saveManifest(s, previousInstallation)
		},
	}
	if err := m.apply(Change{Previous: m.Snapshot(), Next: candidate, Trigger: s.trigger(), Audit: audit, BundleBefore: before.label(a.Bundle.Name), BundleAfter: next.Current.label(a.Bundle.Name)}, effects); err != nil {
		return err
	}
	slog.Info("rule bundle applied", "trigger", s.trigger(), "name", a.Bundle.Name, "version", a.Bundle.Version, "actor", audit.Actor)
	return nil
}

func (m *Manager) pack(source string) (*managedSource, error) {
	for _, s := range m.sources {
		if !s.remote && (s.id == source || s.config.Location.Source == source) {
			return s, nil
		}
	}
	return nil, errors.New("Набор не найден.")
}

func (m *Manager) packCandidate(s *managedSource, rollback bool) (*rulebundle.Artifact, *Snapshot, string, error) {
	ref := s.Available
	if rollback {
		ref = s.Previous
	}
	if ref == nil {
		return nil, nil, "", errors.New("Выбранная версия набора недоступна.")
	}
	a, err := m.readBundle(s, *ref)
	if err != nil {
		return nil, nil, "", err
	}
	next, err := m.buildBundle(s, a)
	if err != nil {
		return nil, nil, "", err
	}
	// Include both releases even for metadata-only changes to the effective catalog.
	token := digest([]byte(fmt.Sprintf("%s:%t:%s:%s:%s:%s", s.id, rollback, s.Current.Hash, ref.Hash, m.Snapshot().Revision, next.Revision)))
	return a, next, token, nil
}

func (m *Manager) PreviewPack(source string, rollback bool) (before, after *Snapshot, token string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.pack(source)
	if err != nil {
		return nil, nil, "", err
	}
	_, after, token, err = m.packCandidate(s, rollback)
	return m.Snapshot(), after, token, err
}

func (m *Manager) ChangePack(source string, rollback bool, token string, audit Audit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := audit.expect(m.Snapshot()); err != nil {
		return err
	}
	s, err := m.pack(source)
	if err != nil {
		return err
	}
	if (rollback && s.Previous == nil) || (!rollback && s.Available == nil) {
		return ErrPackPreview
	}
	a, candidate, expected, err := m.packCandidate(s, rollback)
	if err != nil {
		m.setSourceProblem(s, err)
		return err
	}
	if token != expected {
		return ErrPackPreview
	}
	next := s.installation
	prev := s.Current
	next.Hold = rollback
	next.Current = reference(a)
	next.Previous = &prev
	if rollback && s.Seen == prev.Hash {
		next.Available = &prev
	} else if !rollback || (next.Available != nil && next.Available.Hash == next.Current.Hash) {
		next.Available = nil
	}
	err = m.commitInstallation(s, next, a, candidate, audit)
	if err != nil {
		m.setSourceProblem(s, err)
	}
	return err
}

// RunSources polls independently of file watching. A slow upstream delays only itself.
func (m *Manager) RunSources(ctx context.Context) {
	var wg sync.WaitGroup
	for _, s := range m.sources {
		wg.Go(func() {
			defer func() {
				if recover() != nil {
					slog.Error("rule source refresh panicked", "trigger", s.trigger(), "source", s.display)
				}
			}()
			every := time.Duration(s.config.Interval)
			timer := time.NewTimer(every)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
				m.refreshSourceSafe(ctx, s)
				timer.Reset(every)
			}
		})
	}
	wg.Wait()
}

func (m *Manager) refreshSourceSafe(ctx context.Context, s *managedSource) {
	defer func() {
		if recover() != nil {
			slog.Error("rule source refresh panicked", "trigger", s.trigger(), "source", s.display)
		}
	}()
	m.refreshSource(ctx, s)
}
