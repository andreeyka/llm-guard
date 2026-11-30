package guard

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/andreeyka/llm-guard/engine"
)

// Credential identity (CPA patch S4c, 09c): after every credential
// selection the host publishes credential_id (cred_ + keyed hash, no
// secret), credential_provider and credential_namespace to after-hooks and
// executors, and host.model.execute* report the credential of the last
// attempt. The history Backend of an exchange is
// "<namespace>#<credential_id>/<engine format>" of the attempt that served it.
const (
	mdCredentialID        = "credential_id"
	mdCredentialNamespace = "credential_namespace"

	// pendingBackend is bound before Mask: a continuation must load its
	// parent before the credential is known. The plugin's StateStore wrapper
	// resolves it per exchange (credentialStore).
	pendingBackend = "cliproxy-credential-pending"
)

// credentialIdentity mirrors pluginapi.CredentialIdentity of the patched SDK.
type credentialIdentity struct {
	ID        string `json:"id"`
	Provider  string `json:"provider"`
	Namespace string `json:"namespace"`
	Attempt   int    `json:"attempt,omitempty"`
}

func (c *credentialIdentity) backend(wf wireFormat) string {
	if c == nil || c.ID == "" || c.Namespace == "" {
		return ""
	}
	return c.Namespace + "#" + c.ID + "/" + string(wf.Engine)
}

func credentialFromMetadata(md map[string]any) *credentialIdentity {
	id, ns := mdString(md, mdCredentialID), mdString(md, mdCredentialNamespace)
	if id == "" || ns == "" {
		return nil
	}
	return &credentialIdentity{ID: id, Namespace: ns}
}

// History identity sources reported on the status page.
const (
	identityHost   = "host"   // credential attested by CPA (patch S4c)
	identityManual = "manual" // history.backend: operator attestation, stock CPA
	identityNone   = "none"   // no continuity
)

var (
	errNoServedBackend    = errors.New("history: the serving credential is unknown")
	errAmbiguousParent    = errors.New("history: the parent response exists under several credentials")
	errCredentialMismatch = errors.New("history: continuation served by another credential")
)

type entryCtxKey struct{}

func entryFrom(ctx context.Context) *entry {
	e, _ := ctx.Value(entryCtxKey{}).(*entry)
	return e
}

// historyRoute is the per-exchange history binding, guarded by entry.mu.
type historyRoute struct {
	parent string // Backend the parent response was found under
	served string // Backend of the attempt that served the exchange
	source string // identityHost or identityManual for served
}

// serve records the credential of the current (latest) attempt. It reports
// false when a continuation is served by another credential than its
// parent: by contract that is a terminal refusal, never a silent switch.
func (e *entry) serve(backend, source string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.history.served, e.history.source = backend, source
	return e.history.parent == "" || e.history.parent == backend
}

func (e *entry) route() historyRoute {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.history
}

// credentialStore wraps the configured StateStore for CPA. Exchanges are
// bound to pendingBackend before Mask; the wrapper maps it per exchange:
//
//   - Load finds the parent among the attested Backends of this format
//     (exactly one hit, never a guess) and pins it as the exchange's parent;
//   - Publish and Renew use the Backend of the attempt that served the
//     exchange and refuse a continuation served by another credential.
//
// Attested Backends are non-secret (namespace + keyed hash) and are
// remembered in data_dir/history-backends so continuations work after a
// restart with a durable store.
type credentialStore struct {
	inner  engine.StateStore
	manual string // history.backend, or ""
	path   string

	mu    sync.Mutex
	known map[string]struct{}
}

func newCredentialStore(inner engine.StateStore, dataDir, manual string) (*credentialStore, error) {
	s := &credentialStore{inner: inner, manual: manual, path: filepath.Join(dataDir, "history-backends"), known: map[string]struct{}{}}
	b, err := os.ReadFile(s.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			s.known[line] = struct{}{}
		}
	}
	return s, nil
}

func (s *credentialStore) candidates(format string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for b := range s.known {
		if strings.HasSuffix(b, "/"+format) {
			out = append(out, b)
		}
	}
	sort.Strings(out)
	if s.manual != "" {
		out = append(out, s.manual+"/"+format)
	}
	return out
}

// remember persists a newly attested Backend (atomic rewrite, 0600).
func (s *credentialStore) remember(backend string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.known[backend]; ok || strings.HasPrefix(backend, s.manual+"/") && s.manual != "" {
		return nil
	}
	s.known[backend] = struct{}{}
	lines := make([]string, 0, len(s.known))
	for b := range s.known {
		lines = append(lines, b)
	}
	sort.Strings(lines)
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".history-backends-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

func (s *credentialStore) Load(ctx context.Context, scope engine.Scope, id string) (engine.StateSnapshot, bool, error) {
	e := entryFrom(ctx)
	if scope.Backend != pendingBackend || e == nil {
		return s.inner.Load(ctx, scope, id)
	}
	var (
		found  engine.StateSnapshot
		hitsAt []string
	)
	for _, b := range s.candidates(string(e.format.Engine)) {
		sc := scope
		sc.Backend = b
		snap, ok, err := s.inner.Load(ctx, sc, id)
		if err != nil {
			return engine.StateSnapshot{}, false, err
		}
		if ok {
			found, hitsAt = snap, append(hitsAt, b)
		}
	}
	switch len(hitsAt) {
	case 0:
		return engine.StateSnapshot{}, false, nil
	case 1:
		e.mu.Lock()
		e.history.parent = hitsAt[0]
		e.mu.Unlock()
		return found, true, nil
	}
	return engine.StateSnapshot{}, false, errAmbiguousParent
}

// servedBackend is the Backend to persist under, or an error.
func (s *credentialStore) servedBackend(e *entry) (string, error) {
	r := e.route()
	switch {
	case r.served == "":
		return "", errNoServedBackend
	case r.parent != "" && r.parent != r.served:
		return "", errCredentialMismatch
	}
	return r.served, nil
}

func (s *credentialStore) Publish(ctx context.Context, scope engine.Scope, id string, snap engine.StateSnapshot) error {
	e := entryFrom(ctx)
	if scope.Backend != pendingBackend || e == nil {
		return s.inner.Publish(ctx, scope, id, snap)
	}
	b, err := s.servedBackend(e)
	if err != nil {
		return err
	}
	scope.Backend = b
	if err := s.inner.Publish(ctx, scope, id, snap); err != nil {
		return err
	}
	return s.remember(b)
}

func (s *credentialStore) Renew(ctx context.Context, scope engine.Scope, parentID, completedID string, parent engine.StateSnapshot) error {
	e := entryFrom(ctx)
	if scope.Backend != pendingBackend || e == nil {
		return s.inner.Renew(ctx, scope, parentID, completedID, parent)
	}
	b, err := s.servedBackend(e)
	if err != nil {
		return err
	}
	scope.Backend = b
	return s.inner.Renew(ctx, scope, parentID, completedID, parent)
}
