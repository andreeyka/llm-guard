package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/config"
	"llm-guard/internal/guard"
	"llm-guard/internal/securefs"
)

// loadEndpoints reads the built-in endpoint table and endpoints.extra_dir.
func loadEndpoints(cfg config.Config) (*endpoints.Catalog, error) {
	if cfg.Endpoints.ExtraDir == nil {
		return endpoints.Load(endpoints.Builtin, nil)
	}
	dir := *cfg.Endpoints.ExtraDir
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("endpoints.extra_dir %s is not a directory", dir)
	}
	c, err := endpoints.Load(endpoints.Builtin, os.DirFS(dir))
	if err != nil {
		return nil, fmt.Errorf("endpoints: %w", err)
	}
	return c, nil
}

// markerKeyFile holds the generated marker key under data_dir.
const markerKeyFile = "marker.key"

// markerKey is LLM_GUARD_PROJECT_KEY, or a key generated once and kept in
// data_dir (owner-only): every mode, including a hot switch to mask mode,
// has a stable marker key without a restart.
func markerKey(project []byte, dataDir string) ([]byte, error) {
	if project != nil {
		return project, nil
	}
	path := filepath.Join(dataDir, markerKeyFile)
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		key, err := config.SecretKey(path, string(trimSpace(data)))
		if err != nil {
			return nil, err
		}
		return key, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := securefs.WriteFile(path, []byte(encodeKey(key)+"\n")); err != nil {
		return nil, err
	}
	return key, nil
}

// hostCapabilities is what the proxy enforces of a policy.
var hostCapabilities = policyctl.HostCapabilities{HostKind: policyctl.HostMITMProxy, SupportsOnUnsupported: true,
	SupportsFileOperations: true, SupportsHostRoutes: true}

// openPolicy opens the control plane under data_dir: policy.db (seeded from
// the bootstrap settings and rule-sets) and the verified rule-set cache. It
// fails closed when no enabled rule-set loads.
func openPolicy(ctx context.Context, cfg config.Config, catalog *endpoints.Catalog) (*policyctl.Controller, error) {
	sec := cfg.Bootstrap.Security()
	var infos []console.EndpointInfo
	for _, e := range catalog.Entries() {
		infos = append(infos, console.EndpointInfo{ID: e.ID, Label: e.URL})
	}
	ctl, err := policyctl.Open(ctx, policyctl.Config{
		DataDir: cfg.DataDir,
		Bootstrap: policyctl.Bootstrap{RuleSets: cfg.RuleSets, Mode: cfg.Bootstrap.Mode, MaskStyle: cfg.Bootstrap.MaskStyle,
			AliasDomain: cfg.Bootstrap.AliasDomain, Security: &sec},
		Host:      hostCapabilities,
		Endpoints: infos,
		Budget:    cfg.Budget(),
		Capture:   policyCapture(cfg),
	})
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return ctl, nil
}

// policyCapture is what compiled policies capture for the journal.
func policyCapture(cfg config.Config) engine.CapturePolicy {
	if !cfg.Journal.Enabled {
		return engine.CapturePolicy{}
	}
	return guard.JournalCapture(cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies)
}

func trimSpace(b []byte) []byte { return bytes.TrimSpace(b) }

func encodeKey(key []byte) string { return base64.StdEncoding.EncodeToString(key) }
