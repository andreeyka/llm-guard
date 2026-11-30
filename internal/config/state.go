package config

import (
	"errors"
	"path/filepath"
	"time"
)

// Values of state.store.
const (
	// StoreMemory keeps replacement history in process memory; it is lost
	// on restart.
	StoreMemory = "memory"
	// StoreSQLite keeps it encrypted in a SQLite file (console/store),
	// keyed by LLM_GUARD_HISTORY_KEY and LLM_GUARD_HISTORY_INDEX_KEY.
	StoreSQLite = "sqlite"
)

// DefaultTenant is the history namespace of a proxy that names none.
const DefaultTenant = "default"

// StateConfig places the replacement history that continuations of OpenAI
// Responses and Claude threads restore from.
type StateConfig struct {
	TTL time.Duration `yaml:"session_ttl"`
	// Tenant is the stable project namespace of the history. It is never
	// derived from the project key, so rotating the key keeps the history
	// namespace; proxies sharing one history file share it only when they
	// name the same tenant.
	Tenant string `yaml:"tenant"`
	Store  string `yaml:"store"`
	// Path is the SQLite file of store: sqlite. Its directory must be
	// owner-only; the file is created 0600.
	Path string `yaml:"path"`
}

func (s StateConfig) validate() error {
	switch {
	case s.TTL <= 0:
		return errors.New("state.session_ttl must be positive")
	case s.Tenant == "" || len(s.Tenant) > 128:
		return errors.New("state.tenant must be 1 to 128 bytes")
	case s.Store == StoreMemory && s.Path != "":
		return errors.New("state.path applies only to store: sqlite")
	case s.Store == StoreSQLite && (s.Path == "" || filepath.Base(s.Path) == "."):
		return errors.New("state.store: sqlite requires state.path")
	case s.Store != StoreMemory && s.Store != StoreSQLite:
		return errors.New("state.store must be memory or sqlite")
	}
	return nil
}
