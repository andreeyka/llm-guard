package journal

import (
	"errors"
	"log/slog"
)

// MaintenanceError is a sanitized health code, never key material or plaintext.
// A successful full maintenance sweep clears the last failure.
func (s *Store) MaintenanceError() string {
	s.healthMu.RLock()
	defer s.healthMu.RUnlock()
	return s.maintenanceError
}
func (s *Store) clearMaintenance() { s.healthMu.Lock(); s.maintenanceError = ""; s.healthMu.Unlock() }
func (s *Store) reportMaintenance(err error) {
	code := "storage_error"
	switch {
	case errors.Is(err, ErrKeyUnavailable):
		code = "key_unavailable"
	case errors.Is(err, ErrCorrupt):
		code = "authentication_failed"
	case errors.Is(err, ErrRotationRequired):
		code = "rotation_required"
	}
	s.healthMu.Lock()
	changed := s.maintenanceError != code
	s.maintenanceError = code
	s.healthMu.Unlock()
	if changed {
		slog.Error("journal maintenance failed", "code", code)
	}
}
