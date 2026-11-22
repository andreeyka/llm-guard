package domain

import (
	"fmt"
	"log/slog"
	"unicode/utf8"
)

const redacted = "[REDACTED]"

// SecretText keeps originals out of implicit formatting and serialization.
// The zero value is safe to log, but is not a valid original for encoding.
type SecretText struct {
	text string
}

func NewSecretText(text string) (SecretText, error) {
	if text == "" || !utf8.ValidString(text) {
		return SecretText{}, &Error{Code: ErrorCodeInvalidInput}
	}
	return SecretText{text: text}, nil
}

// Reveal is the explicit boundary for future HMAC, persistence, and restoration.
func (s SecretText) Reveal() string { return s.text }

func (s SecretText) Format(state fmt.State, verb rune) { fmt.Fprint(state, redacted) }
func (s SecretText) MarshalJSON() ([]byte, error)      { return []byte(`"[REDACTED]"`), nil }
func (s SecretText) LogValue() slog.Value              { return slog.StringValue(redacted) }

// SessionKey wraps supplied key bytes; it never generates keys or entropy.
type SessionKey struct {
	key [32]byte
}

func NewSessionKey(key [32]byte) SessionKey { return SessionKey{key: key} }

// Reveal returns an independent array copy, not mutable backing storage.
func (k SessionKey) Reveal() [32]byte { return k.key }

func (k SessionKey) Format(state fmt.State, verb rune) { fmt.Fprint(state, redacted) }
func (k SessionKey) MarshalJSON() ([]byte, error)      { return []byte(`"[REDACTED]"`), nil }
func (k SessionKey) LogValue() slog.Value              { return slog.StringValue(redacted) }
