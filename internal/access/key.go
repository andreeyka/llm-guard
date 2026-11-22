// Package access authenticates the public proxy and console and limits where
// the proxy may connect.
package access

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log/slog"
)

// MinKeyBytes is the shortest accepted key: 256 random bits, as produced by
// `openssl rand -hex 32`.
const MinKeyBytes = 32

const redacted = "[REDACTED]"

// Key is a shared secret presented in hex. It is compared by digest in
// constant time and never printed.
type Key struct {
	raw    []byte
	digest [sha256.Size]byte
}

// ParseKey decodes a hex key named by variable for error messages.
func ParseKey(variable, value string) (Key, error) {
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) < MinKeyBytes {
		return Key{}, fmt.Errorf("%s requires at least %d random bytes in hex, e.g. openssl rand -hex 32", variable, MinKeyBytes)
	}
	return KeyFromBytes(raw), nil
}

// KeyFromBytes wraps raw key bytes, for comparing against other secrets.
func KeyFromBytes(raw []byte) Key {
	return Key{raw: append([]byte(nil), raw...), digest: sha256.Sum256(raw)}
}

// Match reports whether a presented hex value equals the key.
func (k Key) Match(presented string) bool {
	if len(k.raw) == 0 {
		return false
	}
	raw, err := hex.DecodeString(presented)
	if err != nil {
		return false
	}
	d := sha256.Sum256(raw)
	return subtle.ConstantTimeCompare(d[:], k.digest[:]) == 1
}

// Equal reports whether two keys hold the same bytes.
func (k Key) Equal(o Key) bool {
	return len(k.raw) > 0 && subtle.ConstantTimeCompare(k.digest[:], o.digest[:]) == 1
}

// Derive returns a subkey for one purpose, such as signing console cookies.
func (k Key) Derive(label string) []byte {
	m := hmac.New(sha256.New, k.raw)
	m.Write([]byte(label))
	return m.Sum(nil)
}

func (k Key) String() string                    { return redacted }
func (k Key) GoString() string                  { return redacted }
func (k Key) Format(state fmt.State, verb rune) { fmt.Fprint(state, redacted) }
func (k Key) LogValue() slog.Value              { return slog.StringValue(redacted) }
func (k Key) MarshalJSON() ([]byte, error)      { return []byte(`"` + redacted + `"`), nil }
func (k Key) MarshalText() ([]byte, error)      { return []byte(redacted), nil }
