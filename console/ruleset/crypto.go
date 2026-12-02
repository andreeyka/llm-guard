package ruleset

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Key prefixes of the text encodings of Ed25519 keys.
const (
	PrivateKeyPrefix = "ed25519-seed:"
	PublicKeyPrefix  = "ed25519:"
)

// ErrSignature marks every signature verification failure.
var ErrSignature = errors.New("rule-set signature verification failed")

// GenerateKeys returns a new Ed25519 key pair as "ed25519-seed:<base64>" and
// "ed25519:<base64>".
func GenerateKeys() (privateSeed, publicKey string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return PrivateKeyPrefix + base64.StdEncoding.EncodeToString(priv.Seed()),
		PublicKeyPrefix + base64.StdEncoding.EncodeToString(pub), nil
}

// ParsePublicKey reads an "ed25519:<base64>" key.
func ParsePublicKey(key string) (ed25519.PublicKey, error) {
	raw, err := decodeKey(key, PublicKeyPrefix, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	return ed25519.PublicKey(raw), nil
}

func parsePrivateSeed(seed string) (ed25519.PrivateKey, error) {
	raw, err := decodeKey(seed, PrivateKeyPrefix, ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("private seed: %w", err)
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

func decodeKey(key, prefix string, size int) ([]byte, error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(key), prefix)
	if !ok {
		return nil, fmt.Errorf("expected prefix %q", prefix)
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("invalid base64: %v", err)
	}
	if len(raw) != size {
		return nil, fmt.Errorf("expected %d bytes, got %d", size, len(raw))
	}
	return raw, nil
}

// Sign returns the raw 64-byte Ed25519 signature of data.
func Sign(privateSeed string, data []byte) ([]byte, error) {
	key, err := parsePrivateSeed(privateSeed)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, data), nil
}

// EncodeSignature renders a signature as the text content of a `.sig` file:
// standard base64 with a trailing newline.
func EncodeSignature(sig []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
}

// DecodeSignature reads the content of a `.sig` file: either the raw 64-byte
// signature or its standard base64 text (surrounding whitespace allowed).
func DecodeSignature(data []byte) ([]byte, error) {
	if len(data) > MaxSignatureBytes {
		return nil, fmt.Errorf("%w: signature exceeds %d bytes", ErrSignature, MaxSignatureBytes)
	}
	if len(data) == ed25519.SignatureSize {
		return data, nil
	}
	sig, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(data)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: malformed signature", ErrSignature)
	}
	return sig, nil
}

// Verify checks sig (raw or base64 text) over data with an
// "ed25519:<base64>" public key.
func Verify(pubKey string, data, sig []byte) error {
	key, err := ParsePublicKey(pubKey)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	raw, err := DecodeSignature(sig)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, data, raw) {
		return fmt.Errorf("%w: signature does not match content", ErrSignature)
	}
	return nil
}
