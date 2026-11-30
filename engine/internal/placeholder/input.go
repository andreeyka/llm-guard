package placeholder

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

const inputVersion = "llm-guard-v1"

// hmacInput is a fixed ordered record, not a map or ambiguous concatenation.
// Original is explicitly revealed only at this cryptographic input boundary.
type hmacInput struct {
	Version  string            `json:"version"`
	Category domain.Category   `json:"category"`
	Type     domain.EntityType `json:"type"`
	Original string            `json:"original"`
}

// EncodeInput returns deterministic versioned JSON bytes without normalization.
// These bytes contain the original: callers must not log or format the result.
func EncodeInput(value domain.Value) ([]byte, error) {
	if err := validateMintCategory(value.Category); err != nil {
		return nil, err
	}
	if err := value.Type.Validate(); err != nil {
		return nil, err
	}
	original := value.Original.Reveal()
	if original == "" || !utf8.ValidString(original) {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	encoded, err := json.Marshal(hmacInput{Version: inputVersion, Category: value.Category, Type: value.Type, Original: original})
	if err != nil {
		return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return encoded, nil
}

func ForValue(key domain.SessionKey, value domain.Value) (domain.Placeholder, error) {
	data, err := EncodeInput(value)
	if err != nil {
		return "", err
	}
	k := key.Reveal()
	h := hmac.New(sha256.New, k[:])
	h.Write(data)
	return Format(value.Category, value.Type, [32]byte(h.Sum(nil)))
}
