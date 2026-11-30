// Package rulebundle reads and verifies signed, ordered collections of project layers.
package rulebundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/catalog"
)

const (
	MaxBytes          = 8 << 20
	MaxSignatureBytes = 1024
)

var namePattern = regexp.MustCompile(`^[a-z0-9_-]+$`)

type Bundle struct {
	Format      int    `yaml:"bundle"`
	Name        string `yaml:"name"`
	Version     string `yaml:"version"`
	Description string `yaml:"description,omitempty"`
	Files       []File `yaml:"files"`
}

type File struct {
	Name    string `yaml:"name"`
	Content string `yaml:"content"`
}

func (b Bundle) validate() error {
	if b.Format != 1 {
		return errors.New("Поддерживается формат bundle: 1.")
	}
	if !namePattern.MatchString(b.Name) {
		return errors.New("Имя набора должно соответствовать [a-z0-9_-]+.")
	}
	if strings.TrimSpace(b.Version) == "" || strings.IndexFunc(b.Version, unicode.IsControl) >= 0 {
		return errors.New("Укажите версию набора без управляющих символов.")
	}
	if b.Files == nil {
		return errors.New("Укажите список файлов набора.")
	}
	seen := make(map[string]bool, len(b.Files))
	size := 0
	for _, f := range b.Files {
		if path.Base(f.Name) != f.Name || strings.Contains(f.Name, "\\") || strings.HasPrefix(f.Name, ".") || !strings.HasSuffix(f.Name, ".yaml") || f.Name == catalog.ConsoleFile || strings.IndexFunc(f.Name, unicode.IsControl) >= 0 {
			return fmt.Errorf("Недопустимое имя файла проекта %q.", f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("Имя файла проекта %q встречается дважды.", f.Name)
		}
		seen[f.Name] = true
		size += len(f.Content)
		if size > MaxBytes {
			return errors.New("Содержимое файлов набора превышает 8 МиБ.")
		}
	}
	return nil
}

func Decode(data []byte) (Bundle, error) {
	var b Bundle
	if len(data) > MaxBytes {
		return b, errors.New("Размер набора превышает 8 МиБ.")
	}
	if err := catalog.DecodeStrictDocument(data, &b); err != nil {
		return b, err
	}
	return b, b.validate()
}

func (b Bundle) Encode() ([]byte, error) {
	if err := b.validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(b); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > MaxBytes {
		return nil, errors.New("Размер набора превышает 8 МиБ.")
	}
	return buf.Bytes(), nil
}

type Artifact struct {
	Bundle    Bundle
	Data, Sig []byte
	ETag      string
}

// GenerateKeys returns an encoded private seed and the corresponding public_key setting.
func GenerateKeys() (private, public string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return "ed25519-seed:" + base64.StdEncoding.EncodeToString(priv.Seed()), "ed25519:" + base64.StdEncoding.EncodeToString(pub), nil
}

func Sign(private string, data []byte) ([]byte, error) {
	encoded, ok := strings.CutPrefix(strings.TrimSpace(private), "ed25519-seed:")
	seed, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if !ok || err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("Некорректный закрытый ключ Ed25519.")
	}
	if _, err = Decode(data); err != nil {
		return nil, err
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), data)
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n"), nil
}

func publicKey(s string) (ed25519.PublicKey, error) {
	raw, ok := strings.CutPrefix(s, "ed25519:")
	key, err := base64.StdEncoding.Strict().DecodeString(raw)
	if !ok || err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("В public_key укажите ed25519: и публичный ключ в Base64.")
	}
	return ed25519.PublicKey(key), nil
}

// Verify authenticates the exact bytes before parsing. Only a missing local
// signature may be waived; an empty or invalid signature is always an error.
func Verify(src Source, data, sig []byte) (*Artifact, error) {
	if err := src.Validate(); err != nil {
		return nil, err
	}
	if len(data) > MaxBytes || len(sig) > MaxSignatureBytes {
		return nil, errors.New("Набор или подпись превышает допустимый размер.")
	}
	if sig != nil || !src.InsecureUnsigned {
		key, err := publicKey(src.PublicKey)
		if err != nil {
			return nil, err
		}
		s, err := base64.StdEncoding.Strict().DecodeString(string(bytes.TrimSpace(sig)))
		if err != nil || len(s) != ed25519.SignatureSize || !ed25519.Verify(key, data, s) {
			return nil, errors.New("Подпись Ed25519 набора не прошла проверку.")
		}
	}
	b, err := Decode(data)
	if err != nil {
		return nil, err
	}
	return &Artifact{Bundle: b, Data: data, Sig: sig}, nil
}
