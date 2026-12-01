package catalog

import (
	"errors"
	"testing"
)

func TestDecodeExceptionRejectsTrailingDocument(t *testing.T) {
	for _, data := range []string{"value: a\n---\nvalue: b\n", "value: a\n---\n", "value: a\n---\n["} {
		_, err := DecodeException([]byte(data))
		var ce *ConfigError
		if !errors.As(err, &ce) || ce.Kind != ConfigErrorInvalidYAML {
			t.Errorf("%q: got %v", data, err)
		}
	}
	for _, data := range []string{"value: a\n", "value: a\n...\n\n"} {
		entry, err := DecodeException([]byte(data))
		if err != nil || entry.Value != "a" {
			t.Errorf("%q: entry=%+v err=%v", data, entry, err)
		}
	}
}
