package guard

import (
	"strings"
	"testing"
)

func TestConfigHistoryMaxBytes(t *testing.T) {
	for _, tc := range []struct {
		yaml    string
		want    int64
		invalid bool
	}{
		{"", 256 << 20, false},
		{"history: {store: memory}", 256 << 20, false},
		{"history: {store: memory, max_bytes: 4096}", 4096, false},
		{"history: {store: memory, max_bytes: 0}", 0, true},
		{"history: {store: memory, max_bytes: -1}", 0, true},
		{"history: {store: off, max_bytes: 0}", 0, false},
	} {
		t.Run(tc.yaml, func(t *testing.T) {
			c, err := ParseConfig([]byte("data_dir: " + t.TempDir() + "\n" + tc.yaml))
			if tc.invalid {
				if err == nil || !strings.Contains(err.Error(), "history.max_bytes") {
					t.Fatalf("expected max_bytes error, got %v", err)
				}
			} else if err != nil || c.History.MaxBytes != tc.want {
				t.Fatalf("got %d, %v; want %d", c.History.MaxBytes, err, tc.want)
			}
		})
	}
}
