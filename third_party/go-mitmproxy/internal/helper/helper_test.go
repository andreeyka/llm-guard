package helper

import (
	"fmt"
	"testing"
)

func TestIsTlsRecordVersions(t *testing.T) {
	for _, version := range []byte{0, 1, 2, 3, 4, 255} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			if !IsTls([]byte{0x16, 3, version}) {
				t.Error("TLS record classified as raw")
			}
		})
	}
	for _, tc := range []struct {
		b    []byte
		want bool
	}{
		{[]byte{0x80, 0x2e, 1}, true}, {nil, false}, {[]byte{0x16}, false},
		{[]byte{0x16, 3}, false}, {[]byte("SSH-2.0-"), false}, {[]byte("GET"), false},
	} {
		t.Run(fmt.Sprintf("%x", tc.b), func(t *testing.T) {
			if got := IsTls(tc.b); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
