package proxy

import "testing"

func TestConnectTLSName(t *testing.T) {
	for _, tc := range []struct{ authority, sni, want string }{
		{"127.0.0.1:8443", "", "127.0.0.1"},
		{"[::1]:8443", "", "::1"},
		{"lab.test:443", "", "lab.test"},
		{"127.0.0.1:8443", "api.lab.test", "api.lab.test"},
	} {
		if got := connectTLSName(tc.authority, tc.sni); got != tc.want {
			t.Errorf("connectTLSName(%q, %q) = %q, want %q", tc.authority, tc.sni, got, tc.want)
		}
	}
}
