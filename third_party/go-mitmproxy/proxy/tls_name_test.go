package proxy

import "testing"

func TestConnectTLSName(t *testing.T) {
	for _, tc := range []struct{ authority, sni, want string }{
		{"127.0.0.1:8443", "", "127.0.0.1"},
		{"[::1]:8443", "", "::1"},
		{"lab.test:443", "", "lab.test"},
		{"LAB.test.:443", "lab.TEST", "lab.test"},
		{"a.example:443", "b.example", ""},
		{"127.0.0.1:8443", "api.lab.test", ""},
	} {
		got, err := connectTLSName(tc.authority, tc.sni)
		if (err != nil) != (tc.want == "") {
			t.Errorf("error = %v for %+v", err, tc)
		}
		if got != tc.want {
			t.Errorf("connectTLSName(%q, %q) = %q, want %q", tc.authority, tc.sni, got, tc.want)
		}
	}
}
