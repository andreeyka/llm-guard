package console

import "testing"

func TestValidBrowserOrigin(t *testing.T) {
	for _, tt := range []struct {
		origin         string
		loopback, want bool
	}{
		{"https://*", false, false},
		{"https://*.example.com", false, false},
		{"https://a'b.com", false, false},
		{"https://a\"b.com", false, false},
		{"https://a..com", false, false},
		{"https://.a.com", false, false},
		{"https://a.com.", false, false},
		{"https://a.com:", false, false},
		{"https://a.com:abc", false, false},
		{"https://[example.com]", false, false},
		{"https://[127.0.0.1]", false, false},
		{"https://::1", false, false},
		{"https://[fe80::1%25eth0]", false, false},
		{"https://a-b.example:443", false, true},
		{"https://[2001:db8::1]:443", false, true},
		{"https://a.com", false, true},
		{"https://a.com;x", false, false},
		{"https://a.com,evil", false, false},
		{"https://a.com ", false, false},
		{"https://A.com/", false, false},
		{"https://user:pass@a.com", false, false},
		{"https://a.com?", false, false},
		{"https://a.com#", false, false},
		{"https://a.com?x", false, false},
		{"https://a.com#x", false, false},
		{"http://10.0.0.1", true, false},
		{"http://localhost", true, false},
		{"http://127.0.0.1:8317", true, true},
		{"http://127.0.0.1:8317", false, false},
		{"http://[::1]:8317", true, true},
		{"http://[::ffff:127.0.0.1]", true, true},
		{"https://", false, false},
		{"", false, false},
	} {
		if got := ValidBrowserOrigin(tt.origin, tt.loopback); got != tt.want {
			t.Errorf("%q loopback=%v: %v", tt.origin, tt.loopback, got)
		}
	}
}

func TestProblemRateLimited(t *testing.T) {
	p, status := ProblemFor(Fail(ErrRateLimited, "try later"))
	if status != 429 || p.Code != CodeRateLimited || !p.Retryable {
		t.Fatal(p, status)
	}
}
