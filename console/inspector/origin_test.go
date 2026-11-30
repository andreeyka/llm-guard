package inspector

import (
	"net/http/httptest"
	"testing"
)

func TestOriginChecksSchemeAndBothHeaders(t *testing.T) {
	for _, origin := range []string{"http://console.test", "https://evil.test", "null", "https://console.test/path"} {
		r := httptest.NewRequest("POST", "https://console.test/api/v1/session", nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if sameOrigin(r) {
			t.Errorf("accepted %s", origin)
		}
	}
}
