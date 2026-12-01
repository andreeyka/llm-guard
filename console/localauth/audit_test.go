package localauth

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func loginRequest(a *Sessions, ip, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://local.test/session", strings.NewReader(`{"key":"`+key+`"}`))
	r.RemoteAddr = ip
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Forwarded-For", "203.0.113.1")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func TestFailedLoginsFromOneIPGet429(t *testing.T) {
	now := time.Unix(1800000000, 0)
	a := New(testKey("secret"), func() time.Time { return now })
	for i := 0; i < 11; i++ {
		w := loginRequest(a, "192.0.2.1:1", "wrong")
		want := 401
		if i == 10 {
			want = 429
		}
		if w.Code != want {
			t.Fatalf("attempt %d: got %d want %d", i+1, w.Code, want)
		}
		if want == 429 && w.Header().Get("Retry-After") != "60" {
			t.Fatal(w.Header())
		}
	}
	if w := loginRequest(a, "192.0.2.1:2", "secret"); w.Code != 429 {
		t.Fatal("blocked IP accepted valid key", w.Code)
	}
	if w := loginRequest(a, "192.0.2.2:1", "secret"); w.Code != 204 {
		t.Fatal(w.Code)
	}
	now = now.Add(61 * time.Second)
	if w := loginRequest(a, "192.0.2.1:1", "secret"); w.Code != 204 {
		t.Fatal(w.Code)
	}
}

func TestValidBearerNeverLimited(t *testing.T) {
	a := New(testKey("secret"), nil)
	r := httptest.NewRequest("GET", "https://local.test/", nil)
	r.Header.Set("Authorization", "Bearer secret")
	for i := 0; i < 1000; i++ {
		if !a.Authorized(r) {
			t.Fatal(i)
		}
	}
}

func TestAuthFailureLogCoalesced(t *testing.T) {
	var out bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	defer slog.SetDefault(old)
	now := time.Unix(1800000000, 0)
	a := New(testKey("secret"), func() time.Time { return now })
	for i := 0; i < 500; i++ {
		r := httptest.NewRequest("GET", "https://local.test/", nil)
		r.RemoteAddr = fmt.Sprintf("192.0.%d.%d:1", i/256, i%256)
		r.Header.Set("Authorization", "Bearer wrong")
		if i == 499 {
			now = now.Add(10 * time.Second)
		}
		if a.Authorized(r) {
			t.Fatal("accepted")
		}
	}
	if n := strings.Count(out.String(), "\n"); n != 2 {
		t.Fatalf("log records: %d", n)
	}
	if !strings.Contains(out.String(), `"suppressed":498`) {
		t.Fatal(out.String())
	}
}

func TestLogoutRevokesCopiedCookie(t *testing.T) {
	for _, bearer := range []bool{false, true} {
		t.Run(fmt.Sprint(bearer), func(t *testing.T) {
			a := New(testKey("secret"), nil)
			login := loginRequest(a, "192.0.2.1:1", "secret")
			c := login.Result().Cookies()[0]
			r := httptest.NewRequest("DELETE", "https://local.test/session", nil)
			if bearer {
				r.Header.Set("Authorization", "Bearer secret")
			} else {
				r.AddCookie(c)
				r.Header.Set("X-CSRF-Token", login.Header().Get("X-CSRF-Token"))
			}
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			if w.Code != 204 {
				t.Fatal(w.Code)
			}
			r = httptest.NewRequest("GET", "https://local.test/session", nil)
			r.AddCookie(c)
			w = httptest.NewRecorder()
			a.ServeHTTP(w, r)
			if w.Code != 401 {
				t.Fatal("copied cookie survived logout", w.Code)
			}
		})
	}
}

func TestUnauthenticatedDeleteDoesNotRevoke(t *testing.T) {
	a := New(testKey("secret"), nil)
	c := loginRequest(a, "192.0.2.1:1", "secret").Result().Cookies()[0]
	for _, cookie := range []*http.Cookie{nil, c} {
		r := httptest.NewRequest("DELETE", "https://local.test/session", nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if cookie != nil && (w.Code != 403 || len(w.Result().Cookies()) != 0) {
			t.Fatal("cookie logout without CSRF was not rejected", w.Code)
		}
		r = httptest.NewRequest("GET", "https://local.test/", nil)
		r.AddCookie(c)
		if !a.Authorized(r) {
			t.Fatal("unauthenticated logout revoked cookie")
		}
	}
}

func TestNewSessionsRejectsPreviousProcessCookie(t *testing.T) {
	a := New(testKey("secret"), nil)
	c := loginRequest(a, "192.0.2.1:1", "secret").Result().Cookies()[0]
	b := New(testKey("secret"), nil)
	r := httptest.NewRequest("GET", "https://local.test/", nil)
	r.AddCookie(c)
	if b.Authorized(r) {
		t.Fatal("cookie survived new process")
	}
}

func TestFailureMapBounded(t *testing.T) {
	f := Failures{}
	for i := 0; i < 5000; i++ {
		r := httptest.NewRequest("GET", "https://local.test/", nil)
		r.RemoteAddr = fmt.Sprintf("198.51.%d.%d:1", i/256, i%256)
		f.Fail(r, "test authentication failed")
		if len(f.byIP) > 1024 {
			t.Fatalf("failure map size: %d", len(f.byIP))
		}
	}
}

func TestAuthFailureIPNormalization(t *testing.T) {
	now := time.Unix(1800000000, 0)
	f := Failures{now: func() time.Time { return now }}
	r := httptest.NewRequest("GET", "https://local.test/", nil)
	r.RemoteAddr = "[::ffff:192.0.2.1]:1"
	for i := 0; i < 10; i++ {
		f.Fail(r, "test failure")
	}
	r.RemoteAddr = "192.0.2.1:99"
	r.Header.Set("X-Forwarded-For", "203.0.113.1")
	if d, blocked := f.Blocked(r); !blocked || d != time.Minute {
		t.Fatal(d, blocked)
	}
	now = now.Add(time.Minute - time.Millisecond)
	if d, blocked := f.Blocked(r); !blocked || RetryAfter(d) != "1" {
		t.Fatal(d, blocked)
	}
	now = now.Add(time.Millisecond)
	if _, blocked := f.Blocked(r); blocked {
		t.Fatal("window did not expire")
	}
}

func TestAuthSessionsConcurrent(t *testing.T) {
	a := New(testKey("secret"), nil)
	c := loginRequest(a, "192.0.2.1:1", "secret").Result().Cookies()[0]
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				r := httptest.NewRequest("GET", "https://local.test/session", nil)
				r.AddCookie(c)
				a.Authorized(r)
				loginRequest(a, "192.0.2.1:1", "secret")
				r = httptest.NewRequest("DELETE", "https://local.test/session", nil)
				r.Header.Set("Authorization", "Bearer secret")
				a.ServeHTTP(httptest.NewRecorder(), r)
			}
		}()
	}
	wg.Wait()
}

func TestAuthIPv6SubnetSharesFailureBudget(t *testing.T) {
	a := New(testKey("secret"), nil)
	for i := 0; i < 200; i++ {
		w := loginRequest(a, fmt.Sprintf("[2001:db8::%x]:1234", i), "wrong")
		want := 401
		if i >= 10 {
			want = 429
		}
		if w.Code != want {
			t.Fatalf("address %d: got %d want %d", i, w.Code, want)
		}
	}
	if w := loginRequest(a, "[2001:db8:0:1::1]:1234", "secret"); w.Code != 204 {
		t.Fatal("different /64 blocked", w.Code)
	}
}
func TestAuthPeerZonesAndUnknownShareFailureBudget(t *testing.T) {
	for _, peers := range [][]string{
		{"[fe80::1%eth0]:1", "[fe80::2%eth1]:2"},
		{"unix-client-one", "another-invalid-peer"},
	} {
		a := New(testKey("secret"), nil)
		for i := 0; i < 10; i++ {
			loginRequest(a, peers[0], "wrong")
		}
		if w := loginRequest(a, peers[1], "secret"); w.Code != 429 {
			t.Fatalf("%v: %d", peers, w.Code)
		}
	}
}

func TestAuthBlockedPeerSurvivesCapacityChurn(t *testing.T) {
	a := New(testKey("secret"), nil)
	for i := 0; i < 10; i++ {
		loginRequest(a, "192.0.2.1:1", "wrong")
	}
	for i := 0; i < 2000; i++ {
		loginRequest(a, fmt.Sprintf("198.51.%d.%d:1", i/256, i%256), "wrong")
	}
	if w := loginRequest(a, "192.0.2.1:2", "secret"); w.Code != 429 {
		t.Fatal("blocked peer evicted", w.Code)
	}
	if len(a.failures.byIP) > 1024 {
		t.Fatal(len(a.failures.byIP))
	}
}
func TestAuthFullBlockedMapRejectsNewPeers(t *testing.T) {
	now := time.Unix(1800000000, 0)
	a := New(testKey("secret"), func() time.Time { return now })
	for i := 0; i < 1024; i++ {
		r := httptest.NewRequest("GET", "https://local.test/", nil)
		r.RemoteAddr = fmt.Sprintf("198.51.%d.%d:1", i/256, i%256)
		for j := 0; j < 10; j++ {
			a.Fail(r, "test failure")
		}
	}
	for _, peer := range []string{"203.0.113.1:1", "203.0.113.2:1", "unknown"} {
		w := loginRequest(a, peer, "secret")
		if w.Code != 429 || w.Header().Get("Retry-After") == "" {
			t.Fatal(peer, w.Code, w.Header())
		}
	}
	if len(a.failures.byIP) != 1024 {
		t.Fatal("map changed", len(a.failures.byIP))
	}
	now = now.Add(time.Minute)
	if w := loginRequest(a, "203.0.113.1:1", "secret"); w.Code != 204 {
		t.Fatal("expired capacity", w.Code)
	}
}
func TestAuthCapacityEvictsExpiredBeforeActive(t *testing.T) {
	now := time.Unix(1800000000, 0)
	f := Failures{now: func() time.Time { return now }}
	r := httptest.NewRequest("GET", "https://local.test/", nil)
	r.RemoteAddr = "192.0.2.1:1"
	f.Fail(r, "test failure")
	old := peerIP(r)
	now = now.Add(time.Second)
	for i := 0; i < 1023; i++ {
		r.RemoteAddr = fmt.Sprintf("198.51.%d.%d:1", i/256, i%256)
		f.Fail(r, "test failure")
	}
	now = now.Add(59 * time.Second)
	r.RemoteAddr = "203.0.113.1:1"
	f.Fail(r, "test failure")
	if len(f.byIP) != 1024 || f.byIP[old] != nil {
		t.Fatal("did not preserve active windows while evicting expired")
	}
}
