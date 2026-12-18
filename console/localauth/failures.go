package localauth

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

type window struct {
	start  time.Time
	count  int
	logged bool
}

// Failures bounds failed authentication attempts by the peer IPv4 address or IPv6 /64, never by
// forwarded headers. Its zero value is ready to use; do not copy after use.
type Failures struct {
	mu         sync.Mutex
	now        func() time.Time
	byIP       map[netip.Addr]*window
	lastLog    time.Time
	suppressed uint64
	overflow   window
}

func (f *Failures) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}
func peerIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, _ := netip.ParseAddr(host)
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	// Invalid peers share the zero Addr, an explicit unknown-peer bucket.
	return ip
}

// Blocked reports the remaining fixed one-minute window after ten failures.
func (f *Failures) Blocked(r *http.Request) (time.Duration, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.clock()
	w := f.entry(peerIP(r), now, false)
	if w == nil || !now.Before(w.start.Add(time.Minute)) || w.count < 10 {
		return 0, false
	}
	if !w.logged {
		w.logged = true
		f.log(now, r, "console authentication rate limited")
	}
	return w.start.Add(time.Minute).Sub(now), true
}

// Fail counts an unsuccessful credential check and coalesces its log record.
func (f *Failures) Fail(r *http.Request, what string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.clock()
	w := f.entry(peerIP(r), now, true)
	if !now.Before(w.start.Add(time.Minute)) {
		*w = window{start: now}
	}
	w.count++
	f.log(now, r, what)
}

// entry is called with mu held. Capacity pressure never evicts a live block.
// The fixed overflow window refuses unknown keys while every slot is blocked.
func (f *Failures) entry(ip netip.Addr, now time.Time, create bool) *window {
	if w := f.byIP[ip]; w != nil {
		return w
	}
	if len(f.byIP) >= 1024 {
		for key, w := range f.byIP {
			if !now.Before(w.start.Add(time.Minute)) {
				delete(f.byIP, key)
			}
		}
		if len(f.byIP) >= 1024 {
			for key, w := range f.byIP {
				if w.count < 10 {
					delete(f.byIP, key)
					break
				}
			}
		}
		if len(f.byIP) >= 1024 {
			if f.overflow.count == 0 || !now.Before(f.overflow.start.Add(time.Minute)) {
				f.overflow = window{start: now, count: 10}
			}
			return &f.overflow
		}
	}
	if !create {
		return nil
	}
	if f.byIP == nil {
		f.byIP = make(map[netip.Addr]*window)
	}
	w := &window{start: now}
	f.byIP[ip] = w
	return w
}

func (f *Failures) log(now time.Time, r *http.Request, what string) {
	if !f.lastLog.IsZero() && now.Sub(f.lastLog) < 10*time.Second {
		f.suppressed++
		return
	}
	slog.Warn(what, "remote", peerIP(r).String(), "suppressed", f.suppressed)
	f.lastLog = now
	f.suppressed = 0
}

// RetryAfter rounds up to whole seconds for the HTTP Retry-After header.
func RetryAfter(d time.Duration) string {
	return strconv.FormatInt(int64((d+time.Second-1)/time.Second), 10)
}

// Blocked reports whether the client's address is rate limited after
// repeated failures, and for how much longer.
func (a *Sessions) Blocked(r *http.Request) (time.Duration, bool) { return a.failures.Blocked(r) }

// Fail counts a failed credential check for the client's address; what is
// the log message.
func (a *Sessions) Fail(r *http.Request, what string) { a.failures.Fail(r, what) }

func (a *Sessions) rateLimited(w http.ResponseWriter, r *http.Request) bool {
	if retry, blocked := a.Blocked(r); blocked {
		w.Header().Set("Retry-After", RetryAfter(retry))
		http.Error(w, "authentication rate limited", http.StatusTooManyRequests)
		return true
	}
	return false
}
