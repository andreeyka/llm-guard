package access

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// ProxyFilter admits only authenticated CONNECT tunnels to allowed ports.
// It writes the refusal itself and returns false for anything else.
func ProxyFilter(key Key, ports []int) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if !key.Match(proxyPassword(r.Header.Get("Proxy-Authorization"))) {
			slog.Warn("proxy authentication failed", "remote", r.RemoteAddr)
			w.Header().Set("Proxy-Authenticate", `Basic realm="llm-guard"`)
			http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
			return false
		}
		r.Header.Del("Proxy-Authorization")
		if r.Method != http.MethodConnect {
			http.Error(w, "only CONNECT tunnels are allowed", http.StatusMethodNotAllowed)
			return false
		}
		_, port, err := net.SplitHostPort(r.Host)
		n, convErr := strconv.Atoi(port)
		if err != nil || convErr != nil || !slices.Contains(ports, n) {
			http.Error(w, "destination port is not allowed", http.StatusForbidden)
			return false
		}
		return true
	}
}

// proxyPassword extracts the password of a Basic credential; the user name is ignored.
func proxyPassword(header string) string {
	scheme, encoded, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return ""
	}
	_, password, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return ""
	}
	return password
}

// ErrDestination reports an upstream address outside the egress policy.
var ErrDestination = errors.New("destination is not allowed by egress policy")

// DialControl rejects connections to ports outside ports and to non-public
// addresses unless allow covers them. It runs after name resolution, on the
// address actually dialed, so a name cannot rebind to a forbidden address.
func DialControl(ports []int, allow []netip.Prefix) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !slices.Contains(ports, int(ap.Port())) {
			return ErrDestination
		}
		ip := ap.Addr().Unmap()
		for _, p := range allow {
			if p.Contains(ip) {
				return nil
			}
		}
		if !Public(ip) {
			return ErrDestination
		}
		return nil
	}
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this" network
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved, broadcast
	netip.MustParsePrefix("::/96"),          // IPv4-compatible
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("100::/64"),       // discard
	netip.MustParsePrefix("2001::/32"),      // Teredo
	netip.MustParsePrefix("2002::/16"),      // 6to4
	netip.MustParsePrefix("fec0::/10"),      // site-local
}

// Public reports whether ip is a globally routable unicast address.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
