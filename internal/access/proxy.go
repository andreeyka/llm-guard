package access

import (
	"encoding/base64"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/andreeyka/llm-guard/console/egress"
)

// ProxyFilter admits only authenticated CONNECT tunnels to allowed ports.
// It writes the refusal itself and returns false for anything else.
func ProxyFilter(key Key, ports []int) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if !key.Match(proxyPassword(r.Header.Get("Proxy-Authorization"))) {
			slog.Warn("proxy authentication failed", "remote", r.RemoteAddr)
			w.Header().Set("Proxy-Authenticate", `Basic realm="llm-guard"`)
			w.Header().Set("Connection", "close")
			http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
			return false
		}
		r.Header.Del("Proxy-Authorization")
		if r.Method != http.MethodConnect {
			w.Header().Set("Connection", "close")
			http.Error(w, "only CONNECT tunnels are allowed", http.StatusMethodNotAllowed)
			return false
		}
		_, port, err := net.SplitHostPort(r.Host)
		n, convErr := strconv.Atoi(port)
		if err != nil || convErr != nil || !slices.Contains(ports, n) {
			w.Header().Set("Connection", "close")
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
var ErrDestination = egress.ErrDestination

// DialControl rejects connections to ports outside ports and to non-public
// addresses unless allow covers them. It runs after name resolution, on the
// address actually dialed, so a name cannot rebind to a forbidden address.
func DialControl(ports []int, allow []netip.Prefix) func(network, address string, c syscall.RawConn) error {
	control := egress.Control(allow)
	return func(network, address string, c syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !slices.Contains(ports, int(ap.Port())) {
			return ErrDestination
		}
		return control(network, address, c)
	}
}
