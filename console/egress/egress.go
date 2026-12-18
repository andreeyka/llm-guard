// Package egress restricts upstream connections to public addresses: a
// dialer control hook refuses destinations outside public unicast space
// unless an allowlist covers them.
package egress

import (
	"errors"
	"net/netip"
	"syscall"
)

// ErrDestination reports an upstream address outside the egress policy.
var ErrDestination = errors.New("destination is not allowed by egress policy")

// Control is a net.Dialer.Control hook: it refuses a destination, after
// name resolution, that is not public unless allow covers it. Ports are
// the caller's policy. Addresses with an IPv6 zone are always refused,
// including IPv4-mapped addresses covered by allow.
func Control(allow []netip.Prefix) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || ap.Addr().Zone() != "" {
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

var globalUnicastIPv6 = netip.MustParsePrefix("2000::/3")

// Special-purpose exclusions reviewed against the IANA IPv4 and IPv6
// special-purpose registries (2025-10-09 editions):
// https://www.iana.org/assignments/iana-ipv4-special-registry/
// https://www.iana.org/assignments/iana-ipv6-special-registry/
// The policy conservatively excludes whole protocol-assignment and transition
// ranges, including globally reachable suballocations within them.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this" network
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation (TEST-NET-1)
	netip.MustParsePrefix("192.88.99.0/24"),  // deprecated 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation (TEST-NET-2)
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation (TEST-NET-3)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, broadcast
	netip.MustParsePrefix("::/96"),           // IPv4-compatible
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("100::/64"),        // discard
	netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments, including Teredo
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4
	netip.MustParsePrefix("3fff::/20"),       // documentation
	netip.MustParsePrefix("fec0::/10"),       // site-local
}

// Public reports whether ip is eligible for public egress: IPv4 or IPv6 in
// 2000::/3, excluding private, special-purpose and transition ranges. It is a
// conservative policy, not a guarantee of routability. IPv4-mapped addresses
// use IPv4 policy. Any IPv6 zone is refused before Unmap can discard it.
func Public(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.Is6() && !globalUnicastIPv6.Contains(ip) {
		return false
	}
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
