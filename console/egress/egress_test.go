package egress

import (
	"net/netip"
	"testing"
)

func TestPublicMatrix(t *testing.T) {
	for _, tc := range []struct {
		ip     string
		public bool
	}{
		{"127.0.0.1", false}, {"10.1.2.3", false}, {"172.16.0.1", false}, {"192.168.1.1", false},
		{"169.254.169.254", false}, {"100.64.0.1", false}, {"::1", false}, {"fe80::1", false},
		{"::ffff:127.0.0.1", false}, {"64:ff9b::a00:1", false}, {"fc00::1", false},
		{"8.8.8.8", true}, {"2001:4860::8888", true}, {"::ffff:8.8.8.8", true},
		{"0.0.0.1", false}, {"192.0.0.1", false}, {"198.18.0.1", false}, {"255.255.255.255", false},
		{"224.0.0.1", false}, {"::", false}, {"ff02::1", false},
		{"::7f00:1", false}, {"64:ff9b:1::1", false}, {"100::1", false},
		{"2001::1", false}, {"2002::1", false}, {"fec0::1", false},
		{"192.0.2.1", false}, {"198.51.100.1", false}, {"203.0.113.1", false}, {"192.88.99.1", false},
		{"2001:db8::1", false}, {"3fff::1", false}, {"5f00::1", false}, {"100:0:0:1::1", false},
		{"2001:2::1", false}, {"2001:10::1", false}, {"2001:1ff::1", false},
		{"::ffff:0:a00:1", false}, {"1::1", false}, {"4000::1", false}, {"64:ff9b:2::1", false}, {"::1:7f00:1", false},
		{"1.1.1.1", true}, {"2001:4860:4860::8888", true}, {"2606:4700:4700::1111", true},
		{"2001:200::1", true}, {"3ffe:ffff::1", true}, {"3fff:fff::1", false},
		{"192.31.196.1", true}, {"192.52.193.1", true}, {"192.175.48.1", true}, {"2620:4f:8000::1", true},
	} {
		if got := Public(netip.MustParseAddr(tc.ip)); got != tc.public {
			t.Errorf("Public(%s) = %v, want %v", tc.ip, got, tc.public)
		}
	}
	if Public(netip.Addr{}) {
		t.Fatal("invalid address is public")
	}
}

func TestControl(t *testing.T) {
	control := Control([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("2606:4700::/32")})
	for _, tc := range []struct {
		address string
		allowed bool
	}{
		{"8.8.8.8:22", true}, {"[2001:4860::8888]:8443", true},
		{"10.20.1.2:443", true}, {"[::ffff:10.20.1.2]:443", true},
		{"10.21.1.2:443", false}, {"127.0.0.1:443", false},
		{"[2606:4700:4700::1111%eth0]:443", false},
		{"example.test:443", false}, {"8.8.8.8", false}, {"8.8.8.8:65536", false},
	} {
		err := control("tcp", tc.address, nil)
		if tc.allowed && err != nil || !tc.allowed && err != ErrDestination {
			t.Errorf("Control(%s) = %v, allowed=%v", tc.address, err, tc.allowed)
		}
	}
}

func TestPublicRejectsZonedAddress(t *testing.T) {
	for _, ip := range []string{"fec0::1%eth0", "64:ff9b::7f00:1%eth0", "64:ff9b:1::1%lo", "::7f00:1%eth0", "100::1%eth0", "2001::1%eth0", "2002::1%eth0", "2606:4700:4700::1111%eth0"} {
		if Public(netip.MustParseAddr(ip)) {
			t.Errorf("allowed %s", ip)
		}
	}
	if !Public(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Fatal("rejected public address")
	}
}

func TestPublicRejectsMappedZonedAddress(t *testing.T) {
	for _, ip := range []string{"::ffff:8.8.8.8%eth0", "::ffff:127.0.0.1%eth0"} {
		if Public(netip.MustParseAddr(ip)) {
			t.Errorf("allowed %s", ip)
		}
	}
}

func TestControlRejectsMappedZonedAddress(t *testing.T) {
	control := Control([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	for _, address := range []string{"[::ffff:10.1.2.3%eth0]:443", "[::ffff:8.8.8.8%eth0]:443"} {
		if err := control("tcp", address, nil); err != ErrDestination {
			t.Errorf("Control(%s) = %v, want ErrDestination", address, err)
		}
	}
}
