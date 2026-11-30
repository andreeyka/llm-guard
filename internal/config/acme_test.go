package config

import "testing"

func TestValidateACMEIPRejects(t *testing.T) {
	for _, ip := range []string{"100.64.0.1", "255.255.255.255", "fec0::1", "203.0.113.1", "4000::1", "2606:4700:4700::1111%eth0", "::ffff:8.8.8.8%eth0"} {
		t.Run(ip, func(t *testing.T) {
			c := Config{Listen: ":443", TLS: &TLSConfig{}}
			c.TLS.ACMEIP = &ACMEIPConfig{IP: ip}
			if err := c.validateACMEIP(); err == nil {
				t.Fatal("accepted non-public IP")
			}
		})
	}
	for _, directory := range []string{"https://../d", "https://./d", "https://..:443/d", "https://u@acme.test/d", "https://:443/d", "http://acme.test/d", `https://acme.test\evil/d`} {
		t.Run(directory, func(t *testing.T) {
			c := Config{Listen: ":443", TLS: &TLSConfig{}}
			c.TLS.ACMEIP = &ACMEIPConfig{IP: "8.8.8.8", Directory: directory}
			if err := c.validateACMEIP(); err == nil {
				t.Fatal("accepted unsafe directory")
			}
		})
	}
	for _, ip := range []string{"8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		c := Config{Listen: ":443", TLS: &TLSConfig{}}
		c.TLS.ACMEIP = &ACMEIPConfig{IP: ip, Directory: "https://127.0.0.1:14000/dir"}
		if err := c.validateACMEIP(); err != nil {
			t.Fatal(err)
		}
	}
}
