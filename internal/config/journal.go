package config

import (
	"fmt"
	"gopkg.in/yaml.v3"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

type Retention time.Duration

func (d *Retention) UnmarshalYAML(n *yaml.Node) error {
	value := n.Value
	if strings.HasSuffix(value, "d") {
		days, e := strconv.ParseInt(strings.TrimSuffix(value, "d"), 10, 64)
		if e != nil || days <= 0 || days > math.MaxInt64/int64(24*time.Hour) {
			return fmt.Errorf("invalid journal TTL %q", value)
		}
		*d = Retention(time.Duration(days) * 24 * time.Hour)
		return nil
	}
	duration, e := time.ParseDuration(value)
	if e != nil || duration <= 0 {
		return fmt.Errorf("invalid journal TTL %q", value)
	}
	*d = Retention(duration)
	return nil
}

// JournalConfig controls the diagnostic exchange journal and its viewer.
// With Enabled false nothing is captured, stored or served.
type JournalConfig struct {
	KeyDir         string    `yaml:"key_dir"`
	KeyEpoch       string    `yaml:"key_epoch"`
	Enabled        bool      `yaml:"enabled"`
	StoreBodies    bool      `yaml:"store_bodies"`
	Dir            string    `yaml:"dir"`
	TTL            Retention `yaml:"ttl"`
	StoreOriginals bool      `yaml:"store_originals"`
}
type AdminConfig struct {
	Listen string `yaml:"listen"`
}

func localAddress(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && net.ParseIP(host).IsLoopback()
}
