package rulebundle

import (
	"errors"
	"time"

	"gopkg.in/yaml.v3"
)

// Interval is how often a remote source is checked. YAML accepts Go durations
// of at least 100 ms.
type Interval time.Duration

func (d *Interval) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil || v < 100*time.Millisecond {
		return errors.New("Интервал проверки должен быть не меньше 100 мс.")
	}
	*d = Interval(v)
	return nil
}

// Remote is a bundle source polled at Interval.
type Remote struct {
	Location Source   `yaml:",inline"`
	Interval Interval `yaml:"interval"`
}

// Pack is a rule pack: a remote source applied manually or automatically.
type Pack struct {
	Remote `yaml:",inline"`
	Update string `yaml:"update"`
}
