package config

import (
	"errors"
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
	"llm-guard/internal/rulebundle"
)

type SourceInterval time.Duration

func (d *SourceInterval) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil || v < 100*time.Millisecond {
		return errors.New("Интервал проверки должен быть не меньше 100 мс.")
	}
	*d = SourceInterval(v)
	return nil
}

type RemoteConfig struct {
	Location rulebundle.Source `yaml:",inline"`
	Interval SourceInterval    `yaml:"interval"`
}
type PackConfig struct {
	RemoteConfig `yaml:",inline"`
	Update       string `yaml:"update"`
}

func (c *Config) validateRuleSources() error {
	seen := map[string]bool{}
	validate := func(r *RemoteConfig, interval time.Duration) error {
		if err := r.Location.Validate(); err != nil {
			return err
		}
		if seen[r.Location.Source] {
			return errors.New("Источник набора указан повторно.")
		}
		seen[r.Location.Source] = true
		if r.Interval == 0 {
			r.Interval = SourceInterval(interval)
		}
		return nil
	}
	for i := range c.Rules.Packs {
		p := &c.Rules.Packs[i]
		if err := validate(&p.RemoteConfig, 6*time.Hour); err != nil {
			return fmt.Errorf("rules.packs[%d]: %w", i, err)
		}
		if p.Update == "" {
			p.Update = "manual"
		}
		if p.Update != "auto" && p.Update != "manual" {
			return fmt.Errorf("Для rules.packs[%d].update укажите manual или auto.", i)
		}
	}
	if r := c.Rules.Remote; r != nil {
		if err := validate(r, time.Minute); err != nil {
			return fmt.Errorf("rules.remote: %w", err)
		}
	}
	return nil
}
