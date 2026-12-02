// Package policyctltest provides rule-set fixtures for tests and local
// development: the engine's reference catalog (engine/rules.FS) converted
// into local YAML rule-sets. Production hosts subscribe to external YAML
// rule-sets instead; nothing here is a runtime fallback.
package policyctltest

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine/rules"
)

// ArtifactFromYAML converts one rule document (version 4: wordlists,
// datasets, rules and exceptions) into a rule-set artifact.
func ArtifactFromYAML(id, name, version string, doc []byte) (ruleset.Artifact, error) {
	var src struct {
		Wordlists  map[string][]string `yaml:"wordlists"`
		Datasets   map[string]any      `yaml:"datasets"`
		Rules      []any               `yaml:"rules"`
		Exceptions []any               `yaml:"exceptions"`
	}
	if err := yaml.Unmarshal(doc, &src); err != nil {
		return ruleset.Artifact{}, err
	}
	a := ruleset.Artifact{Format: ruleset.FormatVersion, ID: id, Name: name, Version: version, Wordlists: src.Wordlists, Rules: []json.RawMessage{}}
	for name, d := range src.Datasets {
		raw, err := json.Marshal(jsonable(d))
		if err != nil {
			return ruleset.Artifact{}, err
		}
		if a.Datasets == nil {
			a.Datasets = map[string]json.RawMessage{}
		}
		a.Datasets[name] = raw
	}
	for _, r := range src.Rules {
		raw, err := json.Marshal(jsonable(r))
		if err != nil {
			return ruleset.Artifact{}, err
		}
		a.Rules = append(a.Rules, raw)
	}
	for _, e := range src.Exceptions {
		raw, err := json.Marshal(jsonable(e))
		if err != nil {
			return ruleset.Artifact{}, err
		}
		a.Exceptions = append(a.Exceptions, raw)
	}
	return a, a.Validate()
}

// jsonable turns YAML maps (map[string]any already with yaml.v3) into JSON
// encodable values.
func jsonable(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			t[k] = jsonable(x)
		}
		return t
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[fmt.Sprint(k)] = jsonable(x)
		}
		return out
	case []any:
		for i, x := range t {
			t[i] = jsonable(x)
		}
		return t
	}
	return v
}

// BuiltinArtifacts converts every file of the engine's reference catalog
// into a rule-set: "builtin-secrets", "builtin-pii",
// "builtin-secrets-gitleaks".
func BuiltinArtifacts() ([]ruleset.Artifact, error) {
	names, err := fs.Glob(rules.FS, "*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []ruleset.Artifact
	for _, name := range names {
		data, err := fs.ReadFile(rules.FS, name)
		if err != nil {
			return nil, err
		}
		base := strings.ReplaceAll(strings.TrimSuffix(name, ".yaml"), "_", "-")
		a, err := ArtifactFromYAML("builtin-"+base, "Built-in "+base, "1.0.0", data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// WriteRuleSets writes artifacts as local `.yaml` files under dir
// and returns enabled local subscriptions for them.
func WriteRuleSets(dir string, artifacts ...ruleset.Artifact) ([]ruleset.Subscription, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var subs []ruleset.Subscription
	for _, a := range artifacts {
		data, err := ruleset.Encode(a)
		if err != nil {
			return nil, err
		}
		path := filepath.Join(dir, a.ID+".yaml")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return nil, err
		}
		subs = append(subs, ruleset.Subscription{ID: a.ID, Type: ruleset.SourceLocal, Path: path, Enabled: true})
	}
	return subs, nil
}

// WriteBuiltin writes the reference catalog under dir.
func WriteBuiltin(dir string) ([]ruleset.Subscription, error) {
	artifacts, err := BuiltinArtifacts()
	if err != nil {
		return nil, err
	}
	return WriteRuleSets(dir, artifacts...)
}

// Builtin writes the reference catalog into a test directory and returns
// its subscriptions.
func Builtin(t testing.TB) []ruleset.Subscription {
	t.Helper()
	subs, err := WriteBuiltin(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return subs
}

// RuleSet writes one artifact built from a rule document (version 4
// YAML) into a test directory and returns its subscription.
func RuleSet(t testing.TB, id string, doc string) ruleset.Subscription {
	t.Helper()
	a, err := ArtifactFromYAML(id, id, "1.0.0", []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	subs, err := WriteRuleSets(t.TempDir(), a)
	if err != nil {
		t.Fatal(err)
	}
	return subs[0]
}
