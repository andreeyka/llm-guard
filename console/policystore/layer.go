package policystore

import (
	"bytes"
	"encoding/json"
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/console/ruleset"
)

// CustomLayerName is the engine layer name of the policy's custom rules and
// exceptions.
const CustomLayerName = "console-custom.yaml"

// CustomLayerYAML renders the policy's custom rules (compiled by
// CompileRecipe) and enabled exceptions as a `version: 3` rule document for
// engine.Layer{Name: CustomLayerName, YAML: ...}. Exceptions keep their
// value/pattern, types, rules and note, plus endpoints and paths when set;
// the console-only id and enabled fields are dropped.
func CustomLayerYAML(p RuntimePolicy) ([]byte, error) {
	compiledRules := make([]any, 0, len(p.CustomRules))
	for _, r := range p.CustomRules {
		rule, err := CompileRecipe(r)
		if err != nil {
			return nil, err
		}
		compiledRules = append(compiledRules, rule)
	}
	exceptions := []any{}
	for _, e := range p.Exceptions {
		if !e.Enabled {
			continue
		}
		entry := map[string]any{}
		setString(entry, "value", e.Value)
		setString(entry, "pattern", e.Pattern)
		setString(entry, "note", e.Note)
		for key, list := range map[string][]string{"types": e.Types, "rules": e.Rules, "endpoints": e.Endpoints, "paths": e.Paths} {
			if len(list) > 0 {
				entry[key] = list
			}
		}
		exceptions = append(exceptions, entry)
	}
	doc := map[string]any{"version": ruleset.EngineRuleVersion, "rules": compiledRules}
	if len(exceptions) > 0 {
		doc["exceptions"] = exceptions
	}
	// Round-trip through JSON so every value has its JSON shape, then render
	// with stable key order.
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	node, err := ruleset.JSONValueToYAML(generic)
	if err != nil {
		return nil, err
	}
	// The document starts with version, then rules, then exceptions.
	order := map[string]int{"version": 0, "rules": 1, "exceptions": 2}
	pairs := node.Content
	sorted := make([]*yaml.Node, len(pairs))
	for i := 0; i+1 < len(pairs); i += 2 {
		pos, ok := order[pairs[i].Value]
		if !ok {
			return nil, fmt.Errorf("unexpected layer key %q", pairs[i].Value)
		}
		sorted[2*pos], sorted[2*pos+1] = pairs[i], pairs[i+1]
	}
	node.Content = compact(sorted)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(node); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func compact(nodes []*yaml.Node) []*yaml.Node {
	out := nodes[:0]
	for _, n := range nodes {
		if n != nil {
			out = append(out, n)
		}
	}
	return out
}
