// Package gitleaks converts standalone gitleaks TOML configurations to project layers.
package gitleaks

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

type allowlist struct {
	RegexTarget, Condition    string
	Paths, Regexes, Stopwords []string
}

type sourceRule struct {
	ID, Description, Regex, Path string
	SecretGroup                  int
	Entropy                      float64
	Keywords, Tags               []string
	Lists                        []allowlist
	Unsupported                  string
}

type config struct {
	Rules       []sourceRule
	Lists       []allowlist
	Unsupported string
}

type table map[string]toml.Primitive

// Track unknown keys per table. TOML's document-wide metadata does not
// distinguish the same field on different array-of-table entries.
func decode(md *toml.MetaData, t table, fields map[string]any, unsupported *string) error {
	for _, key := range slices.Sorted(maps.Keys(t)) {
		dst, known := fields[strings.ToLower(key)]
		if !known {
			if *unsupported == "" {
				*unsupported = fmt.Sprintf("неподдерживаемое поле %q", key)
			}
			continue
		}
		if dst != nil {
			if err := md.PrimitiveDecode(t[key], dst); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeLists(md *toml.MetaData, t table, fields map[string]any, unsupported *string) ([]allowlist, error) {
	var legacy table
	var tables []table
	fields["allowlist"], fields["allowlists"] = &legacy, &tables
	if err := decode(md, t, fields, unsupported); err != nil {
		return nil, err
	}
	if legacy != nil {
		tables = append([]table{legacy}, tables...)
	}
	var lists []allowlist
	for _, entry := range tables {
		var a allowlist
		err := decode(md, entry, map[string]any{
			"description": nil, "regextarget": &a.RegexTarget, "condition": &a.Condition,
			"paths": &a.Paths, "regexes": &a.Regexes, "stopwords": &a.Stopwords,
		}, unsupported)
		if err != nil {
			return nil, err
		}
		lists = append(lists, a)
	}
	return lists, nil
}

func parse(data []byte) (config, error) {
	var c config
	var root table
	md, err := toml.NewDecoder(bytes.NewReader(data)).Decode(&root)
	if err != nil {
		return c, err
	}
	var rules []table
	c.Lists, err = decodeLists(&md, root, map[string]any{
		"title": nil, "description": nil, "minversion": nil, "rules": &rules,
	}, &c.Unsupported)
	if err != nil {
		return c, err
	}
	for _, entry := range rules {
		var r sourceRule
		r.Lists, err = decodeLists(&md, entry, map[string]any{
			"id": &r.ID, "description": &r.Description, "regex": &r.Regex, "path": &r.Path,
			"secretgroup": &r.SecretGroup, "entropy": &r.Entropy, "keywords": &r.Keywords, "tags": &r.Tags,
		}, &r.Unsupported)
		if err != nil {
			return c, err
		}
		c.Rules = append(c.Rules, r)
	}
	if c.Unsupported != "" && len(rules) == 0 {
		return c, fmt.Errorf("%s", c.Unsupported)
	}
	return c, nil
}
