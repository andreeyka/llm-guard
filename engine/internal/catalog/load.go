package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	catalogdata "github.com/andreeyka/llm-guard/engine/internal/builtin"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ConsoleFile names the final, console-managed overlay.
const ConsoleFile = "console-rules.yaml"

type Catalog struct {
	Rules      []Rule
	Exceptions []Exception
	// Sources tells where each rule comes from. LoadLayers fills it.
	Sources map[domain.RuleID]Source
	// Expires holds temporary console actions, including orphaned overrides.
	Expires map[domain.RuleID]time.Time
	Orphans []domain.RuleID
	// Wordlists are the lists rules refer to as "$name", merged over the
	// layers: a later definition replaces an earlier one. Rules holds every
	// rule with its references already expanded.
	Wordlists map[string][]string
	// Datasets are the tables rules search (Rule.Lexicon) or draw aliases
	// from, merged over the layers: a later definition replaces an earlier one.
	Datasets map[string]*Dataset
	// Groups holds the last group override of each group, over all layers.
	Groups map[string]GroupOverride
	// GroupExpires holds the deadlines of temporary console group overrides.
	GroupExpires map[string]time.Time
	// unexpanded keeps the source of each rule that refers to a wordlist,
	// so a later layer redefining the list expands it again.
	unexpanded map[domain.RuleID]Rule
}

// Source is the provenance of one rule after layering.
type Source struct {
	// Pack names the last pack contributing to this rule, including beneath a local patch.
	Pack string `json:"pack,omitempty"`
	// Builtin is set for rules that ship with the binary, overridden or not.
	Builtin bool `json:"builtin"`
	// Set names the built-in file of a built-in rule, such as "secrets_gitleaks".
	Set string `json:"set,omitempty"`
	// File names the topmost project layer that defines or overrides the rule;
	// empty for an untouched built-in.
	File string `json:"file,omitempty"`
	// Layers lists every project layer that defines or overrides the rule, bottom to top.
	Layers []string `json:"layers,omitempty"`
}

// LayerFile is one project YAML layer, applied in slice order.
type LayerFile struct {
	Pack string
	Name string
	Data []byte
}

// Load reads the built-in catalog without provenance.
func Load() (Catalog, error) {
	return load(catalogdata.FS)
}

func load(data fs.FS) (Catalog, error) {
	names, err := fs.Glob(data, "*.yaml")
	if err != nil {
		return Catalog{}, err
	}
	seen := make(map[domain.RuleID]struct{})
	catalog := Catalog{Sources: map[domain.RuleID]Source{}}
	var raw []Rule
	for _, name := range names {
		content, err := fs.ReadFile(data, name)
		if err != nil {
			return Catalog{}, err
		}
		doc, err := decode(content)
		if err != nil {
			return Catalog{}, &LayerError{File: name, Err: err}
		}
		for list := range doc.Wordlists {
			if _, exists := catalog.Wordlists[list]; exists {
				return Catalog{}, &LayerError{File: name, Err: &ConfigError{Kind: ConfigErrorInvalidYAML, Field: "wordlists." + list, Detail: "wordlist defined twice"}}
			}
		}
		if len(doc.Wordlists) > 0 && catalog.Wordlists == nil {
			catalog.Wordlists = map[string][]string{}
		}
		maps.Copy(catalog.Wordlists, doc.Wordlists)
		for id := range doc.Datasets {
			if _, exists := catalog.Datasets[id]; exists {
				return Catalog{}, &LayerError{File: name, Err: &ConfigError{Kind: ConfigErrorInvalidDataset, Field: "datasets." + id, Detail: "dataset defined twice"}}
			}
		}
		if len(doc.Datasets) > 0 && catalog.Datasets == nil {
			catalog.Datasets = map[string]*Dataset{}
		}
		maps.Copy(catalog.Datasets, doc.Datasets)
		set := strings.TrimSuffix(name, ".yaml")
		for _, r := range doc.Rules {
			if _, exists := seen[r.ID]; exists {
				return Catalog{}, &LayerError{File: name, Err: &ConfigError{Kind: ConfigErrorDuplicateRule, RuleID: r.ID}}
			}
			seen[r.ID] = struct{}{}
			catalog.Sources[r.ID] = Source{Builtin: true, Set: set}
		}
		raw = append(raw, doc.Rules...)
	}
	for _, r := range raw {
		if _, err := catalog.setRule(-1, r); err != nil {
			return Catalog{}, &LayerError{File: catalog.Sources[r.ID].Set + ".yaml", Err: err}
		}
	}
	return catalog, nil
}

// Clone copies the layer state. Rule and exception entries are immutable.
func (c Catalog) Clone() Catalog {
	c.Rules = slices.Clone(c.Rules)
	c.Exceptions = slices.Clone(c.Exceptions)
	c.Sources = maps.Clone(c.Sources)
	c.Expires = maps.Clone(c.Expires)
	c.Orphans = slices.Clone(c.Orphans)
	c.Wordlists = maps.Clone(c.Wordlists)
	c.Datasets = maps.Clone(c.Datasets)
	c.Groups = maps.Clone(c.Groups)
	c.GroupExpires = maps.Clone(c.GroupExpires)
	c.unexpanded = maps.Clone(c.unexpanded)
	return c
}

// Index finds a rule by ID.
func (c Catalog) Index(id domain.RuleID) int {
	return slices.IndexFunc(c.Rules, func(r Rule) bool { return r.ID == id })
}

// LoadLayers applies a directory of project rules atomically to a fresh baseline.
func LoadLayers(builtin, extra fs.FS) (Catalog, error) {
	if extra == nil {
		return LoadLayerFiles(builtin, nil)
	}
	files, err := ReadLayers(extra)
	if err != nil {
		return Catalog{}, err
	}
	return LoadLayerFiles(builtin, files)
}

// ReadLayers lists the YAML layers of a directory in the order LoadLayers applies them.
func ReadLayers(extra fs.FS, excluded ...string) ([]LayerFile, error) {
	entries, err := fs.ReadDir(extra, ".")
	if err != nil {
		return nil, err
	}
	var files []LayerFile
	var console LayerFile
	for _, entry := range entries {
		if entry.IsDir() || slices.Contains(excluded, entry.Name()) || !strings.HasSuffix(entry.Name(), ".yaml") || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		data, err := fs.ReadFile(extra, entry.Name())
		if err != nil {
			return nil, err
		}
		file := LayerFile{Name: entry.Name(), Data: data}
		if file.Name == ConsoleFile {
			console = file
		} else {
			files = append(files, file)
		}
	}
	if console.Name != "" {
		files = append(files, console)
	}
	return files, nil
}

// LoadLayerFiles applies project layers, already read, to a fresh baseline.
func LoadLayerFiles(builtin fs.FS, files []LayerFile) (Catalog, error) {
	base, err := load(builtin)
	if err != nil {
		return Catalog{}, err
	}
	for _, file := range files {
		if err := base.Apply(file); err != nil {
			return Catalog{}, err
		}
	}
	return base, nil
}

// Apply adds the rules of one layer and applies its overrides. An override
// is a patch: the fields it lists replace those of the rule below, the rest
// stay. On error the catalog may be partly changed, so callers apply layers
// to a Clone.
func (c *Catalog) Apply(file LayerFile) error {
	console := file.Name == ConsoleFile
	layer, err := decodeOverlay(file.Data, console)
	if err != nil {
		return &LayerError{File: file.Name, Err: err}
	}
	entries, exceptions := layer.entries, layer.exceptions
	if err := c.defineWordlists(layer.wordlists); err != nil {
		return &LayerError{File: file.Name, Err: err}
	}
	if err := c.defineDatasets(layer.datasets); err != nil {
		return &LayerError{File: file.Name, Err: err}
	}
	if c.Sources == nil {
		c.Sources = map[domain.RuleID]Source{}
	}
	seen := map[domain.RuleID]bool{}
	for _, e := range entries {
		if seen[e.ID] {
			return &LayerError{File: file.Name, Err: &ConfigError{Kind: ConfigErrorDuplicateRule, RuleID: e.ID}}
		}
		seen[e.ID] = true
		if e.Expires != nil {
			if c.Expires == nil {
				c.Expires = map[domain.RuleID]time.Time{}
			}
			c.Expires[e.ID] = *e.Expires
		}
		at := c.Index(e.ID)
		var rule Rule
		switch {
		case console && e.Override && at < 0:
			if err := validateFields(e.Fields); err != nil {
				return &LayerError{File: file.Name, Err: err}
			}
			c.Orphans = append(c.Orphans, e.ID)
			continue
		case e.Override && at < 0:
			return &LayerError{File: file.Name, Err: &ConfigError{Kind: ConfigErrorMissingRule, RuleID: e.ID, Field: "override"}}
		case !e.Override && at >= 0:
			return &LayerError{File: file.Name, Err: &ConfigError{Kind: ConfigErrorDuplicateRule, RuleID: e.ID,
				Detail: "add override: true to change an existing rule"}}
		case e.Override:
			rule, err = Patch(c.source(at), e.Fields)
		default:
			rule, err = decodeRuleNode(e.Fields)
		}
		if err == nil && e.MaskMode != "" {
			rule = rule.WithMaskMode(e.MaskMode)
			err = rule.Validate()
		}
		if err != nil {
			return &LayerError{File: file.Name, Err: err}
		}
		if _, err := c.setRule(at, rule); err != nil {
			return &LayerError{File: file.Name, Err: err}
		}
		s := c.Sources[e.ID]
		if file.Pack != "" {
			s.Pack = file.Pack
		}
		s.File = file.Name
		s.Layers = append(slices.Clone(s.Layers), file.Name)
		c.Sources[e.ID] = s
	}
	if err := c.applyGroups(file, layer.groups, entries); err != nil {
		return &LayerError{File: file.Name, Err: err}
	}
	c.Exceptions = append(c.Exceptions, exceptions...)
	return nil
}

// applyGroups switches the rules of each group. A rule entry of the same
// layer that sets the action or the mask mode keeps its own setting.
func (c *Catalog) applyGroups(file LayerFile, groups []GroupOverride, entries []overlayEntry) error {
	if len(groups) == 0 {
		return nil
	}
	sets := map[domain.RuleID][2]bool{}
	for _, e := range entries {
		var own [2]bool
		for i := 0; i+1 < len(e.Fields.Content); i += 2 {
			switch e.Fields.Content[i].Value {
			case "action":
				own[0] = true
			case "mask":
				own[1] = true
			}
		}
		own[1] = own[1] || e.MaskMode != ""
		sets[e.ID] = own
	}
	if c.Groups == nil {
		c.Groups = map[string]GroupOverride{}
	}
	for _, g := range groups {
		c.Groups[g.ID] = g
		if g.Expires != nil {
			if c.GroupExpires == nil {
				c.GroupExpires = map[string]time.Time{}
			}
			c.GroupExpires[g.ID] = *g.Expires
		}
		for i := range c.Rules {
			if c.Rules[i].Group != g.ID {
				continue
			}
			own := sets[c.Rules[i].ID]
			raw := c.source(i)
			changed := false
			if g.Action != "" && !own[0] && raw.Action != g.Action {
				raw.Action, changed = g.Action, true
			}
			if g.MaskMode != "" && !own[1] && raw.MaskMode() != g.MaskMode && raw.AcceptsMaskMode(g.MaskMode) {
				raw, changed = raw.WithMaskMode(g.MaskMode), true
			}
			if !changed {
				continue
			}
			if _, err := c.setRule(i, raw); err != nil {
				return err
			}
			s := c.Sources[raw.ID]
			if s.File != file.Name {
				s.File = file.Name
				s.Layers = append(slices.Clone(s.Layers), file.Name)
			}
			c.Sources[raw.ID] = s
		}
	}
	return nil
}

// defineDatasets adds or redefines datasets and binds again every rule that
// refers to one of them.
func (c *Catalog) defineDatasets(sets map[string]*Dataset) error {
	if len(sets) == 0 {
		return nil
	}
	merged := maps.Clone(c.Datasets)
	if merged == nil {
		merged = map[string]*Dataset{}
	}
	maps.Copy(merged, sets)
	c.Datasets = merged
	for i := range c.Rules {
		if slices.ContainsFunc(c.Rules[i].DatasetRefs(), func(id string) bool { return sets[id] != nil }) {
			if _, err := c.setRule(i, c.source(i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// EffectiveYAML describes each rule after all overrides, using the same schema as the loader.
func (c Catalog) EffectiveYAML() (map[domain.RuleID]string, error) {
	out := make(map[domain.RuleID]string, len(c.Rules))
	for _, r := range c.Rules {
		b, err := yaml.Marshal(r)
		if err != nil {
			return nil, err
		}
		out[r.ID] = string(b)
	}
	return out, nil
}

// RuleVersion is a short content hash of a rule's YAML. It changes only when the rule does.
func RuleVersion(source string) string {
	h := sha256.Sum256([]byte(source))
	return hex.EncodeToString(h[:6])
}
