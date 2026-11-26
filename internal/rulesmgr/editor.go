package rulesmgr

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"llm-guard/internal/catalog"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
)

// RulesFile is the project layer the console editor owns. Hand-written layers
// stay untouched: a rule they define or override is read-only in the console.
const RulesFile = "console-rules.yaml"

const rulesHeader = "# Managed by the llm-guard console rule editor. Hand edits are kept,\n# but the console rewrites this file on every save.\n"

var (
	// ErrRuleExists reports a new rule whose ID is already in the catalog.
	ErrRuleExists = errors.New("rule already exists")
	// ErrNotEditable reports a rule another project layer defines or overrides.
	ErrNotEditable = errors.New("rule is managed by another rules file")
	// ErrRename reports an attempt to change the ID of an existing rule.
	ErrRename = errors.New("rule ID cannot change")
	// ErrNotConsole reports a delete of a rule the console has not changed.
	ErrNotConsole = errors.New("rule is not in the console rules file")
)

// RuleSource describes one rule for the editor.
type RuleSource struct {
	ID string `json:"id"`
	// YAML is the rule as currently applied, console switch included.
	YAML string `json:"yaml"`
	catalog.Source
	// Editable is false when another project layer owns the rule.
	Editable bool `json:"editable"`
	// Console is set when the console rules file defines or overrides the rule.
	Console bool `json:"console"`
	// BuiltinYAML is the shipped version of a built-in rule, for diff and reset.
	BuiltinYAML string `json:"builtin_yaml,omitempty"`
}

func editable(s catalog.Source) bool { return s.File == "" || s.File == RulesFile }

// Source describes a rule of the current catalog.
func (m *Manager) Source(id domain.RuleID) (RuleSource, error) {
	snap := m.Snapshot()
	src, ok := snap.Sources[id]
	if !ok {
		return RuleSource{}, ErrUnknownRule
	}
	out := RuleSource{ID: string(id), YAML: snap.RuleYAML[id], Source: src, Editable: editable(src), Console: src.File == RulesFile}
	if src.Builtin {
		builtin, err := catalog.Load()
		if err != nil {
			return RuleSource{}, err
		}
		for _, r := range builtin.Rules {
			if r.ID == id {
				b, err := yaml.Marshal(r)
				if err != nil {
					return RuleSource{}, err
				}
				out.BuiltinYAML = string(b)
			}
		}
	}
	return out, nil
}

// Draft is an unsaved rule compiled against the rest of the catalog.
type Draft struct {
	Rule catalog.Rule
	// Engine runs the whole catalog with the draft in place, console switches applied.
	Engine *detect.Engine
	// Alone runs only the draft, enforced, to see matches other rules take over.
	Alone *detect.Engine
	// Current is the engine in service now, for comparison.
	Current *detect.Engine

	snapshot *Snapshot
	file     []byte
	actions  map[domain.RuleID]domain.RuleAction
	switched bool
}

// Draft compiles source as a replacement for the rule replaces, or as a new
// rule when replaces is empty. Nothing is written.
func (m *Manager) Draft(source []byte, replaces domain.RuleID) (*Draft, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.draft(source, replaces)
}

// SaveRule applies a draft and keeps it in the console rules file. The console
// switch of the rule, if any, is dropped: the saved action is what applies.
func (m *Manager) SaveRule(source []byte, replaces domain.RuleID) (domain.RuleID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.draft(source, replaces)
	if err != nil {
		return "", err
	}
	if err = m.commit(d); err != nil {
		return "", err
	}
	return d.Rule.ID, nil
}

// DeleteRule drops the console version of a rule: a built-in returns to its
// shipped state, a rule created in the console leaves the catalog.
func (m *Manager) DeleteRule(id domain.RuleID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	src, ok := m.Snapshot().Sources[id]
	if !ok {
		return ErrUnknownRule
	}
	if src.File != RulesFile {
		return ErrNotConsole
	}
	doc, err := m.readRulesFile()
	if err != nil {
		return err
	}
	doc.remove(id)
	file, err := doc.encode()
	if err != nil {
		return err
	}
	actions, err := m.readActions()
	if err != nil {
		return err
	}
	_, switched := actions[id]
	delete(actions, id)
	next, _, err := m.buildWith(actions, file)
	if err != nil {
		return err
	}
	return m.commit(&Draft{snapshot: next, file: file, actions: actions, switched: switched})
}

func (m *Manager) draft(source []byte, replaces domain.RuleID) (*Draft, error) {
	rule, err := catalog.DecodeRule(source)
	if err != nil {
		return nil, err
	}
	current := m.Snapshot()
	src, exists := current.Sources[rule.ID]
	switch {
	case replaces != "" && rule.ID != replaces:
		return nil, ErrRename
	case replaces == "" && exists:
		return nil, ErrRuleExists
	case replaces != "" && !exists:
		return nil, ErrUnknownRule
	case exists && !editable(src):
		return nil, ErrNotEditable
	}
	doc, err := m.readRulesFile()
	if err != nil {
		return nil, err
	}
	if err = doc.put(rule, src.Builtin); err != nil {
		return nil, err
	}
	file, err := doc.encode()
	if err != nil {
		return nil, err
	}
	actions, err := m.readActions()
	if err != nil {
		return nil, err
	}
	_, switched := actions[rule.ID]
	delete(actions, rule.ID)
	next, _, err := m.buildWith(actions, file)
	if err != nil {
		return nil, err
	}
	solo := rule
	solo.Action = domain.Enforce
	alone, err := detect.New(catalog.Catalog{Rules: []catalog.Rule{solo}})
	if err != nil {
		return nil, err
	}
	return &Draft{Rule: rule, Engine: next.Engine, Alone: alone, Current: current.Engine,
		snapshot: next, file: file, actions: actions, switched: switched}, nil
}

// commit writes the rules file first: if writing the switches then fails, a
// restart applies the new rule with a stale switch, which the console shows.
func (m *Manager) commit(d *Draft) error {
	if err := writeAtomic(m.ruleDir, RulesFile, d.file); err != nil {
		return err
	}
	if d.switched {
		if err := m.writeActions(d.actions); err != nil {
			return err
		}
	}
	m.current.Store(d.snapshot)
	return nil
}

func (m *Manager) rulesPath() string { return filepath.Join(m.ruleDir, RulesFile) }

// buildWith compiles the catalog as if the console rules file held file.
func (m *Manager) buildWith(actions map[domain.RuleID]domain.RuleAction, file []byte) (*Snapshot, map[domain.RuleID]domain.RuleAction, error) {
	layers, err := m.layers()
	if err != nil {
		return nil, nil, err
	}
	replaced := false
	for i := range layers {
		if layers[i].Name == RulesFile {
			layers[i].Data, replaced = file, true
		}
	}
	if !replaced {
		layers = append(layers, catalog.LayerFile{Name: RulesFile, Data: file})
		// Keep directory order: that is the order a restart applies.
		for i := len(layers) - 1; i > 0 && layers[i-1].Name > layers[i].Name; i-- {
			layers[i-1], layers[i] = layers[i], layers[i-1]
		}
	}
	return m.compile(actions, layers)
}

// layers reads the project layers; a missing optional directory has none.
func (m *Manager) layers() ([]catalog.LayerFile, error) {
	dir, err := directory(m.ruleDir, m.optionalRules)
	if err != nil || dir == nil {
		return nil, err
	}
	return catalog.ReadLayers(dir)
}

// rulesDoc is the console rules file as YAML nodes, so hand edits of other
// entries survive a save unchanged.
type rulesDoc struct{ entries []*yaml.Node }

func (m *Manager) readRulesFile() (*rulesDoc, error) {
	raw, err := os.ReadFile(m.rulesPath())
	if errors.Is(err, os.ErrNotExist) {
		return &rulesDoc{}, nil
	}
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err = yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", RulesFile, err)
	}
	if len(doc.Content) == 0 {
		return &rulesDoc{}, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: not a rules document", RulesFile)
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "rules" && root.Content[i+1].Kind == yaml.SequenceNode {
			return &rulesDoc{entries: root.Content[i+1].Content}, nil
		}
	}
	return nil, fmt.Errorf("%s: rules list missing", RulesFile)
}

func entryID(n *yaml.Node) domain.RuleID {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "id" {
			return domain.RuleID(n.Content[i+1].Value)
		}
	}
	return ""
}

type overlayEntry struct {
	Override     bool `yaml:"override,omitempty"`
	catalog.Rule `yaml:",inline"`
}

// put replaces the entry for rule in place, or appends it.
func (d *rulesDoc) put(rule catalog.Rule, override bool) error {
	var node yaml.Node
	if err := node.Encode(overlayEntry{Override: override, Rule: rule}); err != nil {
		return err
	}
	for i, e := range d.entries {
		if entryID(e) == rule.ID {
			d.entries[i] = &node
			return nil
		}
	}
	d.entries = append(d.entries, &node)
	return nil
}

func (d *rulesDoc) remove(id domain.RuleID) {
	kept := d.entries[:0]
	for _, e := range d.entries {
		if entryID(e) != id {
			kept = append(kept, e)
		}
	}
	d.entries = kept
}

func (d *rulesDoc) encode() ([]byte, error) {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: d.entries}
	if seq.Content == nil {
		seq.Content = []*yaml.Node{}
		seq.Style = yaml.FlowStyle
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "version"}, {Kind: yaml.ScalarNode, Tag: "!!int", Value: "2"},
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rules"}, seq,
	}}
	var buf bytes.Buffer
	buf.WriteString(rulesHeader)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeAtomic replaces dir/name so a crash never leaves half a file.
func writeAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+name+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}
