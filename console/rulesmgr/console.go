package rulesmgr

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/andreeyka/llm-guard/engine"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/rules"
)

// RulesFile is the layer the console owns. It applies on top of every
// hand-written layer, so the console can change any rule. An entry for a rule
// defined below it is a patch with override: true listing only the fields
// the console changed; a rule created in the console is written in full.
const RulesFile = rules.ConsoleFile

const rulesHeader = "# Managed by the llm-guard console. Applied on top of the other rules files.\n# Hand edits are kept, but the console rewrites this file on every change.\n"

var (
	// ErrRuleExists reports a new rule whose ID is already in the catalog.
	ErrRuleExists = errors.New("rule already exists")
	// ErrRuleChanged reports a write based on a stale rule version.
	ErrRuleChanged = errors.New("rule changed since it was read")
	// ErrRevisionChanged reports a change based on a stale catalog revision.
	ErrRevisionChanged = errors.New("catalog revision changed since it was read")
	// ErrRename reports an attempt to change the ID of an existing rule.
	ErrRename = errors.New("rule ID cannot change")
	// ErrNotConsole reports a reset of a rule the console has not changed.
	ErrNotConsole = errors.New("rule is not in the console rules file")
	// ErrConsoleChanged reports a console file edited on disk since it was loaded.
	ErrConsoleChanged = errors.New(RulesFile + " changed on disk since it was loaded; reload the rules first")
)

// consoleDoc is the console rules file as YAML nodes, so hand edits of other
// entries survive a save unchanged.
type consoleDoc struct {
	entries    []*yaml.Node
	exceptions []*yaml.Node
}

func parseConsole(raw []byte) (*consoleDoc, error) {
	fail := func(err error) error { return &rules.LayerError{File: RulesFile, Err: err} }
	if raw == nil {
		return &consoleDoc{}, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fail(&rules.ConfigError{Kind: rules.ConfigErrorInvalidYAML, Detail: err.Error()})
	}
	if len(doc.Content) == 0 {
		return &consoleDoc{}, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, fail(&rules.ConfigError{Kind: rules.ConfigErrorInvalidYAML, Detail: "not a rules document"})
	}
	// The snapshot's catalog loader has validated the shape of both sequences.
	out := &consoleDoc{}
	if i := field(root, "rules"); i >= 0 {
		out.entries = root.Content[i].Content
	}
	if i := field(root, "exceptions"); i >= 0 {
		out.exceptions = root.Content[i].Content
	}
	return out, nil
}

func entryInfo(n *yaml.Node) (id rules.RuleID, override bool) {
	for i := 0; i+1 < len(n.Content); i += 2 {
		switch n.Content[i].Value {
		case "id":
			id = rules.RuleID(n.Content[i+1].Value)
		case "override":
			override = n.Content[i+1].Value == "true"
		}
	}
	return id, override
}

func (d *consoleDoc) find(id rules.RuleID) int {
	return slices.IndexFunc(d.entries, func(n *yaml.Node) bool { i, _ := entryInfo(n); return i == id })
}

func (d *consoleDoc) set(id rules.RuleID, node *yaml.Node) {
	if i := d.find(id); i >= 0 {
		d.entries[i] = node
	} else {
		d.entries = append(d.entries, node)
	}
}

func (d *consoleDoc) remove(id rules.RuleID) bool {
	before := len(d.entries)
	d.entries = slices.DeleteFunc(d.entries, func(n *yaml.Node) bool { i, _ := entryInfo(n); return i == id })
	return len(d.entries) != before
}

func scalar(tag, value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
}

// put stores rule as the console wants it to run: a patch over the rule
// below the console, nothing when it equals that rule, or the whole rule.
func (d *consoleDoc) put(snap *Snapshot, rule rules.Rule) error {
	base, below := snap.Base(rule.ID)
	if !below {
		var node yaml.Node
		if err := node.Encode(rule); err != nil {
			return err
		}
		d.set(rule.ID, &node)
		return nil
	}
	patch, err := rules.Diff(base, rule)
	if err != nil {
		return err
	}
	if len(patch.Content) == 0 {
		d.remove(rule.ID)
		return nil
	}
	node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: append([]*yaml.Node{
		scalar("!!str", "id"), scalar("!!str", string(rule.ID)), scalar("!!str", "override"), scalar("!!bool", "true"),
	}, patch.Content...)}
	d.set(rule.ID, node)
	return nil
}

func (d *consoleDoc) setAction(snap *Snapshot, id rules.RuleID, action rules.RuleAction) error {
	rule, ok := snap.Rule(id)
	if !ok {
		return ErrUnknownRule
	}
	rule.Action = action
	return d.put(snap, rule)
}

// keepAction records a switch for a rule absent from the catalog.
func (d *consoleDoc) keepAction(id rules.RuleID, action rules.RuleAction) error {
	d.set(id, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		scalar("!!str", "id"), scalar("!!str", string(id)), scalar("!!str", "override"), scalar("!!bool", "true"),
		scalar("!!str", "action"), scalar("!!str", string(action)),
	}})
	return nil
}

// encode writes the file, or returns nil when no entry is left.
func (d *consoleDoc) encode() ([]byte, error) {
	if len(d.entries) == 0 && len(d.exceptions) == 0 {
		return nil, nil
	}
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		scalar("!!str", "version"), scalar("!!int", "2"),
	}}
	if len(d.entries) > 0 {
		root.Content = append(root.Content, scalar("!!str", "rules"), &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: d.entries})
	}
	if len(d.exceptions) > 0 {
		root.Content = append(root.Content, scalar("!!str", "exceptions"), &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: d.exceptions})
	}
	var buf bytes.Buffer
	buf.WriteString(rulesHeader)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	rules.PreserveMultilineText(root)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// --- Console operations ------------------------------------------------------

// rebuild compiles the running layers with doc as the console layer. Nothing
// is read from disk: hand-written layers change only through a reload.
func (m *Manager) rebuild(snap *Snapshot, doc *consoleDoc) (*Snapshot, error) {
	data, err := doc.encode()
	if err != nil {
		return nil, err
	}
	in := snap.in
	in.files = maps.Clone(in.files)
	in.console = data
	return m.build(in)
}

func (m *Manager) consoleOf(snap *Snapshot) (*consoleDoc, error) {
	return parseConsole(snap.in.console)
}

// writeConsole stores the console layer of next, refusing to overwrite a
// file someone changed on disk since it was read.
func (m *Manager) writeConsole(next *Snapshot) error {
	return m.installConsole(next, nil)
}

func (m *Manager) installConsole(next *Snapshot, beforeRename func() error) error {
	key := rulesPrefix + RulesFile
	path := filepath.Join(m.ruleDir, RulesFile)
	var staged string
	if next.in.console != nil {
		if err := os.MkdirAll(m.ruleDir, 0700); err != nil {
			return err
		}
		var err error
		staged, err = stageFile(m.ruleDir, next.in.console, 0600)
		if err != nil {
			return err
		}
		defer removeStaged(staged)
	}
	if err := checkFileHash(path, next.in.files[key], ErrConsoleChanged); err != nil {
		return err
	}
	if beforeRename != nil {
		if err := beforeRename(); err != nil {
			return err
		}
	}
	if staged == "" {
		if err := os.Remove(path); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else {
			syncInstalledDir(m.ruleDir)
		}
		delete(next.in.files, key)
		return nil
	}
	if err := os.Rename(staged, path); err != nil {
		return err
	}
	syncInstalledDir(m.ruleDir)
	next.in.files[key] = digest(next.in.console)
	return nil
}

func checkFileHash(path, expected string, changed error) error {
	raw, err := os.ReadFile(path)
	disk := ""
	switch {
	case err == nil:
		disk = digest(raw)
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	if disk != expected {
		return changed
	}
	return nil
}

func (m *Manager) commit(previous, next *Snapshot, audit ...Audit) error {
	if len(audit) > 0 {
		if err := audit[0].expect(previous); err != nil {
			return err
		}
	}
	if err := m.writeConsole(next); err != nil {
		return err
	}
	change := Change{Trigger: TriggerConsole, Previous: previous, Next: next}
	if len(audit) > 0 {
		change.Audit = audit[0]
	}
	if err := m.publish(change); err != nil {
		return errors.Join(err, m.restoreConsole(previous, next))
	}
	return nil
}

// SetAction switches one rule at runtime and keeps the switch across restarts.
func (m *Manager) SetAction(id rules.RuleID, action rules.RuleAction) error {
	return m.SetActions([]rules.RuleID{id}, action)
}

// SetActions switches several rules at once: all of them change, or none.
// Choosing the action the layers below define drops the console entry.
func (m *Manager) SetActions(ids []rules.RuleID, action rules.RuleAction) error {
	return m.SetActionsFor(ids, action, 0, Audit{})
}

// SetActionsFor applies an audited bulk switch. A zero duration makes it permanent.
func (m *Manager) SetActionsFor(ids []rules.RuleID, action rules.RuleAction, duration time.Duration, audit Audit) error {
	if duration != 0 && (duration < time.Minute || duration > 30*24*time.Hour || action == rules.Enforce) {
		return errors.New("temporary switches require disabled or observe and a duration from 1 minute to 30 days")
	}
	if err := action.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	snap := m.Snapshot()
	doc, err := m.consoleOf(snap)
	if err != nil {
		return err
	}
	deadline := m.now().Add(duration).UTC()
	for _, id := range slices.Compact(slices.Sorted(slices.Values(ids))) {
		if duration == 0 {
			err = doc.setAction(snap, id, action)
		} else {
			err = doc.setTimedAction(snap, id, action, deadline)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
	}
	next, err := m.rebuild(snap, doc)
	if err != nil {
		return err
	}
	return m.commit(snap, next, audit)
}

// RuleSource describes one rule for the editor.
type RuleSource struct {
	ID string `json:"id"`
	// YAML is the rule as running.
	YAML    string `json:"yaml"`
	Version string `json:"version"`
	rules.Source
	// Editable is kept for older consoles: the console layer can change any rule.
	Editable bool `json:"editable"`
	// Console is set when the console rules file defines or overrides the rule.
	Console bool `json:"console"`
	// BaseYAML is the rule without the console layer, for diff and reset.
	BaseYAML string `json:"base_yaml,omitempty"`
	// Patch is the console entry of the rule as stored.
	Patch string `json:"patch,omitempty"`
}

// Source describes a rule of the current catalog.
func (m *Manager) Source(id rules.RuleID) (RuleSource, error) {
	snap := m.Snapshot()
	src, ok := snap.Sources[id]
	if !ok {
		return RuleSource{}, ErrUnknownRule
	}
	out := RuleSource{ID: string(id), YAML: snap.RuleYAML[id], Version: snap.Versions[id], Source: src, Editable: true}
	doc, err := m.consoleOf(snap)
	if err != nil {
		return RuleSource{}, err
	}
	if i := doc.find(id); i >= 0 {
		out.Console = true
		b, err := yaml.Marshal(doc.entries[i])
		if err != nil {
			return RuleSource{}, err
		}
		out.Patch = string(b)
	}
	if base, ok := snap.Base(id); ok {
		b, err := yaml.Marshal(base)
		if err != nil {
			return RuleSource{}, err
		}
		out.BaseYAML = string(b)
	}
	return out, nil
}

// Draft is an unsaved rule compiled against the rest of the catalog. Its
// analyses run through the engine's public Evaluate on the policy specs below.
type Draft struct {
	Rule rules.Rule
	// Candidate is the catalog with the draft in place; Current is in service.
	Candidate, Current *Snapshot
	// Alone holds only the draft, enforced, with the effective exceptions, to
	// see matches that other rules take over.
	Alone engine.PolicySpec

	previous, next *Snapshot
}

// Draft compiles source as a replacement for the rule replaces, or as a new
// rule when replaces is empty. Nothing is written. On error the partial draft
// still carries Current, so editor diagnostics use the same snapshot.
func (m *Manager) Draft(source []byte, replaces rules.RuleID) (*Draft, error) {
	snap := m.Snapshot()
	d, err := m.draftFrom(snap, source, replaces, "")
	if err != nil {
		// Preserve the request's snapshot even when the draft is invalid.
		return &Draft{Current: snap}, err
	}
	return d, nil
}

// SaveRule applies a draft and keeps it in the console rules file.
func (m *Manager) SaveRule(source []byte, replaces rules.RuleID, audit ...Audit) (rules.RuleID, error) {
	var detail Audit
	if len(audit) > 0 {
		detail = audit[0]
	}
	return m.SaveRuleAtVersion(source, replaces, "", detail)
}

// SaveRuleAtVersion checks the version and saves under the same lock. A versioned
// edit that keeps the action also keeps its temporary override and restore target.
func (m *Manager) SaveRuleAtVersion(source []byte, replaces rules.RuleID, version string, audit Audit) (rules.RuleID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.draft(source, replaces, version)
	if err != nil {
		return "", err
	}
	if err = m.commit(d.previous, d.next, audit); err != nil {
		return "", err
	}
	return d.Rule.ID, nil
}

// DeleteRule drops the console entry of a rule: a rule defined below the
// console returns to that definition, a rule created in the console leaves
// the catalog.
func (m *Manager) DeleteRule(id rules.RuleID, audit ...Audit) error {
	var detail Audit
	if len(audit) > 0 {
		detail = audit[0]
	}
	return m.DeleteRuleAtVersion(id, "", detail)
}

// DeleteRuleAtVersion checks the expected version and deletes under one lock.
// An empty version preserves the unversioned DeleteRule API.
func (m *Manager) DeleteRuleAtVersion(id rules.RuleID, version string, audit Audit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	snap := m.Snapshot()
	if _, ok := snap.Sources[id]; !ok && !slices.Contains(snap.Orphans, id) {
		return ErrUnknownRule
	}
	if version != "" && version != snap.Versions[id] {
		return ErrRuleChanged
	}
	doc, err := m.consoleOf(snap)
	if err != nil {
		return err
	}
	if !doc.remove(id) {
		return ErrNotConsole
	}
	next, err := m.rebuild(snap, doc)
	if err != nil {
		return err
	}
	return m.commit(snap, next, audit)
}

func (m *Manager) draft(source []byte, replaces rules.RuleID, version string) (*Draft, error) {
	return m.draftFrom(m.Snapshot(), source, replaces, version)
}

func (m *Manager) draftFrom(snap *Snapshot, source []byte, replaces rules.RuleID, version string) (*Draft, error) {
	rule, err := rules.DecodeRule(source)
	if err != nil {
		return nil, err
	}
	previous, exists := snap.Rule(rule.ID)
	if version != "" && version != snap.Versions[replaces] {
		return nil, ErrRuleChanged
	}
	switch {
	case replaces != "" && rule.ID != replaces:
		return nil, ErrRename
	case replaces == "" && exists:
		return nil, ErrRuleExists
	case replaces != "" && !exists:
		return nil, ErrUnknownRule
	}
	doc, err := m.consoleOf(snap)
	if err != nil {
		return nil, err
	}
	var timed *yaml.Node
	if version != "" && previous.Action == rule.Action && !snap.Expires[rule.ID].IsZero() {
		timed = doc.entries[doc.find(rule.ID)]
	}
	if err = doc.put(snap, rule); err != nil {
		return nil, err
	}
	if timed != nil {
		if doc.find(rule.ID) < 0 {
			if err := doc.keepAction(rule.ID, rule.Action); err != nil {
				return nil, err
			}
		}
		entry := doc.entries[doc.find(rule.ID)]
		for _, k := range []string{"action", "expires", "restore_action"} {
			if i := field(timed, k); i >= 0 {
				setString(entry, k, timed.Content[i].Value)
			}
		}
	}
	next, err := m.rebuild(snap, doc)
	if err != nil {
		return nil, err
	}
	alone, err := aloneSpec(rule, next.Catalog.Exceptions)
	if err != nil {
		return nil, err
	}
	alone.RevisionSalt = slices.Clone(snap.revisionSalt)
	return &Draft{Rule: rule, Candidate: next, Current: snap, Alone: alone, previous: snap, next: next}, nil
}

// aloneSpec is a policy of the draft rule only, enforced, with the effective
// exceptions. The rule is the policy's whole built-in catalog (a nil Builtins
// would mean the shipped catalog); the exceptions apply as a layer above it.
func aloneSpec(rule rules.Rule, exceptions []rules.Exception) (engine.PolicySpec, error) {
	rule.Action = rules.Enforce
	source, err := yaml.Marshal(struct {
		Version int          `yaml:"version"`
		Rules   []rules.Rule `yaml:"rules"`
	}{2, []rules.Rule{rule}})
	if err != nil {
		return engine.PolicySpec{}, err
	}
	spec := engine.PolicySpec{Builtins: oneFile{name: "draft.yaml", data: source}}
	if len(exceptions) > 0 {
		layer, err := yaml.Marshal(struct {
			Version    int               `yaml:"version"`
			Exceptions []rules.Exception `yaml:"exceptions"`
		}{2, exceptions})
		if err != nil {
			return engine.PolicySpec{}, err
		}
		spec.Layers = []engine.Layer{{Name: "draft-exceptions.yaml", YAML: layer}}
	}
	return spec, nil
}

// writeAtomic replaces dir/name so a crash never leaves half a file.
func writeAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return replaceAtomic(dir, name, data, 0600)
}

var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// A committed change must still be published when durability cannot be confirmed.
func syncInstalledDir(dir string) {
	if err := syncDir(dir); err != nil {
		slog.Warn("cannot sync rule directory", "directory", dir, "error", err)
	}
}

func removeStaged(path string) {
	if err := os.Remove(path); err == nil {
		syncInstalledDir(filepath.Dir(path))
	}
}

func replaceAtomic(dir, name string, data []byte, mode os.FileMode) error {
	staged, err := stageFile(dir, data, mode)
	if err != nil {
		return err
	}
	defer removeStaged(staged)
	if err := os.Rename(staged, filepath.Join(dir, name)); err != nil {
		return err
	}
	syncInstalledDir(dir)
	return nil
}

func stageFile(dir string, data []byte, mode os.FileMode) (string, error) {
	tmp, err := os.CreateTemp(dir, ".llm-guard-rule-*")
	if err != nil {
		return "", err
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

// Restore only our own write; a concurrent editor is never overwritten.
func (m *Manager) restoreConsole(previous, written *Snapshot) error {
	rollback := *previous
	rollback.in.files = maps.Clone(previous.in.files)
	key := rulesPrefix + RulesFile
	rollback.in.files[key] = written.in.files[key]
	return m.writeConsole(&rollback)
}
