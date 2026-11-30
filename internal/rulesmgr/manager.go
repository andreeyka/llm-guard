// Package rulesmgr owns the running rule catalog. It reads the rule layers
// from disk, compiles them into an immutable snapshot and swaps it in
// atomically: on any error the running snapshot stays. The console edits the
// top layer, console-rules.yaml, through the same path.
package rulesmgr

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/rules"
	"llm-guard/internal/config"
	"llm-guard/internal/endpoints"
)

// Snapshot is immutable after publication. Consumers retain it for a whole flow.
type Snapshot struct {
	Engine    *detect.Engine
	Endpoints *endpoints.Catalog
	Revision  string
	RuleYAML  map[domain.RuleID]string
	// ExceptionsYAML is the effective exception list for revision history.
	ExceptionsYAML string
	// Versions is a short hash of each rule's YAML: it changes only when that rule does.
	Versions map[domain.RuleID]string
	// Configured holds the action defined below the console layer for each
	// rule whose action the console changed.
	Configured map[domain.RuleID]domain.RuleAction
	// Expires holds active deadlines, including those on orphaned patches.
	Expires map[domain.RuleID]time.Time
	// Sources tells which layers define each rule.
	Sources map[domain.RuleID]catalog.Source
	// Orphans are console overrides of rules no longer in the catalog. They
	// stay in the console file and apply again once the rule returns.
	Orphans []domain.RuleID

	in      inputs
	catalog catalog.Catalog
	// below is the catalog without the console layer: console patches are relative to it.
	below catalog.Catalog
}

// inputs is everything a snapshot is built from, as read from disk.
type inputs struct {
	// bundles precede local layers and retain their configured order.
	bundles []catalog.LayerFile
	// layers are the hand-written project layers in directory order.
	layers []catalog.LayerFile
	// console is the console rules file, nil when there is none.
	console []byte
	routes  *endpoints.Catalog
	// files maps each input file to a hash of its content.
	files map[string]string
}

// Trigger names what started a catalog change.
type Trigger string

const (
	TriggerPack    Trigger = "pack"
	TriggerRemote  Trigger = "remote"
	TriggerStartup Trigger = "startup"
	TriggerSignal  Trigger = "signal"
	TriggerWatch   Trigger = "watch"
	TriggerManual  Trigger = "manual"
	TriggerConsole Trigger = "console"
	TriggerPromote Trigger = "promote"
	TriggerExpiry  Trigger = "expiry"
)

// Audit describes the origin and purpose of an administrative change.
type Audit struct {
	Actor  string
	Reason string
	Remote string
}

// Change is passed to listeners after a new snapshot is published.
type Change struct {
	Audit
	// Release transitions are audited even if higher layers hide every rule change.
	BundleBefore, BundleAfter string
	Trigger                   Trigger
	Previous                  *Snapshot // nil at startup
	Next                      *Snapshot
}

type Manager struct {
	// Local pack sources in the project directory are polled separately.
	excluded                         []string
	sources                          []*managedSource
	remoteOnly                       bool
	bootstrap                        bool
	ruleDir, endpointDir             string
	optionalRules, optionalEndpoints bool
	mu                               sync.Mutex
	current                          atomic.Pointer[Snapshot]
	listeners                        []func(Change)
	problemListeners                 []func(*Problem)
	now                              func() time.Time
	// readOnly keeps every change in memory, for checks.
	readOnly bool
	// A reload blocked only by expiry must be retried even when file watching is off.
	retryExpiryReload Trigger

	statusMu sync.Mutex
	status   loadState
}

// ActionsFile is where earlier versions kept console switches. A reload
// folds it into the console rules file and removes it.
const ActionsFile = "console-actions.json"

type actionsDoc struct {
	Version int                                 `json:"version"`
	Actions map[domain.RuleID]domain.RuleAction `json:"actions"`
}

// ErrUnknownRule reports a rule absent from the catalog.
var ErrUnknownRule = errors.New("rule is not in the catalog")

func New(dir string, optionalDir bool) (*Manager, error) {
	return NewWithEndpoints(dir, optionalDir, "./endpoints.d", true)
}

func NewWithEndpoints(ruleDir string, optionalRules bool, endpointDir string, optionalEndpoints bool, listeners ...func(Change)) (*Manager, error) {
	return NewWithSources(ruleDir, optionalRules, endpointDir, optionalEndpoints, nil, nil, listeners...)
}

func NewWithSources(ruleDir string, optionalRules bool, endpointDir string, optionalEndpoints bool, packs []config.PackConfig, remote *config.RemoteConfig, listeners ...func(Change)) (*Manager, error) {
	m := &Manager{ruleDir: ruleDir, optionalRules: optionalRules, endpointDir: endpointDir, optionalEndpoints: optionalEndpoints, now: time.Now, listeners: listeners}
	if err := m.initSources(packs, remote); err != nil {
		return nil, err
	}
	if err := m.ReloadBy(TriggerStartup); err != nil {
		return nil, err
	}
	return m, nil
}

// Check loads the same inputs as startup without writing files.
func Check(ruleDir string, optionalRules bool, endpointDir string, optionalEndpoints bool) (Status, error) {
	return CheckSources(ruleDir, optionalRules, endpointDir, optionalEndpoints, nil, nil)
}

func CheckSources(ruleDir string, optionalRules bool, endpointDir string, optionalEndpoints bool, packs []config.PackConfig, remote *config.RemoteConfig) (Status, error) {
	m := &Manager{ruleDir: ruleDir, optionalRules: optionalRules, endpointDir: endpointDir, optionalEndpoints: optionalEndpoints, now: time.Now, readOnly: true}
	if err := m.initSources(packs, remote); err != nil {
		m.failed(TriggerManual, nil, err)
		return m.Status(), err
	}
	err := m.ReloadBy(TriggerManual)
	return m.Status(), err
}

func CheckLayers(layers []catalog.LayerFile) error {
	routes, err := endpoints.Load(endpoints.Builtin, nil)
	if err != nil {
		return err
	}
	_, err = (&Manager{}).build(inputs{layers: layers, routes: routes})
	return err
}

func (m *Manager) Snapshot() *Snapshot    { return m.current.Load() }
func (m *Manager) Engine() *detect.Engine { return m.Snapshot().Engine }

// Dir is the project rules directory.
func (m *Manager) Dir() string { return m.ruleDir }

// OnChange registers a listener called, in order, after every published
// change. It runs under the manager lock and must not call back into it.
func (m *Manager) OnChange(f func(Change)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listeners = append(m.listeners, f)
}

// OnReloadProblem reports failed reloads and sends nil when a disk failure clears.
// Like OnChange, listeners run under the manager lock.
func (m *Manager) OnReloadProblem(f func(*Problem)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.problemListeners = append(m.problemListeners, f)
}

func (m *Manager) reportProblem(p *Problem) {
	if p == nil {
		m.statusMu.Lock()
		p = Describe(m.status.err)
		m.statusMu.Unlock()
		for _, s := range m.sources {
			if p == nil {
				p = s.problem
			}
		}
	}
	for _, f := range m.problemListeners {
		f(p)
	}
}

// A concurrent reload may already have replaced the failed attempt or snapshot.
func (m *Manager) clearRevertedProblem(sum, failed fileFingerprint) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sum != fingerprint(m.Snapshot().in.files) {
		return
	}
	m.statusMu.Lock()
	if m.status.failedFiles != failed {
		m.statusMu.Unlock()
		return
	}
	m.status.err, m.status.failedFiles = nil, fileFingerprint{}
	m.statusMu.Unlock()
	m.reportProblem(nil)
}

func directory(path string, optional bool) (fs.FS, error) {
	_, err := os.Stat(path)
	if optional && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return os.DirFS(path), err
}

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Separate the console layer so its own writes can update the watcher's
// failed fingerprint without accepting unrelated changes on disk.
type fileFingerprint struct{ layers, console string }

func fingerprint(files map[string]string) fileFingerprint {
	h := sha256.New()
	for _, k := range slices.Sorted(maps.Keys(files)) {
		if k != rulesPrefix+RulesFile {
			fmt.Fprintf(h, "%s\x00%s\x00", k, files[k])
		}
	}
	return fileFingerprint{layers: hex.EncodeToString(h.Sum(nil)), console: files[rulesPrefix+RulesFile]}
}

const (
	rulesPrefix     = "rules/"
	endpointsPrefix = "endpoints/"
)

// scanDir hashes the YAML files of dir, and the files named in extra.
func scanDir(dir string, optional bool, prefix string, files map[string]string, excluded []string, extra ...string) error {
	fsys, err := directory(dir, optional)
	if err != nil || fsys == nil {
		return err
	}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || slices.Contains(excluded, name) || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".yaml") && !slices.Contains(extra, name) {
			continue
		}
		raw, err := fs.ReadFile(fsys, name)
		if err != nil {
			return err
		}
		files[prefix+name] = digest(raw)
	}
	return nil
}

// scan hashes every input file on disk without parsing anything.
func (m *Manager) scan() (map[string]string, error) {
	files := map[string]string{}
	if m.remoteOnly {
		for _, name := range []string{RulesFile, ActionsFile} {
			raw, err := os.ReadFile(filepath.Join(m.ruleDir, name))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			files[rulesPrefix+name] = digest(raw)
		}
	} else if err := scanDir(m.ruleDir, m.optionalRules, rulesPrefix, files, m.excluded, ActionsFile); err != nil {
		return nil, err
	}
	if err := scanDir(m.endpointDir, m.optionalEndpoints, endpointsPrefix, files, nil); err != nil {
		return nil, err
	}
	return files, nil
}

// readInputs reads all layers. Endpoint files are hashed before they are
// parsed, so a change racing the read is seen as pending, never as loaded.
func (m *Manager) readInputs() (in inputs, legacy []byte, err error) {
	in.files = map[string]string{}
	if err = scanDir(m.endpointDir, m.optionalEndpoints, endpointsPrefix, in.files, nil); err != nil {
		return in, nil, err
	}
	in.bundles = m.bundleLayers(nil, nil)
	dir, err := directory(m.ruleDir, m.optionalRules)
	if err != nil {
		return in, nil, err
	}
	if dir != nil {
		var layers []catalog.LayerFile
		if m.remoteOnly {
			raw, e := fs.ReadFile(dir, RulesFile)
			if e == nil {
				layers = []catalog.LayerFile{{Name: RulesFile, Data: raw}}
			} else if !errors.Is(e, fs.ErrNotExist) {
				return in, nil, e
			}
		} else {
			layers, err = catalog.ReadLayers(dir, m.excluded...)
		}
		if err != nil {
			return in, nil, err
		}
		for _, l := range layers {
			in.files[rulesPrefix+l.Name] = digest(l.Data)
			if l.Name == RulesFile {
				in.console = l.Data
			} else {
				in.layers = append(in.layers, l)
			}
		}
		legacy, err = fs.ReadFile(dir, ActionsFile)
		if errors.Is(err, fs.ErrNotExist) {
			legacy, err = nil, nil
		}
		if err != nil {
			return in, nil, err
		}
		if legacy != nil {
			in.files[rulesPrefix+ActionsFile] = digest(legacy)
		}
	}
	ed, err := directory(m.endpointDir, m.optionalEndpoints)
	if err != nil {
		return in, nil, err
	}
	if in.routes, err = endpoints.Load(endpoints.Builtin, ed); err != nil {
		return in, nil, &catalog.LayerError{File: "endpoints", Err: err}
	}
	return in, legacy, nil
}

// Reload rereads every layer, as SIGHUP does.
func (m *Manager) Reload() error { return m.ReloadBy(TriggerSignal) }

// ReloadBy rereads every layer from disk and publishes the result. On error
// the running snapshot stays and Status reports the failure.
func (m *Manager) ReloadBy(trigger Trigger) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reloadLocked(trigger)
}

func (m *Manager) reloadLocked(trigger Trigger) error {
	m.retryExpiryReload = ""
	in, legacy, err := m.readInputs()
	var next *Snapshot
	if err == nil && !m.remoteOnly {
		err = m.recoverPromotion(&in)
	}
	if err == nil {
		next, err = m.build(in)
	}
	if err == nil && legacy != nil {
		next, err = m.migrateActions(next, legacy)
	}
	loaded := next
	if err == nil {
		next, err = m.expiredSnapshot(loaded)
		if err == nil && next != loaded && !m.readOnly {
			err = m.writeConsole(next)
		}
		if err != nil {
			m.retryExpiryReload = trigger
			m.setExpiryError(err, in.files)
			return err
		}
	}
	if err == nil && legacy != nil && !m.readOnly {
		if next == loaded {
			err = m.writeConsole(next)
		}
		if err == nil {
			err = os.Remove(filepath.Join(m.ruleDir, ActionsFile))
			if err == nil {
				delete(next.in.files, rulesPrefix+ActionsFile)
				slog.Info("console switches moved into the console rules file", "from", ActionsFile, "to", RulesFile)
			}
		}
	}
	if err == nil && m.bootstrap && !m.readOnly {
		err = m.persistBootstrap()
	}
	if err != nil {
		m.failed(trigger, in.files, err)
		m.reportProblem(Describe(err))
		slog.Warn("rules not reloaded, the running catalog stays", "trigger", trigger, "error", err)
		return err
	}
	m.setExpiryError(nil, nil)
	previous := m.Snapshot()
	change := Change{Trigger: trigger, Previous: previous, Next: loaded}
	if next == loaded {
		m.publish(change)
	} else {
		// Only the cleaned snapshot enters service. History still records the
		// loaded files followed by the expiry that changed them.
		expiry := expiryChange(loaded, next)
		m.current.Store(next)
		m.recordChange(change)
		m.recordChange(expiry)
	}
	if previous == nil || previous.Revision != next.Revision {
		slog.Info("rules loaded", "trigger", trigger, "rules", len(next.catalog.Rules), "revision", next.Revision[:12])
	}
	return nil
}

// migrateActions folds legacy switches into the candidate console layer.
func (m *Manager) migrateActions(next *Snapshot, legacy []byte) (*Snapshot, error) {
	var doc actionsDoc
	if err := json.Unmarshal(legacy, &doc); err != nil || doc.Version != 1 {
		return nil, &catalog.LayerError{File: ActionsFile, Err: errors.New("invalid console actions")}
	}
	console, err := parseConsole(next.in.console)
	if err != nil {
		return nil, err
	}
	for _, id := range slices.Sorted(maps.Keys(doc.Actions)) {
		a := doc.Actions[id]
		if a.Validate() != nil {
			return nil, &catalog.LayerError{File: ActionsFile, Err: fmt.Errorf("invalid action for %s", id)}
		}
		if err = console.setAction(next, id, a); errors.Is(err, ErrUnknownRule) {
			// A switch for a rule absent now waits, as it did in the old file.
			err = console.keepAction(id, a)
		}
		if err != nil {
			return nil, err
		}
	}
	return m.rebuild(next, console)
}

func (m *Manager) publish(c Change) {
	m.current.Store(c.Next)
	m.recordChange(c)
}

func (m *Manager) recordChange(c Change) {
	if m.loaded(c.Trigger, c.Previous, c.Next) {
		m.reportProblem(nil)
	}
	for _, f := range m.listeners {
		f(c)
	}
}

// build compiles a snapshot: the hand-written layers, then the console layer.
func (m *Manager) build(in inputs) (*Snapshot, error) {
	below, err := catalog.LoadLayerFiles(rules.FS, slices.Concat(in.bundles, in.layers))
	if err != nil {
		return nil, err
	}
	full := below.Clone()
	configured := map[domain.RuleID]domain.RuleAction{}
	if in.console != nil {
		if err = full.Apply(catalog.LayerFile{Name: RulesFile, Data: in.console}); err != nil {
			return nil, err
		}
		// Apply updates existing rules in place and appends new definitions.
		for i, rule := range below.Rules {
			if full.Rules[i].Action != rule.Action {
				configured[rule.ID] = rule.Action
			}
		}
	}
	if err = checkExamples(full); err != nil {
		return nil, err
	}
	engine, err := detect.New(full)
	if err != nil {
		var ce *catalog.ConfigError
		if errors.As(err, &ce) {
			if file := full.Sources[ce.RuleID].File; file != "" {
				return nil, &catalog.LayerError{File: file, Err: err}
			}
		}
		return nil, err
	}
	source, err := full.EffectiveYAML()
	if err != nil {
		return nil, err
	}
	versions := make(map[domain.RuleID]string, len(source))
	h := sha256.New()
	enc := json.NewEncoder(h)
	// Rule order participates in detection precedence.
	for _, r := range full.Rules {
		versions[r.ID] = catalog.RuleVersion(source[r.ID])
		if err = enc.Encode(source[r.ID]); err != nil {
			return nil, err
		}
	}
	var exceptionsYAML string
	if len(full.Exceptions) > 0 {
		data, err := yaml.Marshal(full.Exceptions)
		if err != nil {
			return nil, err
		}
		exceptionsYAML = string(data)
		if err := enc.Encode(exceptionsYAML); err != nil {
			return nil, err
		}
	}
	if err = enc.Encode(in.routes.Entries()); err != nil {
		return nil, err
	}
	return &Snapshot{Engine: engine, Endpoints: in.routes, Revision: hex.EncodeToString(h.Sum(nil)), RuleYAML: source, ExceptionsYAML: exceptionsYAML,
		Versions: versions, Configured: configured, Expires: full.Expires, Sources: full.Sources, Orphans: full.Orphans,
		in: in, catalog: full, below: below}, nil
}

// Rule returns the rule as running, or false.
func (s *Snapshot) Rule(id domain.RuleID) (catalog.Rule, bool) {
	if i := s.catalog.Index(id); i >= 0 {
		return s.catalog.Rules[i], true
	}
	return catalog.Rule{}, false
}

// Base returns the rule as the layers below the console define it.
func (s *Snapshot) Base(id domain.RuleID) (catalog.Rule, bool) {
	if i := s.below.Index(id); i >= 0 {
		return s.below.Rules[i], true
	}
	return catalog.Rule{}, false
}

// Watch reloads the rules when their files change on disk, checking every
// interval. A change is applied once the files stay the same for one more
// interval, so a save in progress is not read half-written. A failed set of
// files is not retried until it changes again.
func (m *Manager) Watch(stop <-chan struct{}, every time.Duration) {
	m.statusMu.Lock()
	m.status.watch = every
	m.statusMu.Unlock()
	t := time.NewTicker(every)
	defer t.Stop()
	var seen fileFingerprint
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		files, err := m.scan()
		if err != nil {
			continue
		}
		sum := fingerprint(files)
		m.statusMu.Lock()
		failed, pendingExpiry := m.status.failedFiles, m.status.expiryFiles
		m.statusMu.Unlock()
		if sum == fingerprint(m.Snapshot().in.files) {
			// The files are back to what runs: a failure of other files is moot.
			if failed != (fileFingerprint{}) {
				m.clearRevertedProblem(sum, failed)
			}
			seen = fileFingerprint{}
			continue
		}
		if sum == failed || sum == pendingExpiry {
			seen = fileFingerprint{}
			continue
		}
		if sum != seen {
			seen = sum
			continue
		}
		seen = fileFingerprint{}
		_ = m.ReloadBy(TriggerWatch)
	}
}

// --- Load status -------------------------------------------------------------

type loadState struct {
	loadedAt    time.Time
	loadedBy    Trigger
	attemptAt   time.Time
	attemptBy   Trigger
	err         error
	expiryErr   error
	expiryFiles fileFingerprint // Unchanged expiry failures retry on the expiry timer.
	failedFiles fileFingerprint
	watch       time.Duration
}

func (m *Manager) loaded(trigger Trigger, previous, next *Snapshot) (resolved bool) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	now := m.now()
	m.status.loadedAt, m.status.loadedBy = now, trigger
	if (trigger == TriggerPack || trigger == TriggerRemote || trigger == TriggerConsole || trigger == TriggerPromote || trigger == TriggerExpiry) && m.status.err != nil {
		key := rulesPrefix + RulesFile
		if m.status.failedFiles.layers != "" && m.status.failedFiles.console == previous.in.files[key] {
			m.status.failedFiles.console = next.in.files[key]
		}
		return false
	}
	resolved = m.status.err != nil
	m.status.attemptAt, m.status.attemptBy = now, trigger
	m.status.err, m.status.failedFiles = nil, fileFingerprint{}
	return resolved
}

func (m *Manager) failed(trigger Trigger, files map[string]string, err error) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	m.status.attemptAt, m.status.attemptBy, m.status.err = m.now(), trigger, err
	m.status.expiryFiles = fileFingerprint{}
	if files != nil {
		m.status.failedFiles = fingerprint(files)
	}
}

// Status is the state of the rule files and of the last load, for the console.
type Status struct {
	Packs     []PackStatus `json:"packs,omitempty"`
	Remote    *PackStatus  `json:"remote,omitempty"`
	Dir       string       `json:"dir"`
	Revision  string       `json:"revision"`
	LoadedAt  time.Time    `json:"loaded_at"`
	LoadedBy  Trigger      `json:"loaded_by"`
	AttemptAt time.Time    `json:"attempt_at"`
	AttemptBy Trigger      `json:"attempt_by"`
	// Error is the failure of the last attempt; nil when it succeeded.
	Error  *Problem `json:"error,omitempty"`
	Expiry *Problem `json:"expiry,omitempty"`
	// Changed lists files on disk that differ from the loaded ones.
	Changed []FileChange `json:"changed"`
	Files   []FileInfo   `json:"files"`
	Orphans []string     `json:"orphans"`
	// WatchSeconds is the polling interval; 0 when files are not watched.
	WatchSeconds float64 `json:"watch_seconds"`
}

type FileChange struct {
	File string `json:"file"`
	// Change is added, removed or modified.
	Change string `json:"change"`
}

type FileInfo struct {
	Name string `json:"name"`
	// Kind is builtin, project, console or endpoints.
	Kind  string `json:"kind"`
	Rules int    `json:"rules"`
}

// Problem is a load failure in terms of files, rules and fields.
type Problem struct {
	File    string `json:"file,omitempty"`
	Rule    string `json:"rule,omitempty"`
	Field   string `json:"field,omitempty"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail,omitempty"`
	Message string `json:"message"`
}

// Describe turns a load or edit error into a Problem.
func Describe(err error) *Problem {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrConsoleChanged) {
		return &Problem{File: RulesFile, Kind: "console_changed", Message: err.Error()}
	}
	p := &Problem{Kind: "io", Message: err.Error()}
	var le *catalog.LayerError
	if errors.As(err, &le) {
		p.File = le.File
	}
	var ce *catalog.ConfigError
	if errors.As(err, &ce) {
		p.Kind, p.Rule, p.Field, p.Detail, p.Message = string(ce.Kind), string(ce.RuleID), ce.Field, ce.Detail, ce.Kind.Description()
	} else if le != nil {
		p.Kind, p.Message = "invalid_file", le.Err.Error()
	}
	return p
}

func (m *Manager) Status() Status {
	// Capture metadata and provenance from the same publication.
	m.mu.Lock()
	snap := m.Snapshot()
	if snap == nil {
		snap = &Snapshot{}
	}
	m.statusMu.Lock()
	st := m.status
	m.statusMu.Unlock()
	out := Status{Dir: m.ruleDir, Revision: snap.Revision, LoadedAt: st.loadedAt, LoadedBy: st.loadedBy,
		AttemptAt: st.attemptAt, AttemptBy: st.attemptBy, Error: Describe(st.err), Expiry: Describe(st.expiryErr),
		WatchSeconds: st.watch.Seconds(), Changed: []FileChange{}, Orphans: []string{}}
	m.bundleStatus(&out)
	m.mu.Unlock()
	if disk, err := m.scan(); err == nil {
		for _, name := range slices.Sorted(maps.Keys(disk)) {
			if was, ok := snap.in.files[name]; !ok {
				out.Changed = append(out.Changed, FileChange{name, "added"})
			} else if was != disk[name] {
				out.Changed = append(out.Changed, FileChange{name, "modified"})
			}
		}
		for _, name := range slices.Sorted(maps.Keys(snap.in.files)) {
			if _, ok := disk[name]; !ok {
				out.Changed = append(out.Changed, FileChange{name, "removed"})
			}
		}
	}
	sets, layers := map[string]int{}, map[string]int{}
	for _, s := range snap.Sources {
		if s.Builtin {
			sets[s.Set]++
		}
		for _, l := range s.Layers {
			layers[l]++
		}
	}
	for _, set := range slices.Sorted(maps.Keys(sets)) {
		out.Files = append(out.Files, FileInfo{Name: set + ".yaml", Kind: "builtin", Rules: sets[set]})
	}
	for _, l := range snap.in.bundles {
		kind := "remote"
		if l.Pack != "" {
			kind = "pack"
		}
		out.Files = append(out.Files, FileInfo{Name: l.Name, Kind: kind, Rules: layers[l.Name]})
	}
	for _, l := range snap.in.layers {
		out.Files = append(out.Files, FileInfo{Name: l.Name, Kind: "project", Rules: layers[l.Name]})
	}
	if snap.in.console != nil {
		out.Files = append(out.Files, FileInfo{Name: RulesFile, Kind: "console", Rules: layers[RulesFile] + len(snap.Orphans)})
	}
	for _, name := range slices.Sorted(maps.Keys(snap.in.files)) {
		if n, ok := strings.CutPrefix(name, endpointsPrefix); ok {
			out.Files = append(out.Files, FileInfo{Name: n, Kind: "endpoints"})
		}
	}
	for _, id := range snap.Orphans {
		out.Orphans = append(out.Orphans, string(id))
	}
	sort.Strings(out.Orphans)
	return out
}

// checkExamples runs each rule that declares examples on its own.
func checkExamples(c catalog.Catalog) error {
	for _, r := range c.Rules {
		if r.Examples == nil {
			continue
		}
		file := c.Sources[r.ID].File
		if file == "" {
			file = c.Sources[r.ID].Set + ".yaml"
		}
		if err := RunExamples(r, c.Exceptions...); err != nil {
			return &catalog.LayerError{File: file, Err: err}
		}
	}
	return nil
}

// Costs is the sampled scanning cost of each rule since the running catalog was built.
type Costs struct {
	Since time.Time `json:"since"`
	// SampleRate: one Detect call in SampleRate is timed.
	SampleRate int   `json:"sample_rate"`
	Calls      int64 `json:"calls"`
	// ObserveCalls counts the calls of the observe-mode engine.
	ObserveCalls int64      `json:"observe_calls"`
	Rules        []RuleCost `json:"rules"`
}

type RuleCost struct {
	Rule string `json:"rule"`
	// Mode is enforce or observe: observe rules run in their own engine.
	Mode       string `json:"mode"`
	Scans      int64  `json:"scans"`
	NS         int64  `json:"ns"`
	Candidates int64  `json:"candidates"`
}

func (m *Manager) Costs() Costs {
	snap := m.Snapshot()
	m.statusMu.Lock()
	since := m.status.loadedAt
	m.statusMu.Unlock()
	out := Costs{Since: since, SampleRate: detect.CostSample, Rules: []RuleCost{}}
	calls, costs := snap.Engine.Costs()
	out.Calls = calls
	for _, c := range costs {
		out.Rules = append(out.Rules, RuleCost{Rule: string(c.Rule), Mode: string(domain.Enforce), Scans: c.Scans, NS: c.NS, Candidates: c.Candidates})
	}
	out.ObserveCalls, costs = snap.Engine.Observer().Costs()
	for _, c := range costs {
		out.Rules = append(out.Rules, RuleCost{Rule: string(c.Rule), Mode: string(domain.Observe), Scans: c.Scans, NS: c.NS, Candidates: c.Candidates})
	}
	return out
}
