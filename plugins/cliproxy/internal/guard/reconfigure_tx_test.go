package guard

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

const brokenCandidate = "rules: {layers: [{name: broken, yaml: 'rules: [ {id: x'}]}\n"
const localRule = "version: 2\nrules:\n  - id: local-foo\n    category: PII\n    action: enforce\n    pattern: 'LOCALFOO[0-9]+'\n    layout: {value: '$match', parts: [{hide: {capture: '$value', type: asset_id}}]}\n"

func addDiskRule(t *testing.T, h *harness) {
	t.Helper()
	dir := filepath.Join(h.dataDir, "rules")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extra.yaml"), []byte(localRule), 0600); err != nil {
		t.Fatal(err)
	}
}

func historyCount(t *testing.T, r *realEngine) int {
	t.Helper()
	page, err := r.ruleHistory.List(context.Background(), "", 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	return len(page.Items)
}

func TestReconfigureRejectedLeavesNoRulesTrace(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(map[bool]string{false: "disk", true: "expired"}[expired], func(t *testing.T) {
			h := newRealHarness(t, "")
			prev := h.p.runtime()
			r := prev.eng.(*realEngine)
			snap, st, rev := r.rules.Snapshot(), r.rules.Status(), r.Status().Revision
			control, problem := r.ControlStatus()
			count := historyCount(t, r)
			addDiskRule(t, h)
			path := filepath.Join(h.dataDir, "rules", rulesmgr.RulesFile)
			var before []byte
			if expired {
				before = []byte("version: 2\nrules:\n  - id: email\n    override: true\n    action: disabled\n    expires: '2000-01-01T00:00:00Z'\n")
				if err := os.WriteFile(path, before, 0600); err != nil {
					t.Fatal(err)
				}
			}
			h.register(brokenCandidate)
			if h.p.runtime() != prev {
				t.Error("rejected candidate replaced runtime")
			}
			if r.rules.Snapshot() != snap {
				t.Error("rejected candidate published rules")
			}
			after := r.rules.Status()
			if st.Revision != after.Revision || st.LoadedAt != after.LoadedAt || st.AttemptAt != after.AttemptAt || !reflect.DeepEqual(st.Error, after.Error) {
				t.Error("rejected candidate changed load status")
			}
			c, p := r.ControlStatus()
			if c != control || p != problem || r.Status().Revision != rev {
				t.Error("rejected candidate changed engine status")
			}
			if historyCount(t, r) != count {
				t.Error("rejected candidate wrote history")
			}
			raw, _ := os.ReadFile(path)
			if string(raw) != string(before) {
				t.Error("rejected candidate wrote console rules")
			}
			if h.p.counters.get("reconfigure_rejected:invalid_policy") == 0 {
				t.Error("missing rejection counter")
			}
			if h.p.counters.get("policy_not_applied:invalid_policy") != 0 {
				t.Error("rejected candidate changed policy failure counter")
			}
		})
	}
}

func TestReconfigureRejectedLeavesNoJournal(t *testing.T) {
	j := &countingJournal{}
	opens := 0
	if err := RegisterJournal("pl6-rejected", func(context.Context, JournalSpec) (Journal, error) { opens++; return j, nil }); err != nil {
		t.Fatal(err)
	}
	h := newRealHarness(t, "")
	h.register("journal: {store: pl6-rejected}\n" + brokenCandidate)
	st := h.p.journalStatus(h.p.runtime().cfg)
	if st.Open || st.Fault != "" {
		t.Errorf("rejected journal visible: %+v", st)
	}
	h.p.events.mu.RLock()
	sinks := len(h.p.events.sinks)
	h.p.events.mu.RUnlock()
	if sinks != 0 {
		t.Error("rejected journal sink attached")
	}
	if opens > 0 && !j.closed {
		t.Error("rejected journal not closed")
	}
	h.before("after-rejection", "openai", nil)
	h.p.table.sweep(time.Now().Add(1000*time.Hour), time.Hour)
	h.p.events.remove(journalSinkName) // Drain any incorrectly attached sink before inspecting it.
	if j.emits != 0 {
		t.Error("old runtime emitted into rejected journal")
	}
}

func TestReconfigureRejectedLeavesNoStartupHistory(t *testing.T) {
	h := newRealHarness(t, "")
	r := h.p.runtime().eng.(*realEngine)
	count := historyCount(t, r)
	addDiskRule(t, h)
	before := ruleFiles(t, h.dataDir)
	h.register("cache: {max_entries: 123, max_bytes: 1048576, ttl: 1m}\n" + brokenCandidate)
	if historyCount(t, r) != count {
		t.Error("rejected factory wrote startup history")
	}
	if !reflect.DeepEqual(before, ruleFiles(t, h.dataDir)) {
		t.Error("rejected factory changed rule files")
	}
}

func TestReconfigureCommitsAtomically(t *testing.T) {
	h := newRealHarness(t, "")
	r := h.p.runtime().eng.(*realEngine)
	before := historyCount(t, r)
	addDiskRule(t, h)
	h.register("mode: redact\n")
	rt := h.p.runtime()
	if rt.eng != r || rt.cfg.Mode != engine.RedactMode {
		t.Fatal("engine not reused with new config")
	}
	rev, problem := r.ControlStatus()
	h.before("pl6", "openai", nil)
	if problem != "" || rev != r.Status().Revision || rev != revisionOf(t, h, "pl6") {
		t.Fatal("revisions differ")
	}
	if _, ok := r.rules.Snapshot().Rule("local-foo"); !ok {
		t.Fatal("new disk rule missing")
	}
	page, err := r.ruleHistory.List(context.Background(), "", 1000, 0)
	if err != nil || len(page.Items) != before+1 || page.Items[0].Trigger != "signal" || page.Items[0].Change != "added" {
		t.Fatalf("history: %+v %v", page, err)
	}
	j := &countingJournal{}
	_ = RegisterJournal("pl6-success", func(context.Context, JournalSpec) (Journal, error) { return j, nil })
	h.register("mode: redact\njournal: {store: pl6-success}\n")
	h.p.events.mu.RLock()
	n := len(h.p.events.sinks)
	h.p.events.mu.RUnlock()
	if n != 1 || !h.p.journalStatus(h.p.runtime().cfg).Open {
		t.Fatal("accepted journal missing or duplicated")
	}
}

type observedGeneration struct {
	mode            engine.Mode
	control, policy engine.Revision
	snapshot        string
}

func observeGeneration(p *Plugin) observedGeneration {
	p.gate.Lock()
	defer p.gate.Unlock()
	rt := p.runtime()
	r := rt.eng.(*realEngine)
	rev, _ := r.ControlStatus()
	return observedGeneration{rt.cfg.Mode, rev, r.Status().Revision, r.rules.Snapshot().Revision}
}

func TestReconfigureConcurrentObserversSeeOldOrNew(t *testing.T) {
	h := newRealHarness(t, "")
	addDiskRule(t, h)
	h.register("mode: mask\n")
	a := observeGeneration(h.p)
	h.register("mode: redact\n")
	b := observeGeneration(h.p)
	stop := make(chan struct{})
	errs := make(chan string, 4)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				got := observeGeneration(h.p)
				if got != a && got != b {
					select {
					case errs <- fmt.Sprintf("mixed generation: %+v", got):
					default:
					}
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			rt, code := h.p.admit()
			if code != "" {
				continue
			}
			ex, f := rt.eng.Begin(context.Background(), engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: engine.DefaultEndpoint(engine.OpenAIChat, engine.Generate, false)})
			if f != nil {
				rt.release()
				select {
				case errs <- fmt.Sprint(f):
				default:
				}
				return
			}
			rev := ex.(realExchange).x.Revision()
			ex.Finish(context.Background(), engine.Delivery{})
			rt.release()
			if rev != a.policy && rev != b.policy {
				select {
				case errs <- "exchange used rejected policy":
				default:
				}
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	for i := range 50 {
		raw := localRule
		if i%3 == 2 {
			raw = strings.Replace(raw, "LOCALFOO", "REJECTEDFOO", 1)
		}
		if err := os.WriteFile(filepath.Join(h.dataDir, "rules", "extra.yaml"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		h.register([]string{"mode: mask\n", "mode: redact\n", brokenCandidate}[i%3])
	}
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// A stage barrier models a real portal request waiting for the held rules lock.
type barrierEngine struct {
	*realEngine
	entered, release chan struct{}
}

func (r *barrierEngine) Prepare(ctx context.Context, cfg Config) (Prepared, bool, error) {
	p, reused, err := r.realEngine.Prepare(ctx, cfg)
	if err != nil || !reused {
		return p, reused, err
	}
	return &barrierPrepared{Prepared: p, entered: r.entered, release: r.release}, true, nil
}

type barrierPrepared struct {
	Prepared
	entered, release chan struct{}
}

func (p *barrierPrepared) Stage(ctx context.Context) error {
	close(p.entered)
	<-p.release
	return p.Prepared.Stage(ctx)
}

func TestReconfigureDoesNotDeadlockWithPortal(t *testing.T) {
	cfg := pl3Config(t)
	h := newRealHarness(t, cfg)
	r := h.p.runtime().eng.(*realEngine)
	mount := h.p.currentPortal()
	entered, release := make(chan struct{}), make(chan struct{})
	h.p.runtime().eng = &barrierEngine{realEngine: r, entered: entered, release: release}
	registered := make(chan struct{})
	go func() {
		defer close(registered)
		h.register(strings.Replace(cfg, "https://cpa.test", "https://new.test", 1))
	}()
	<-entered
	requestEntered, requestDone := make(chan struct{}), make(chan error, 1)
	handler := mount.guard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(requestEntered)
		err := r.rules.SetAction("email", rules.Disabled)
		requestDone <- err
	}))
	go handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil))
	<-requestEntered
	close(release)
	select {
	case <-registered:
	case <-time.After(5 * time.Second):
		t.Fatal("reconfigure deadlocked with portal")
	}
	select {
	case err := <-requestDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("portal edit blocked")
	}
	rule, _ := r.rules.Snapshot().Rule("email")
	if rule.Action != rules.Disabled {
		t.Fatal("portal edit lost")
	}
}

func TestFactorySuccessIsAccepted(t *testing.T) {
	h := newHarness(t, "")
	fresh := &fakeEngine{}
	h.p.factory = func(context.Context, Config, Resources) (Engine, error) { return fresh, nil }
	h.register("mode: redact\n")
	if h.p.runtime().eng != fresh {
		t.Fatal("ready factory candidate rejected")
	}
}

func TestReconfigureFactoryFailureClosesPreparedJournal(t *testing.T) {
	h := newHarness(t, "")
	previous := h.p.runtime()
	j, built := &countingJournal{}, &fakeEngine{}
	if err := RegisterJournal("pl6-late-failure", func(context.Context, JournalSpec) (Journal, error) { return j, nil }); err != nil {
		t.Fatal(err)
	}
	h.p.factory = func(ctx context.Context, _ Config, res Resources) (Engine, error) {
		if _, err := res.Fingerprinter(ctx); err != nil {
			return nil, err
		}
		return built, fmt.Errorf("factory failed after opening the journal")
	}
	h.register("journal: {store: pl6-late-failure}\n")
	if h.p.runtime() != previous || h.p.journal != nil || !j.closed || !built.closed.Load() {
		t.Fatal("rejected factory leaked its prepared resources")
	}
	h.p.events.mu.RLock()
	sinks := len(h.p.events.sinks)
	h.p.events.mu.RUnlock()
	if sinks != 0 {
		t.Fatal("rejected factory attached a journal")
	}
}

func TestRealEngineLazyJournalFailurePolicy(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprint(required), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			cfg, err := ParseConfig([]byte(fmt.Sprintf("data_dir: %s\njournal: {store: pl6-direct}\nfailure: {audit_required: %t}\n", dir, required)))
			if err != nil {
				t.Fatal(err)
			}
			unavailable := fmt.Errorf("journal unavailable")
			e, err := NewEngine(context.Background(), cfg, Resources{Fingerprinter: func(context.Context) (engine.Fingerprinter, error) { return nil, unavailable }})
			if e != nil {
				defer e.Close(context.Background())
			}
			if required && err != unavailable {
				t.Fatalf("required audit did not reject journal failure: %v", err)
			}
			if !required && (err != nil || e == nil) {
				t.Fatalf("optional audit rejected journal failure: %v", err)
			}
		})
	}
}

func ruleFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(filepath.Join(dir, "rules"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		// Creating the instance salt is independent of accepting a candidate.
		if entry.IsDir() || entry.Name() == ".revision-salt" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, "rules", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[entry.Name()] = string(raw)
	}
	return out
}

type compilePanicContext struct{ context.Context }

func (compilePanicContext) Err() error { panic("compile failed") }

type panicReconfigureEngine struct {
	*realEngine
	commit bool
}

func (e *panicReconfigureEngine) Prepare(ctx context.Context, cfg Config) (Prepared, bool, error) {
	if !e.commit {
		return e.realEngine.Prepare(compilePanicContext{ctx}, cfg)
	}
	p, reused, err := e.realEngine.Prepare(ctx, cfg)
	if err != nil || !reused {
		return p, reused, err
	}
	return panicCommit{p}, true, nil
}

type panicCommit struct{ Prepared }

func (panicCommit) Commit() error { panic("commit failed") }

// Bound cleanup too: a leaked lock must fail the test instead of hanging it.
func panicHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, p: New(Options{}), host: newFakeHost()}
	h.p.SetHost(h.host)
	h.register("")
	t.Cleanup(func() {
		done := make(chan struct{})
		spawn(nil, "test_shutdown", func() { h.p.Shutdown(); close(done) })
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Shutdown blocked after reconfigure panic")
		}
	})
	return h
}

func TestReconfigurePanicReleasesLocks(t *testing.T) {
	for _, commit := range []bool{false, true} {
		t.Run(map[bool]string{false: "prepare", true: "commit"}[commit], func(t *testing.T) {
			h := panicHarness(t)
			prev := h.p.runtime()
			r := prev.eng.(*realEngine)
			prev.eng = &panicReconfigureEngine{realEngine: r, commit: commit}
			h.register("mode: redact\n")
			if h.p.runtime() != prev || h.p.counters.get("reconfigure_rejected:engine_panic") != 1 {
				t.Error("panic did not reject the candidate cleanly")
			}
			admitted := make(chan struct{})
			spawn(nil, "test_admit", func() {
				rt, code := h.p.admit()
				if code == "" {
					rt.release()
				}
				close(admitted)
			})
			select {
			case <-admitted:
			case <-time.After(3 * time.Second):
				t.Fatal("admit blocked after panic")
			}
			// Restore the wrapper before the next call, after the observer exits.
			prev.eng = r
			done := make(chan struct{})
			spawn(nil, "test_reconfigure", func() { h.register("mode: redact\n"); close(done) })
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("next reconfigure blocked after panic")
			}
			if h.p.runtime().cfg.Mode != engine.RedactMode {
				t.Fatal("next reconfigure was not applied")
			}
		})
	}
}

// stagePanicEngine stages the reused candidate on disk and then panics.
type stagePanicEngine struct{ *realEngine }

func (e *stagePanicEngine) Prepare(ctx context.Context, cfg Config) (Prepared, bool, error) {
	p, reused, err := e.realEngine.Prepare(ctx, cfg)
	if err != nil || !reused {
		return p, reused, err
	}
	return stagePanic{p}, true, nil
}

type stagePanic struct{ Prepared }

func (s stagePanic) Stage(ctx context.Context) error {
	_ = s.Prepared.Stage(ctx)
	panic("stage failed")
}

func finishesWithin(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	spawn(nil, "test_"+strings.ReplaceAll(what, " ", "_"), func() { f(); close(done) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked after stage panic", what)
	}
}

func TestReconfigureStagePanicKeepsPluginUsable(t *testing.T) {
	h := newRealHarness(t, "")
	prev := h.p.runtime()
	r := prev.eng.(*realEngine)
	dir := filepath.Join(h.dataDir, "rules")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	expired := []byte("version: 2\nrules:\n  - id: email\n    override: true\n    action: disabled\n    expires: '2000-01-01T00:00:00Z'\n")
	if err := os.WriteFile(filepath.Join(dir, rulesmgr.RulesFile), expired, 0600); err != nil {
		t.Fatal(err)
	}
	snap := r.rules.Snapshot()
	prev.eng = &stagePanicEngine{r}
	h.register("mode: redact\n")
	prev.eng = r
	if h.p.runtime() != prev || r.rules.Snapshot() != snap || h.p.counters.get("reconfigure_rejected:engine_panic") != 1 {
		t.Fatal("stage panic did not reject the candidate cleanly")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, rulesmgr.RulesFile)); string(got) != string(expired) {
		t.Fatal("stage panic left the staged console write on disk")
	}
	finishesWithin(t, "rules reload", func() {
		if err := r.rules.Reload(); err != nil {
			t.Error(err)
		}
	})
	if _, ok := r.rules.Snapshot().Expires["email"]; ok {
		t.Error("expired switch survived the reload")
	}
	finishesWithin(t, "portal edit", func() {
		if err := r.rules.SetAction("github_token", rules.Disabled); err != nil {
			t.Error(err)
		}
	})
	finishesWithin(t, "next reconfigure", func() { h.register("mode: redact\n") })
	if h.p.runtime().cfg.Mode != engine.RedactMode {
		t.Fatal("next reconfigure was not applied")
	}
	finishesWithin(t, "quiesce", func() {
		if _, err := h.p.quiesce(context.Background(), struct{}{}); err != nil {
			t.Error(err)
		}
	})
}

func TestReconfigureStageFailureKeepsConfigAvailable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires unprivileged filesystem permissions")
	}
	h := newRealHarness(t, "")
	r := h.p.runtime().eng.(*realEngine)
	snapshot := r.rules.Snapshot()
	count := historyCount(t, r)
	addDiskRule(t, h)
	dir := filepath.Join(h.dataDir, "rules")
	raw := []byte("version: 2\nrules:\n  - id: email\n    override: true\n    action: disabled\n    expires: '2000-01-01T00:00:00Z'\n")
	if err := os.WriteFile(filepath.Join(dir, rulesmgr.RulesFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	h.register("mode: redact\n")
	if h.p.runtime().cfg.Mode != engine.RedactMode || h.p.runtime().eng != r {
		t.Fatal("stage failure rejected the config-only reconfigure")
	}
	if r.rules.Snapshot() != snapshot || historyCount(t, r) != count {
		t.Fatal("stage fallback published disk rules or history")
	}
	if h.p.counters.get("rules_reload_failed") != 1 || h.p.counters.get("reconfigure_rejected:engine_unavailable") != 0 {
		t.Fatal("stage failure was not reported as a rules reload failure")
	}
	policy, _, err := compilePolicy(context.Background(), h.p.runtime().cfg, snapshot)
	if err != nil || r.Status().Revision != policy.Revision() {
		t.Fatal("fallback policy does not match running rules", err)
	}
	after, err := os.ReadFile(filepath.Join(dir, rulesmgr.RulesFile))
	if err != nil || string(after) != string(raw) {
		t.Fatal("stage changed the console file", err)
	}
}

func TestReconfigureExpiryCountsOnePublication(t *testing.T) {
	h := newRealHarness(t, "")
	dir := filepath.Join(h.dataDir, "rules")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw := []byte("version: 2\nrules:\n  - id: email\n    override: true\n    action: disabled\n    expires: '2000-01-01T00:00:00Z'\n")
	if err := os.WriteFile(filepath.Join(dir, rulesmgr.RulesFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	before := h.p.counters.get("policy_published")
	h.register("mode: redact\n")
	if got := h.p.counters.get("policy_published") - before; got != 1 {
		t.Fatalf("one engine publication counted %d times", got)
	}
	// Ordinary rules publications use the two-phase publisher, not Prepared.
	if err := os.WriteFile(filepath.Join(dir, rulesmgr.RulesFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	before = h.p.counters.get("policy_published")
	if err := h.p.Rules().Reload(); err != nil {
		t.Fatal(err)
	}
	if got := h.p.counters.get("policy_published") - before; got != 1 {
		t.Fatalf("ordinary reload counted %d publications", got)
	}
}

func TestReconfigureFailedFactoryPreservesSharedEngine(t *testing.T) {
	h := newHarness(t, "")
	prev := h.p.runtime()
	h.p.factory = func(context.Context, Config, Resources) (Engine, error) {
		return prev.eng, fmt.Errorf("shared factory failed")
	}
	h.register("mode: redact\n")
	if h.p.runtime() != prev || h.eng.closed.Load() {
		t.Fatal("factory failure closed the running engine")
	}
}

type noopPrepared struct{}

func (noopPrepared) Stage(context.Context) error { return nil }
func (noopPrepared) Commit() error               { return nil }
func (noopPrepared) Close()                      {}

type countingCloseEngine struct {
	fakeEngine
	reuse        bool
	closeCalls   atomic.Int32
	closeEntered chan struct{}
	closeRelease chan struct{}
	enterOnce    sync.Once
}

func (e *countingCloseEngine) Prepare(context.Context, Config) (Prepared, bool, error) {
	if e.reuse {
		return noopPrepared{}, true, nil
	}
	return nil, false, nil
}

func (e *countingCloseEngine) Close(ctx context.Context) error {
	e.closeCalls.Add(1)
	if e.closeEntered != nil {
		e.enterOnce.Do(func() { close(e.closeEntered) })
	}
	if e.closeRelease != nil {
		<-e.closeRelease
	}
	return e.fakeEngine.Close(ctx)
}

func TestShutdownAfterInPlaceReconfigureClosesSharedEngineOnce(t *testing.T) {
	for range 30 {
		eng := &countingCloseEngine{reuse: true}
		p := New(Options{Factory: func(context.Context, Config, Resources) (Engine, error) { return eng, nil }})
		dir := t.TempDir()
		if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nmode: mask\n"), SchemaVersion: 11}); err != nil {
			t.Fatal(err)
		}
		if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nmode: redact\n"), SchemaVersion: 11}); err != nil {
			t.Fatal(err)
		}
		if !p.Shutdown() {
			t.Fatal("Shutdown returned false")
		}
		if got := eng.closeCalls.Load(); got != 1 {
			t.Fatalf("shared engine Close calls = %d, want 1", got)
		}
	}

	// Deterministic overlap: hold previousPortal so retire(prev) still keeps prev in p.retired when Shutdown swaps p.rt.
	eng := &countingCloseEngine{reuse: true}
	p := New(Options{Factory: func(context.Context, Config, Resources) (Engine, error) { return eng, nil }})
	dir := t.TempDir()
	if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nmode: mask\nlimits: {drain_timeout: 20ms, cleanup_timeout: 2s}\n"), SchemaVersion: 11}); err != nil {
		t.Fatal(err)
	}
	// Install a dummy portalMount that stays active across the in-place reconfigure so retire(prev) blocks on <-portalIdle.
	idle := make(chan struct{})
	pm := &portalMount{active: 1, idle: idle}
	p.portalMu.Lock()
	p.portal = pm
	p.portalMu.Unlock()
	if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nmode: redact\nlimits: {drain_timeout: 20ms, cleanup_timeout: 2s}\n"), SchemaVersion: 11}); err != nil {
		t.Fatal(err)
	}
	shutdownDone := make(chan bool, 1)
	spawn(nil, "test_rm11_inplace_shutdown", func() {
		shutdownDone <- p.Shutdown()
	})
	// Shutdown must wait for retire(prev) before returning, and must not close the shared engine itself.
	select {
	case ok := <-shutdownDone:
		t.Fatalf("Shutdown returned early (%v) while retire goroutine was still pending", ok)
	case <-time.After(40 * time.Millisecond):
	}
	if got := eng.closeCalls.Load(); got != 0 {
		t.Fatalf("shared engine closed prematurely: %d", got)
	}
	pm.leave()
	select {
	case ok := <-shutdownDone:
		if !ok {
			t.Fatal("Shutdown returned false after retire unblocked")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not complete after retire unblocked")
	}
	if got := eng.closeCalls.Load(); got != 1 {
		t.Fatalf("shared engine Close calls = %d, want 1", got)
	}
}

func TestShutdownWaitsForRetiredEngineClose(t *testing.T) {
	eng1 := &countingCloseEngine{closeEntered: make(chan struct{}), closeRelease: make(chan struct{})}
	eng2 := &countingCloseEngine{}
	release1 := sync.OnceFunc(func() { close(eng1.closeRelease) })
	defer release1()

	var n atomic.Int32
	p := New(Options{Factory: func(context.Context, Config, Resources) (Engine, error) {
		if n.Add(1) == 1 {
			return eng1, nil
		}
		return eng2, nil
	}})
	dir := t.TempDir()
	if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nlimits: {cleanup_timeout: 2s}\n"), SchemaVersion: 11}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nmode: redact\nlimits: {cleanup_timeout: 2s}\n"), SchemaVersion: 11}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-eng1.closeEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("retire did not start closing eng1")
	}
	shutdownDone := make(chan bool, 1)
	spawn(nil, "test_rm11_replace_shutdown", func() {
		shutdownDone <- p.Shutdown()
	})
	select {
	case ok := <-shutdownDone:
		t.Fatalf("Shutdown returned %v before retired engine finished closing", ok)
	case <-time.After(50 * time.Millisecond):
	}
	release1()
	select {
	case ok := <-shutdownDone:
		if !ok {
			t.Fatal("Shutdown returned false after retired engine closed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not finish after retired engine closed")
	}
	if eng1.closeCalls.Load() != 1 || eng2.closeCalls.Load() != 1 {
		t.Fatalf("close counts: eng1=%d eng2=%d, want 1,1", eng1.closeCalls.Load(), eng2.closeCalls.Load())
	}
}

func TestShutdownReturnsFalseWhenRetireExceedsCleanupTimeout(t *testing.T) {
	eng1 := &countingCloseEngine{closeEntered: make(chan struct{}), closeRelease: make(chan struct{})}
	eng2 := &countingCloseEngine{}
	release1 := sync.OnceFunc(func() { close(eng1.closeRelease) })
	defer release1()

	var n atomic.Int32
	p := New(Options{Factory: func(context.Context, Config, Resources) (Engine, error) {
		if n.Add(1) == 1 {
			return eng1, nil
		}
		return eng2, nil
	}})
	dir := t.TempDir()
	if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nlimits: {cleanup_timeout: 30ms}\n"), SchemaVersion: 11}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nmode: redact\nlimits: {cleanup_timeout: 30ms}\n"), SchemaVersion: 11}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-eng1.closeEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("retire did not start closing eng1")
	}
	if p.Shutdown() {
		t.Fatal("Shutdown returned true while retired engine close hung beyond cleanup_timeout")
	}
	if p.counters.get("shutdown_undrained") == 0 {
		t.Fatal("missing shutdown_undrained counter")
	}
	release1()
	waitLifecycle(t, eng1.closed.Load)
	if !p.Shutdown() {
		t.Fatal("second Shutdown after retired engine finished returned false")
	}
}

func TestReconfigureRecoversFailedJournalAndRejectsAuditRequiredWhenMissing(t *testing.T) {
	var allowOpen atomic.Bool
	var opened atomic.Pointer[countingJournal]
	if err := RegisterJournal("rm13-recoverable", func(context.Context, JournalSpec) (Journal, error) {
		if !allowOpen.Load() {
			return nil, os.ErrPermission
		}
		j := &countingJournal{}
		opened.Store(j)
		return j, nil
	}); err != nil {
		t.Fatal(err)
	}
	h := newRealHarness(t, "journal: {store: rm13-recoverable}\n")
	if !h.p.runtime().ready() {
		t.Fatalf("startup with optional audit failed: %+v", h.p.Status())
	}
	if st := h.p.Status().Journal; st.Open || st.Fault != "journal_unavailable" {
		t.Fatalf("unexpected startup journal status: %+v", st)
	}

	// Same-key reconfigure enabling audit_required while journal is still broken must be rejected.
	prev := h.p.runtime()
	h.register("journal: {store: rm13-recoverable}\nfailure: {audit_required: true}\n")
	if h.p.runtime() != prev {
		t.Fatal("reconfigure accepted audit_required: true with nil journal")
	}
	if h.p.runtime().cfg.Failure.AuditRequired || h.p.events.sync.Load() {
		t.Fatal("audit_required enabled despite unavailable journal")
	}
	if h.p.counters.get("reconfigure_rejected:journal_unavailable") != 1 {
		t.Fatalf("expected reconfigure_rejected:journal_unavailable counter, got %d", h.p.counters.get("reconfigure_rejected:journal_unavailable"))
	}

	// Fixing permissions and reconfiguring with the exact same config must recover the journal.
	allowOpen.Store(true)
	h.register("journal: {store: rm13-recoverable}\n")
	if st := h.p.Status().Journal; !st.Open || st.Fault != "" {
		t.Fatalf("journal did not recover on same-key reconfigure: %+v", st)
	}
	if opened.Load() == nil || !h.p.hasJournal() {
		t.Fatal("recovered journal handle missing")
	}

	// Now that the journal is open, enabling audit_required succeeds.
	h.register("journal: {store: rm13-recoverable}\nfailure: {audit_required: true}\n")
	if !h.p.runtime().cfg.Failure.AuditRequired || !h.p.events.sync.Load() || !h.p.Status().Journal.Open {
		t.Fatalf("audit_required did not activate after journal recovery: %+v", h.p.Status())
	}
}
