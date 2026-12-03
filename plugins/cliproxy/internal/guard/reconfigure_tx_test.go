package guard

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/engine"
)

// brokenCandidate is a configuration whose policy does not compile: a work
// budget with a hard cap below its base.
const brokenCandidate = "limits: {budget: {scan_bytes: {base: 4096, hard_cap: 16}}}\n"

// Configuration-only changes that compile into another policy revision.
const (
	redactLike = "limits: {mask_timeout: 29s}\n"
	maskLike   = "limits: {mask_timeout: 31s}\n"
)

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

// A stage barrier models a portal request arriving during a reconfigure.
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
		_, err := r.ctl.SetRuleAction(context.Background(), policyctl.Change{Actor: "M:test", ExpectedRevision: r.ctl.Current().Revision}, []string{"email"}, "disabled", 0)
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
	if rule, _ := r.ctl.Current().CatalogMeta.Rule("email"); rule.EffectiveAction != "disabled" {
		t.Fatal("portal edit lost")
	}
}

func TestFactorySuccessIsAccepted(t *testing.T) {
	h := newHarness(t, "")
	fresh := &fakeEngine{}
	h.p.factory = func(context.Context, Config, Resources) (Engine, error) { return fresh, nil }
	h.register(redactLike)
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
			cfg, err := ParseConfig([]byte(fmt.Sprintf("data_dir: %s\njournal: {store: pl6-direct}\nbootstrap: {audit_required: %t}\n", dir, required) + referenceRuleSets(t)))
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
			h.register(redactLike)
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
			spawn(nil, "test_reconfigure", func() { h.register(redactLike); close(done) })
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("next reconfigure blocked after panic")
			}
			if h.p.runtime().cfg.Limits.MaskTimeout != 29*time.Second {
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

func TestReconfigureFailedFactoryPreservesSharedEngine(t *testing.T) {
	h := newHarness(t, "")
	prev := h.p.runtime()
	h.p.factory = func(context.Context, Config, Resources) (Engine, error) {
		return prev.eng, fmt.Errorf("shared factory failed")
	}
	h.register(redactLike)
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
		if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\n" + maskLike), SchemaVersion: 11}); err != nil {
			t.Fatal(err)
		}
		if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\n" + redactLike), SchemaVersion: 11}); err != nil {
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
	if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nlimits: {mask_timeout: 31s, drain_timeout: 20ms, cleanup_timeout: 2s}\n"), SchemaVersion: 11}); err != nil {
		t.Fatal(err)
	}
	// Install a dummy portalMount that stays active across the in-place reconfigure so retire(prev) blocks on <-portalIdle.
	idle := make(chan struct{})
	pm := &portalMount{active: 1, idle: idle}
	p.portalMu.Lock()
	p.portal = pm
	p.portalMu.Unlock()
	if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nlimits: {mask_timeout: 29s, drain_timeout: 20ms, cleanup_timeout: 2s}\n"), SchemaVersion: 11}); err != nil {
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
	if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nlimits: {mask_timeout: 29s, cleanup_timeout: 2s}\n"), SchemaVersion: 11}); err != nil {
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
	if _, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + dir + "\nlimits: {mask_timeout: 29s, cleanup_timeout: 30ms}\n"), SchemaVersion: 11}); err != nil {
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

	if h.p.events.sync.Load() {
		t.Fatal("audit enabled without a policy requiring it")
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

	// Now that the journal is open, the console enables audit_required: the
	// durable synchronous event path follows the running policy.
	ctl := h.p.Controller()
	sec := ctl.Current().Security
	sec.AuditRequired = true
	if _, err := ctl.SetSecurity(context.Background(), policyctl.Change{Actor: "M:test", ExpectedRevision: ctl.Current().Revision}, sec); err != nil {
		t.Fatal(err)
	}
	if !h.p.events.sync.Load() || !h.p.Status().Journal.Open {
		t.Fatalf("audit_required did not activate after journal recovery: %+v", h.p.Status())
	}
	sec.AuditRequired = false
	if _, err := ctl.SetSecurity(context.Background(), policyctl.Change{Actor: "M:test", ExpectedRevision: ctl.Current().Revision}, sec); err != nil {
		t.Fatal(err)
	}
	if h.p.events.sync.Load() {
		t.Fatal("audit stayed on after the policy dropped it")
	}
}

// A rejected candidate (its policy does not compile with the new settings)
// leaves the runtime, the published bundle, the engines and policy.db as
// they were.
func TestReconfigureRejectedLeavesPolicyUntouched(t *testing.T) {
	h := newRealHarness(t, "")
	prev := h.p.runtime()
	r := prev.eng.(*realEngine)
	bundle, rev := r.ctl.Current(), r.Status().Revision
	head, err := r.ctl.Store().Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h.register(brokenCandidate)
	if h.p.runtime() != prev || r.ctl.Current() != bundle || r.Status().Revision != rev {
		t.Fatal("rejected candidate changed the running policy")
	}
	after, err := r.ctl.Store().Current(context.Background())
	if err != nil || after.Rev != head.Rev {
		t.Fatalf("rejected candidate wrote a policy revision: %d -> %d %v", head.Rev, after.Rev, err)
	}
	if h.p.counters.get("reconfigure_rejected:invalid_policy") == 0 || h.p.counters.get("policy_not_applied:invalid_policy") != 0 {
		t.Fatal("rejection counters")
	}
	// A rebuilt engine (new resources) with a broken policy is rejected too.
	h.register("cache: {max_entries: 123, max_bytes: 1048576, ttl: 1m}\n" + brokenCandidate)
	if h.p.runtime() != prev {
		t.Fatal("rejected factory replaced the runtime")
	}
}

// Configuration reloads change host settings only: the policy edited in the
// console survives them, and the new settings publish one new bundle.
func TestReconfigureKeepsConsolePolicy(t *testing.T) {
	h := newRealHarness(t, "")
	r := h.p.runtime().eng.(*realEngine)
	if _, err := r.ctl.ActivateProfile(context.Background(), policyctl.Change{Actor: "M:test", ExpectedRevision: r.ctl.Current().Revision}, policystore.ProfileAuditOnly); err != nil {
		t.Fatal(err)
	}
	edited := r.ctl.Current().Revision
	before := h.p.counters.get("policy_published")
	// The bootstrap section only seeds an empty policy.db.
	h.register("bootstrap: {profile: dev-code}\n" + maskLike)
	rt := h.p.runtime()
	if rt.eng != r || rt.cfg.Limits.MaskTimeout != 31*time.Second {
		t.Fatal("engine not reused with the new settings")
	}
	if b := r.ctl.Current(); b.Revision != edited || b.Mode != "observe" || h.p.Status().Mode != "observe" {
		t.Fatalf("reconfigure changed the console policy: rev %d mode %s", b.Revision, b.Mode)
	}
	if got := h.p.counters.get("policy_published") - before; got != 1 {
		t.Fatalf("one settings change published %d bundles", got)
	}
	control, problem := r.ControlStatus()
	h.before("pl6", "openai", nil)
	if problem != "" || control != r.Status().Revision || control != revisionOf(t, h, "pl6") {
		t.Fatal("revisions differ")
	}
	j := &countingJournal{}
	_ = RegisterJournal("pl6-success", func(context.Context, JournalSpec) (Journal, error) { return j, nil })
	h.register(maskLike + "journal: {store: pl6-success}\n")
	h.p.events.mu.RLock()
	n := len(h.p.events.sinks)
	h.p.events.mu.RUnlock()
	if n != 1 || !h.p.journalStatus(h.p.runtime().cfg).Open {
		t.Fatal("accepted journal missing or duplicated")
	}
}

type observedGeneration struct {
	timeout time.Duration
	control engine.Revision
	policy  engine.Revision
}

func observeGeneration(p *Plugin) observedGeneration {
	p.gate.Lock()
	defer p.gate.Unlock()
	rt := p.runtime()
	r := rt.eng.(*realEngine)
	rev, _ := r.ControlStatus()
	return observedGeneration{rt.cfg.Limits.MaskTimeout, rev, r.Status().Revision}
}

func TestReconfigureConcurrentObserversSeeOldOrNew(t *testing.T) {
	h := newRealHarness(t, "")
	h.register(maskLike)
	a := observeGeneration(h.p)
	h.register(redactLike)
	b := observeGeneration(h.p)
	if a.policy == b.policy {
		t.Fatal("the settings did not change the policy revision")
	}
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
				if got := observeGeneration(h.p); got != a && got != b {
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
			ex, f := rt.eng.Begin(context.Background(), engine.RouteContext{}, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: engine.DefaultEndpoint(engine.OpenAIChat, engine.Generate, false)})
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
	for i := range 30 {
		h.register([]string{maskLike, redactLike, brokenCandidate}[i%3])
	}
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestReconfigureStagePanicKeepsPluginUsable(t *testing.T) {
	h := newRealHarness(t, "")
	prev := h.p.runtime()
	r := prev.eng.(*realEngine)
	bundle := r.ctl.Current()
	prev.eng = &stagePanicEngine{r}
	h.register(redactLike)
	prev.eng = r
	if h.p.runtime() != prev || r.ctl.Current() != bundle || h.p.counters.get("reconfigure_rejected:engine_panic") != 1 {
		t.Fatal("stage panic did not reject the candidate cleanly")
	}
	finishesWithin(t, "portal edit", func() {
		if _, err := r.ctl.SetRuleAction(context.Background(), policyctl.Change{Actor: "M:test", ExpectedRevision: r.ctl.Current().Revision}, []string{"github_token"}, "disabled", 0); err != nil {
			t.Error(err)
		}
	})
	finishesWithin(t, "next reconfigure", func() { h.register(redactLike) })
	if h.p.runtime().cfg.Limits.MaskTimeout != 29*time.Second {
		t.Fatal("next reconfigure was not applied")
	}
	finishesWithin(t, "quiesce", func() {
		if _, err := h.p.quiesce(context.Background(), struct{}{}); err != nil {
			t.Error(err)
		}
	})
}
