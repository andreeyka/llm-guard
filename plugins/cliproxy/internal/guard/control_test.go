package guard

import (
	"context"
	"errors"
	"testing"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func revisionOf(t *testing.T, h *harness, id string) engine.Revision {
	t.Helper()
	e := h.p.table.get(keyOf(meta(id), "scope-1"))
	if e == nil {
		t.Fatalf("no exchange %s", id)
	}
	return e.ex.(realExchange).x.Revision()
}

// The control loop: a rule edit through the control plane (what the portal
// does) is published to the running engines; an exchange begun before keeps
// its revision, new exchanges get the new one.
func TestControlLoopPublishesRuleEdits(t *testing.T) {
	h := newRealHarness(t, "")
	ctl := h.p.Controller()
	if ctl == nil {
		t.Fatal("no control plane")
	}
	h.before("old", "openai", nil)
	oldRev := revisionOf(t, h, "old")
	if _, err := ctl.SetRuleAction(context.Background(), policyctl.Change{Actor: "M:test", ExpectedRevision: ctl.Current().Revision}, []string{"github_token"}, "disabled", 0); err != nil {
		t.Fatal(err)
	}
	h.before("new", "openai", nil)
	newRev := revisionOf(t, h, "new")
	if newRev == oldRev || revisionOf(t, h, "old") != oldRev {
		t.Fatalf("revisions: old %s → %s, new %s", oldRev, revisionOf(t, h, "old"), newRev)
	}
	if st := h.p.Status(); st.Revision != string(newRev) || h.p.counters.get("policy_published") == 0 {
		t.Fatalf("status: %+v", st)
	}
	// The edit lives in data_dir/policy.db and survives a reconfigure.
	h.register("")
	h.before("after", "openai", nil)
	if revisionOf(t, h, "after") != newRev {
		t.Fatal("reconfigure lost the console rule edit")
	}
}

// bootstrap.audit_required needs a durable journal; it is refused otherwise.
func TestAuditRequiresJournal(t *testing.T) {
	if _, err := ParseConfig([]byte("data_dir: " + t.TempDir() + "\nbootstrap: {audit_required: true}\n")); err == nil {
		t.Fatal("audit without a journal accepted")
	}
}

type slowDurable struct{ release chan struct{} }

func (s slowDurable) Emit(context.Context, engine.Event) error { return nil }
func (s slowDurable) EmitDurable(ctx context.Context, _ engine.Event) error {
	select {
	case <-s.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type notDurable struct{}

func (notDurable) Emit(context.Context, engine.Event) error { return nil }

type slowJournal struct {
	slowDurable
	countingJournal
}

func (j *slowJournal) Emit(ctx context.Context, ev engine.Event) error { return nil }
func (j *slowJournal) EmitDurable(ctx context.Context, ev engine.Event) error {
	return j.slowDurable.EmitDurable(ctx, ev)
}

// The audit path is synchronous and bounded: a journal that does not commit
// before journal.audit_timeout refuses the exchange; an attached sink
// without a durable mode cannot satisfy audit.
func TestAuditDeadlineRefuses(t *testing.T) {
	j := &slowJournal{slowDurable: slowDurable{release: make(chan struct{})}}
	if err := RegisterJournal("slow-test", func(context.Context, JournalSpec) (Journal, error) { return j, nil }); err != nil {
		t.Fatal(err)
	}
	h := newRealHarness(t, "bootstrap: {audit_required: true}\njournal: {store: slow-test, audit_timeout: 50ms, audit_concurrency: 1}\n")
	if !h.p.Status().Events.Audit {
		t.Fatal("audit not active")
	}
	if out := h.before("r1", "openai", nil); !out.Terminate {
		t.Fatal("audit deadline did not refuse")
	}
	close(j.release)
	if out := h.before("r2", "openai", nil); out.Terminate {
		t.Fatalf("durable journal refused: %s", out.ResponseBody)
	}
	h.p.AddEventSink("plain", notDurable{})
	if out := h.before("r3", "openai", nil); !out.Terminate {
		t.Fatal("non-durable sink accepted for audit")
	}
	if h.p.events.stats().AuditFailed < 2 {
		t.Fatalf("%+v", h.p.events.stats())
	}
	h.p.events.remove("plain")
}

// A rejected reconfiguration does not switch the audit mode of the
// running runtime (review: the flag was set for the candidate).
func TestRejectedReconfigureKeepsAuditMode(t *testing.T) {
	h := newHarness(t, "")
	h.call(pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte("data_dir: relative\nbootstrap: {audit_required: true}\n"), "schema_version": 11}, nil)
	if h.p.events.sync.Load() {
		t.Fatal("rejected config switched audit on")
	}
}

type countingJournal struct {
	closed bool
	emits  int
}

func (j *countingJournal) Emit(context.Context, engine.Event) error { j.emits++; return nil }
func (j *countingJournal) EmitDurable(context.Context, engine.Event) error {
	j.emits++
	return nil
}
func (j *countingJournal) Fingerprinter() engine.Fingerprinter { return nil }
func (j *countingJournal) Dropped() uint64                     { return 0 }
func (j *countingJournal) Close() error                        { j.closed = true; return nil }

// journal.store: off after a journal was open closes it (with drain).
func TestJournalOffClosesOpenJournal(t *testing.T) {
	j := &countingJournal{}
	if err := RegisterJournal("counting-test", func(context.Context, JournalSpec) (Journal, error) { return j, nil }); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "journal: {store: counting-test}\n")
	h.register("journal: {store: counting-test}\n")
	if !h.p.Status().Journal.Open {
		t.Fatal("journal not open")
	}
	h.register("journal: {store: \"off\"}\n")
	if !j.closed || h.p.Status().Journal.Open {
		t.Fatalf("journal still open after off: closed=%v", j.closed)
	}
}

var _ = errors.New
var _ = pluginapi.RequestInterceptResponse{}

func TestCliproxyRejectsNonMaskTelemetry(t *testing.T) {
	h := newRealHarness(t, "")
	ctl := h.p.Controller()
	if ctl == nil {
		t.Fatal("no control plane")
	}
	if view := ctl.PolicyView(); view.HostCapabilities.SupportsTelemetryPolicy {
		t.Fatal("cliproxy must report SupportsTelemetryPolicy=false")
	}
	for _, mode := range []string{policystore.TelemetryDrop, policystore.TelemetryBlock} {
		sec := ctl.Current().Security
		sec.Telemetry = mode
		if _, err := ctl.SetSecurity(context.Background(), policyctl.Change{Actor: "M:test", ExpectedRevision: ctl.Current().Revision}, sec); !errors.Is(err, console.ErrInvalid) {
			t.Fatalf("cliproxy SetSecurity(telemetry=%s) = %v, want ErrInvalid", mode, err)
		}
	}
}
