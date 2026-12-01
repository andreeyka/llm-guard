package engine

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

const budgetRule = "id: budget_probe\ncategory: PII\naction: enforce\npattern: 'prefix(?P<value>INV-[0-9]+)'\nlayout: {value: value, parts: [{hide: {capture: value, type: asset_id}}]}\n"

func budgetSpec() PolicySpec {
	return PolicySpec{Budget: DefaultBudget(), Builtins: fstest.MapFS{"probe.yaml": &fstest.MapFile{Data: []byte("version: 2\nrules:\n  - " + strings.ReplaceAll(strings.TrimSpace(budgetRule), "\n", "\n    ") + "\n")}}}
}

func budgetPolicy(t *testing.T, spec PolicySpec) *Policy {
	t.Helper()
	p, err := Compile(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPrivateCopyHonorsPolicyBudget(t *testing.T) {
	spec := budgetSpec()
	spec.Mode = RedactMode
	spec.Budget.ScanBytes = ScalingLimit{Base: 64, HardCap: 64}
	p := budgetPolicy(t, spec)
	e, err := New(p, Options{}, Dependencies{})
	if err != nil {
		t.Fatal(err)
	}
	result := e.Evaluate(t.Context(), nil, EvaluationRequest{Kind: EvaluatePrivateCopy, PrivateCopy: &PrivateCopyRequest{Document: Document{Format: OpenAIChat, Operation: Generate, Body: []byte(`{"messages":[{"role":"user","content":"` + strings.Repeat("a", 6000) + `"}]}`)}, EndpointID: "openai-chat"}})
	if result.Fault == nil || result.Fault.Code != CodeWorkBudget || result.PrivateCopy != nil || result.Accepted {
		t.Fatalf("private copy returned=%v fault=%+v", result.PrivateCopy != nil, result.Fault)
	}
}

type cancelReadFS struct {
	fs.FS
	cancel context.CancelFunc
}

func (f cancelReadFS) Open(name string) (fs.File, error) {
	file, err := f.FS.Open(name)
	if strings.HasSuffix(name, ".yaml") {
		f.cancel()
	}
	return file, err
}

func TestCompileHonorsContext(t *testing.T) {
	for _, during := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "during"}[during], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			spec := budgetSpec()
			// A failing example distinguishes cancellation before example execution
			// from the old context check after the entire compilation.
			data := spec.Builtins.(fstest.MapFS)["probe.yaml"].Data
			spec.Builtins.(fstest.MapFS)["probe.yaml"].Data = append(data, []byte("    examples: {match: [does-not-match]}\n")...)
			if during {
				spec.Builtins = cancelReadFS{spec.Builtins, cancel}
			} else {
				cancel()
			}
			_, err := Compile(ctx, spec)
			var fault *Fault
			if !errors.As(err, &fault) || fault.Code != CodeCanceled || fault.Stage != StageCompile {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// cancelAtCheck schedules cancellation at a deterministic cooperative
// checkpoint, avoiding timing races with fast example validation.
type cancelAtCheck struct {
	context.Context
	cancel context.CancelFunc
	checks atomic.Int32
}

func (c *cancelAtCheck) Err() error {
	if c.checks.Add(1) == 20 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestCompileHonorsContextDuringExamples(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	counted := &cancelAtCheck{Context: ctx, cancel: cancel}
	spec := budgetSpec()
	file := spec.Builtins.(fstest.MapFS)["probe.yaml"]
	// The last example fails if Compile ignores the caller's context during
	// validation. Twenty checkpoints are reached while processing valid ones.
	file.Data = append(file.Data, []byte("    examples: {match: ["+strings.Repeat("prefixINV-1, ", 40)+"does-not-match]}\n")...)
	_, err := Compile(counted, spec)
	var fault *Fault
	if !errors.As(err, &fault) || fault.Code != CodeCanceled || counted.checks.Load() < 20 {
		t.Fatalf("fault=%v checkpoints=%d", err, counted.checks.Load())
	}
}

func TestEvaluateSnippetIsWindowed(t *testing.T) {
	rule, err := catalog.DecodeRule([]byte(budgetRule))
	if err != nil {
		t.Fatal(err)
	}
	short := "padding prefixINV-5"
	long := strings.Repeat("prefixINV-1 ", (8<<20)/12) + short
	run := func(text string) (string, int, bool) {
		start := len(text) - 5
		return compoundSnippet(t.Context(), text, start, len(text), nil, rule, 32, domain.DefaultWorkLimits())
	}
	want, at, ok := run(short)
	if !ok {
		t.Fatal("short snippet not found")
	}
	single := strings.Repeat("x", 8<<20) + short
	if got, singleAt, ok := run(single); !ok || got != want || len(single)-singleAt != len(short)-at {
		t.Fatalf("single hit in 8 MiB: got=%q ok=%v", got, ok)
	}
	got, longAt, ok := run(long)
	if !ok || got != want || len(short)-at != len(long)-longAt {
		t.Fatalf("short=%q@%d long=%q@%d ok=%v", want, at, got, longAt, ok)
	}
	shortAllocs := testing.AllocsPerRun(1, func() { run(short) })
	longAllocs := testing.AllocsPerRun(1, func() { run(long) })
	t.Logf("allocations: short=%.0f long=%.0f", shortAllocs, longAllocs)
	if longAllocs > shortAllocs+100 {
		t.Errorf("allocations grow with matches outside the window: %.0f > %.0f", longAllocs, shortAllocs+100)
	}
}

func TestEvaluateSnippetPreservesWindowBoundaryContext(t *testing.T) {
	for _, tc := range []struct {
		name, pattern, text string
		want                bool
	}{
		{"left_word_boundary", `\b[a-z]+(?P<value>INV-[0-9]+)`, "zz " + strings.Repeat("a", 100) + "INV-5", false},
		{"right_word_boundary", `(?P<value>INV-[0-9]+)[a-z]+\b`, "INV-5" + strings.Repeat("a", 100) + " zz", false},
		{"false_start_anchor", `^[a-z]+(?P<value>INV-[0-9]+)`, "zz " + strings.Repeat("a", 27) + "INV-5", false},
		{"false_end_anchor", `(?P<value>INV-[0-9]+)[a-z]+$`, "INV-5" + strings.Repeat("a", 27) + " zz", false},
		{"real_start_anchor", `^[a-z]+(?P<value>INV-[0-9]+)`, strings.Repeat("a", 27) + "INV-5", true},
		{"real_end_anchor", `(?P<value>INV-[0-9]+)[a-z]+$`, "INV-5" + strings.Repeat("a", 27), true},
		{"left_unicode_context", `\b[a-z]+(?P<value>INV-[0-9]+)`, "zz🙂" + strings.Repeat("a", 27) + "INV-5", true},
		{"right_unicode_context", `(?P<value>INV-[0-9]+)[a-z]+\b`, "INV-5" + strings.Repeat("a", 27) + "🙂zz", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule, err := catalog.DecodeRule([]byte(budgetRule))
			if err != nil {
				t.Fatal(err)
			}
			rule.Pattern = tc.pattern
			start := strings.Index(tc.text, "INV-5")
			snippet, at, ok := compoundSnippet(t.Context(), tc.text, start, start+5, nil, rule, 32, domain.DefaultWorkLimits())
			if ok != tc.want {
				t.Fatalf("snippet=%q at=%d ok=%v, want ok=%v", snippet, at, ok, tc.want)
			}
			if ok && snippet[start-at:start-at+5] != "INV-5" {
				t.Fatalf("hit changed: %q", snippet)
			}
		})
	}
}

func TestEvaluateExamplesReportsReason(t *testing.T) {
	for _, code := range []string{CodeUnsupported, CodeWorkBudget, CodeInvalidInput} {
		t.Run(code, func(t *testing.T) {
			spec := budgetSpec()
			text := "example"
			if code == CodeWorkBudget {
				spec.Budget.ScanBytes = ScalingLimit{Base: 1, HardCap: 1}
			}
			if code == CodeInvalidInput {
				// The layout omits the prefix of the value, so detection must
				// report invalid geometry instead of a budget failure.
				file := spec.Builtins.(fstest.MapFS)["probe.yaml"]
				file.Data = []byte(strings.ReplaceAll(string(file.Data), "layout: {value: value", "layout: {value: $match"))
				text = "prefixINV-1"
			}
			p := budgetPolicy(t, spec)
			if code == CodeUnsupported {
				// An unavailable detector reports invalid input through coreFault
				// as unsupported; examples must preserve that coverage reason.
				p.set.Engine = nil
			}
			ev := evaluation{ctx: t.Context(), primary: p}
			_, _, fault := ev.examples(ExamplesRequest{Cases: []ExampleCase{{Sample: &FieldSample{Text: text}}}})
			if fault == nil || fault.Code != code {
				t.Fatalf("fault=%+v", fault)
			}
		})
	}
}

func TestPrivateCopyKeepsIndependentObserverBudget(t *testing.T) {
	spec := budgetSpec()
	data := spec.Builtins.(fstest.MapFS)["probe.yaml"].Data
	observer := strings.ReplaceAll(strings.ReplaceAll(budgetRule, "budget_probe", "observer_probe"), "enforce", "observe")
	spec.Builtins.(fstest.MapFS)["probe.yaml"].Data = append(data, []byte("  - "+strings.ReplaceAll(strings.TrimSpace(observer), "\n", "\n    ")+"\n")...)
	// Each detector reads the eight-byte member name plus its per-field charge.
	spec.Budget.NewTextBytes = 9
	ev := evaluation{ctx: t.Context(), primary: budgetPolicy(t, spec)}
	request := PrivateCopyRequest{Document: Document{Format: OpenAIChat, Operation: Generate, Body: []byte(`{"messages":[]}`)}, EndpointID: "openai-chat"}
	out, fault := ev.privateCopy(request)
	if fault != nil || out == nil || out.Contains {
		t.Fatalf("out=%+v fault=%+v", out, fault)
	}
	// Budgets are shared across fields, not reset for each field.
	request.Document.Body = []byte(`{"a":"bbbb","c":"dddd"}`)
	if _, fault := ev.privateCopy(request); fault == nil || fault.Code != CodeWorkBudget {
		t.Fatalf("fault=%+v", fault)
	}
}

func TestConsoleLayerMustBeLast(t *testing.T) {
	for _, names := range [][]string{{catalog.ConsoleFile, "project.yaml"}, {catalog.ConsoleFile, catalog.ConsoleFile}, {"project.yaml", catalog.ConsoleFile}, {"project.yaml"}} {
		t.Run(strings.Join(names, "+"), func(t *testing.T) {
			spec := budgetSpec()
			for _, name := range names {
				spec.Layers = append(spec.Layers, Layer{Name: name, YAML: []byte("version: 2\nrules: []\n")})
			}
			_, err := Compile(t.Context(), spec)
			if names[0] == catalog.ConsoleFile {
				var fault *Fault
				if !errors.As(err, &fault) || fault.Code != CodeInvalidPolicy {
					t.Fatalf("got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEvaluateRuleYAMLHonorsBodyLimit(t *testing.T) {
	spec := budgetSpec()
	spec.Budget.MaxBodyBytes = 64
	ev := evaluation{ctx: t.Context(), primary: budgetPolicy(t, spec)}
	_, fault := ev.editor(EditorRequest{RuleYAML: []byte(budgetRule)})
	if fault == nil || fault.Code != CodeInvalidInput {
		t.Errorf("editor fault=%+v", fault)
	}
	_, fault = ev.hitRule(HitExampleRequest{RuleYAML: []byte(budgetRule)})
	if fault == nil || fault.Code != CodeInvalidInput {
		t.Errorf("hit fault=%+v", fault)
	}
}

func TestEvaluateCasesCheckContextBeforeInput(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := budgetPolicy(t, budgetSpec())
	ev := evaluation{ctx: ctx, primary: p}
	_, _, fault := ev.examples(ExamplesRequest{Cases: []ExampleCase{{}}})
	if fault == nil || fault.Code != CodeCanceled {
		t.Errorf("examples fault=%+v", fault)
	}
	_, fault = ev.draft(DraftRequest{Draft: p, Cases: []EvaluationCase{{}}})
	if fault == nil || fault.Code != CodeCanceled {
		t.Errorf("draft fault=%+v", fault)
	}
}
