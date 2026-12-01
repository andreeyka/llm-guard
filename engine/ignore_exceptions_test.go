package engine_test

import (
	"bytes"
	"reflect"
	"testing"
	"testing/fstest"

	"github.com/andreeyka/llm-guard/engine"
)

const ignoreExceptionsRule = "id: ticket\ncategory: SECRETS\naction: enforce\npattern: 'tk-abcd1234'\nlayout: {value: $match, parts: [{hide: {capture: $value, type: secret}}]}\n"
const ignoreExceptionsLayer = "version: 2\nexceptions:\n  - value: tk-abcd1234\n"

func ignoreExceptionsSpec() engine.PolicySpec {
	return engine.PolicySpec{
		Builtins: fstest.MapFS{"base.yaml": &fstest.MapFile{Data: []byte("version: 2\nrules:\n  - " + indentIgnoreRule(ignoreExceptionsRule))}},
		Budget:   engine.DefaultBudget(),
		Layers: []engine.Layer{
			{Name: "exceptions.yaml", YAML: []byte(ignoreExceptionsLayer)},
		},
	}
}

func indentIgnoreRule(rule string) string {
	return string(bytes.ReplaceAll([]byte(rule), []byte("\n"), []byte("\n    ")))
}

func TestIgnoreExceptionsDetectsExceptedValue(t *testing.T) {
	for _, ignore := range []bool{false, true} {
		name := "default"
		if ignore {
			name = "ignored"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, withSpec(func(s *engine.PolicySpec) {
				*s = ignoreExceptionsSpec()
				s.IgnoreExceptions = ignore
			}))
			defer w.eng.Close(bg)
			x := w.begin(engine.OpenAIChat, false)
			defer x.Finish(bg, engine.Delivery{Outcome: engine.DeliveryRejected})
			got := w.mask(x, engine.OpenAIChat, chatRequest("tk-abcd1234", false))
			if unmasked := bytes.Contains(got.Body, []byte("tk-abcd1234")); unmasked == ignore {
				t.Fatalf("IgnoreExceptions=%v: body=%s", ignore, got.Body)
			}
		})
	}
}

func TestIgnoreExceptionsChangesRevision(t *testing.T) {
	for _, exceptions := range []bool{false, true} {
		spec := ignoreExceptionsSpec()
		if !exceptions {
			spec.Layers = nil
		}
		normal := compile(t, spec)
		spec.IgnoreExceptions = true
		ignored := compile(t, spec)
		if normal.Revision() == ignored.Revision() {
			t.Fatalf("same revision with exceptions present=%v", exceptions)
		}
		if ignored.Revision() != compile(t, spec).Revision() {
			t.Fatal("revision is not stable")
		}
	}
}

func TestIgnoreExceptionsEvaluateEditor(t *testing.T) {
	w := newWorld(t, withSpec(func(s *engine.PolicySpec) { *s = ignoreExceptionsSpec() }))
	defer w.eng.Close(bg)
	req := engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{
		RuleYAML: []byte(ignoreExceptionsRule + "examples: {skip: ['tk-abcd1234']}\n"),
	}}
	normal := evaluate(t, w, nil, req).Editor
	spec := ignoreExceptionsSpec()
	spec.IgnoreExceptions = true
	ignored := evaluate(t, w, compile(t, spec), req).Editor
	spec.IgnoreExceptions = false
	spec.Layers = nil
	without := evaluate(t, w, compile(t, spec), req).Editor
	if !normal.Valid || ignored.Valid || !reflect.DeepEqual(ignored, without) {
		t.Fatalf("normal=%+v ignored=%+v without=%+v", normal, ignored, without)
	}
	if len(ignored.Diagnostics) != 1 || ignored.Diagnostics[0].Field != "examples.skip[0]" {
		t.Fatalf("unexpected diagnostics: %+v", ignored.Diagnostics)
	}
}

func TestIgnoreExceptionsCompileExamples(t *testing.T) {
	spec := ignoreExceptionsSpec()
	spec.Builtins.(fstest.MapFS)["base.yaml"].Data = []byte("version: 2\nrules:\n  - " + indentIgnoreRule(ignoreExceptionsRule+"examples: {skip: ['tk-abcd1234']}\n"))
	compile(t, spec)
	spec.IgnoreExceptions = true
	if _, err := engine.Compile(bg, spec); err == nil {
		t.Fatal("Compile accepted a skip example that needs an ignored exception")
	}
}
