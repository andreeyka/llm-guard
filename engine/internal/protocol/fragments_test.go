package protocol

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func TestFragmentSelection(t *testing.T) {
	raw := []byte(" \n" + `{"model":"x","input":[{"content":"a]"} , {"content":"b"}],"instructions":"read [","tools":[{}],"stream":true,"store":false}`)
	var selected []string
	handled, err := VisitRequestFragments(t.Context(), domain.WireFormatOpenAIResponses, raw, func(f RequestFragment) error {
		selected = append(selected, f.Path()+"="+string(raw[f.Start:f.End]))
		return nil
	})
	want := []string{`/model="x"`, `/store=false`, `/stream=true`, `/tools=[{}]`, `/instructions="read ["`, `/input="input"`, `/input/0={"content":"a]"}`, `/input/1={"content":"b"}`}
	if !handled || err != nil || !reflect.DeepEqual(selected, want) {
		t.Fatal(handled, err, selected)
	}
	for _, raw := range []string{`{"input":[{}],"unknown":{"k":1}}`, `{"input":[],"\u0069nput":[]}`, `{"input":[],"input":[]}`, `{"input":"string"}`, "{bad"} {
		handled, _ := VisitRequestFragments(t.Context(), domain.WireFormatOpenAIResponses, []byte(raw), func(RequestFragment) error { t.Fatal("partially handled unknown envelope"); return nil })
		if handled {
			t.Errorf("expected whole-document path: %s", raw)
		}
	}
}

// A shrinking replacement must not reserve the full unmasked input as cached output.
func TestApplyBodyEditsReservesOutput(t *testing.T) {
	b := make([]byte, 1<<20)
	got, err := ApplyBodyEdits(b, []domain.BodyEdit{{Start: 0, End: len(b), Replacement: "x"}})
	if err != nil || string(got) != "x" || cap(got) != 1 {
		t.Fatalf("allocation for shortened fragment: len %d cap %d err %v", len(got), cap(got), err)
	}
}

func TestFragmentUsesEnclosingJSONDepth(t *testing.T) {
	for _, unit := range []RequestFragment{{Field: "input", Index: 0}, {Field: "tools", Index: -1}} {
		depth := 1
		if unit.Index >= 0 {
			depth = 2
		}
		for _, extra := range []int{0, 1} {
			levels := maxJSONDepth - depth - 1 + extra
			if unit.Field == "tools" {
				levels-- // The declaration is nested inside the tools array.
			}
			raw := []byte(`{"unused":` + strings.Repeat("[", levels) + "null" + strings.Repeat("]", levels) + "}")
			if unit.Field == "tools" {
				raw = append(append([]byte{'['}, raw...), ']')
			}
			_, err := unit.RedactFields(domain.WireFormatOpenAIResponses, raw, nil)
			if (err != nil) != (extra != 0) {
				t.Fatalf("field %s, extra %d, err %v", unit.Field, extra, err)
			}
		}
	}
}

func TestFragmentValidationAfterRejection(t *testing.T) {
	stopped := errors.New("first mask failure")
	for _, tc := range []struct {
		raw  string
		want error
	}{
		{`{"input":[{},{"content":"more text"}]}`, stopped},
		{`{"input":[{},{"unused":{"duplicate":1,"duplicate":2}}]}`, errNeedsNormalize},
	} {
		calls := 0
		handled, err := VisitRequestFragments(t.Context(), domain.WireFormatOpenAIResponses, []byte(tc.raw), func(RequestFragment) error { calls++; return stopped })
		if !handled || calls != 1 || !errors.Is(err, tc.want) {
			t.Fatalf("callback count %d, error %v", calls, err)
		}
	}
}
