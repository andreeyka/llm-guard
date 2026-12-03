package protocol

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// A JSON document without a model protocol has every string value read,
// at any depth, and its keys left as they are.
func TestJSONDocumentReadsEveryString(t *testing.T) {
	body := `{"events":[{"event_name":"tengu_exit","metadata":{"cwd":"/home/@@","error":"token @@"},"n":3,"ok":true}],` +
		`"@@":"key name","nested":{"list":["@@",{"deep":"@@"}]},"none":null}`
	out, edits, err := walkMasked(t, domain.WireFormatJSON, strings.ReplaceAll(body, "@@", secret))
	if err != nil || edits != 4 || strings.Count(out, secret) != 1 || !strings.Contains(out, `"`+secret+`":"key name"`) {
		t.Fatalf("%d edits, %v: %s", edits, err, out)
	}
}

func TestJSONArrayDocumentReadsEveryString(t *testing.T) {
	body := `[{"msg":"hello @@","nested":["@@"],"@@":"key name","n":3,"ok":true,"none":null}]`
	raw := []byte(strings.ReplaceAll(body, "@@", secret))
	doc, err := PrepareRequestDocument(raw)
	if err != nil {
		t.Fatalf("PrepareRequestDocument(array): %v", err)
	}
	if doc.IsObject() {
		t.Fatal("array document reported IsObject() == true")
	}
	var paths []string
	res, err := doc.RedactFields(domain.WireFormatJSON, func(f Field) ([]domain.BodyEdit, error) {
		if i := strings.Index(f.Text, secret); i >= 0 {
			paths = append(paths, f.Path)
			return []domain.BodyEdit{{Start: i, End: i + len(secret), Replacement: "REDACTED"}}, nil
		}
		return nil, nil
	})
	if err != nil {
		t.Fatalf("RedactFields(array): %v", err)
	}
	outBytes, err := ApplyBodyEdits(raw, res.Edits)
	if err != nil {
		t.Fatalf("ApplyBodyEdits: %v", err)
	}
	out := string(outBytes)
	if len(res.Edits) != 2 || strings.Count(out, secret) != 1 || !strings.Contains(out, `"`+secret+`":"key name"`) {
		t.Fatalf("edits=%d out=%s", len(res.Edits), out)
	}
	if want := []string{"/0/msg", "/0/nested/0"}; !slices.Equal(paths, want) {
		t.Fatalf("paths=%v, want %v", paths, want)
	}

	// Nested arrays and flat string elements.
	nestedOut, nestedEdits, err := walkMasked(t, domain.WireFormatJSON, strings.ReplaceAll(`[["@@"],"@@"]`, "@@", secret))
	if err != nil || nestedEdits != 2 || strings.Contains(nestedOut, secret) {
		t.Fatalf("nested array: edits=%d err=%v out=%s", nestedEdits, err, nestedOut)
	}

	// Empty array is valid and clean.
	emptyOut, emptyEdits, err := walkMasked(t, domain.WireFormatJSON, `[]`)
	if err != nil || emptyEdits != 0 || emptyOut != `[]` {
		t.Fatalf("empty array: edits=%d err=%v out=%s", emptyEdits, err, emptyOut)
	}
}

func TestJSONDocumentRejectsPrimitivesAndLLMArrayRoots(t *testing.T) {
	for _, prim := range []string{`"` + secret + `"`, `42`, `true`, `false`, `null`} {
		_, err := PrepareRequestDocument([]byte(prim))
		var derr *domain.Error
		if !errors.As(err, &derr) || derr.Code != domain.ErrorCodeInvalidInput {
			t.Fatalf("primitive %s: err=%v, want ErrorCodeInvalidInput", prim, err)
		}
	}

	doc, err := PrepareRequestDocument([]byte(`[{"role":"user","content":"hi"}]`))
	if err != nil {
		t.Fatalf("PrepareRequestDocument: %v", err)
	}
	for _, wf := range []domain.WireFormat{
		domain.WireFormatOpenAIChat,
		domain.WireFormatOpenAIResponses,
		domain.WireFormatClaude,
		domain.WireFormatGemini,
	} {
		_, err := doc.RedactFields(wf, func(Field) ([]domain.BodyEdit, error) { return nil, nil })
		var derr *domain.Error
		if !errors.As(err, &derr) || derr.Code != domain.ErrorCodeInvalidInput {
			t.Fatalf("format %s on array root: err=%v, want ErrorCodeInvalidInput", wf, err)
		}
		if supported, extended := doc.MaskedStreamSupport(wf); supported || extended {
			t.Fatalf("MaskedStreamSupport(%s) on array root = (%v, %v), want (false, false)", wf, supported, extended)
		}
	}
	if doc.ResponsesJSONOutput() {
		t.Fatal("ResponsesJSONOutput() on array root = true, want false")
	}
}
