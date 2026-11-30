package protocol

import (
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// A content part the walker does not read must be a registered media part;
// any other type would carry text past the rules.
func TestUnknownContentPartsRefuse(t *testing.T) {
	for _, tc := range []struct {
		body   string
		ok     bool
		fields int
	}{
		{`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x"}},{"type":"text","text":"a"}]}]}`, true, 13},
		{`{"messages":[{"role":"assistant","content":[{"type":"refusal","refusal":"no"}]}]}`, true, 8},
		{`{"messages":[{"role":"user","content":[{"type":"hologram","text":"secret"}]}]}`, false, 0},
		{`{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","data":"secret"}}]}]}`, false, 0},
	} {
		doc, err := PrepareRequestDocument([]byte(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		fields := 0
		_, err = doc.RedactFields(domain.WireFormatOpenAIChat, func(Field) ([]domain.BodyEdit, error) { fields++; return nil, nil })
		if (err == nil) != tc.ok || tc.ok && fields != tc.fields {
			t.Fatalf("%s: err=%v fields=%d", tc.body, err, fields)
		}
	}
}
