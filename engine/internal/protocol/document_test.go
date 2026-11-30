package protocol

import (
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
	if _, err := PrepareRequestDocument([]byte(`["` + secret + `"]`)); err == nil {
		t.Fatal("a document that is not an object was accepted")
	}
}
