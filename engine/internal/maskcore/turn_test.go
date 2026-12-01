package maskcore

import (
	"bytes"
	"encoding/json"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
	"io"
	"strings"

	"testing"
)

func testEngine(t *testing.T) *detect.Engine {
	t.Helper()
	c, e := catalog.Load()
	if e != nil {
		t.Fatal(e)
	}
	g, e := detect.New(c)
	if e != nil {
		t.Fatal(e)
	}
	return g
}
func TestDocumentRoundTrip(t *testing.T) {
	eng := testEngine(t)
	for _, tc := range []struct {
		format    domain.WireFormat
		req, resp string
	}{
		{domain.WireFormatOpenAIChat, `{"messages":[{"content":"TEXT"}]}`, `{"choices":[{"message":{"content":"TEXT"}}]}`},
		{domain.WireFormatClaude, `{"system":"TEXT","messages":[]}`, `{"content":[{"type":"text","text":"TEXT"}]}`},
		{domain.WireFormatOpenAIResponses, `{"instructions":"TEXT","input":"TEXT"}`, `{"output":[{"type":"message","content":[{"type":"output_text","text":"TEXT"}]}]}`},
		{domain.WireFormatGemini, `{"contents":[{"parts":[{"text":"TEXT"}]}]}`, `{"candidates":[{"content":{"parts":[{"text":"TEXT"}]}}]}`},
	} {
		var turn Turn
		raw := []byte(`x\/y \u0026 ada@lab.test [dlp:user:12345678]`)
		before := bytes.ReplaceAll([]byte(tc.req), []byte("TEXT"), raw)
		masked, e := turn.Mask(t.Context(), eng, domain.Mask, tc.format, before)
		if e != nil {
			t.Fatal(e)
		}
		local, _ := domain.NewSecretText("ada")
		l, _ := placeholder.ForValue(turn.Key, domain.Value{Category: "PII", Type: "email_local_part", Original: local})
		host, _ := domain.NewSecretText("lab.test")
		h, _ := placeholder.ForValue(turn.Key, domain.Value{Category: "PII", Type: "domain_name", Original: host})
		m := bytes.Replace(raw, []byte("ada@lab.test"), []byte(string(l)+"@"+string(h)), 1)
		if !bytes.Equal(masked, bytes.ReplaceAll([]byte(tc.req), []byte("TEXT"), m)) {
			t.Fatal(tc.format, string(masked))
		}
		got, e := protocol.Demask(t.Context(), bytes.ReplaceAll([]byte(tc.resp), []byte("TEXT"), m), tc.format, &turn)
		if e != nil || !bytes.Equal(got, bytes.ReplaceAll([]byte(tc.resp), []byte("TEXT"), raw)) {
			t.Fatal(tc.format, string(got), e)
		}
	}
}

// A restored snapshot can contain older tokens alongside newly minted ones.
func TestMixedMarkerHistory(t *testing.T) {
	const legacy = "<GODLP_DOMAIN_NAME_abc12345>"
	const unknown = "<GODLP_DOMAIN_NAME_abc98765>"
	var tr Turn
	oldDomain, _ := domain.NewSecretText("old.test")
	if err := tr.Snapshot.Pairs.Remember(legacy, oldDomain); err != nil {
		t.Fatal(err)
	}
	newDomain, _ := domain.NewSecretText("new.test")
	current, err := tr.Mint(t.Context(), domain.Value{Type: domain.EntityTypeDomainName, Category: domain.CategoryPII, Original: newDomain})
	if err != nil || !strings.HasPrefix(string(current), "[dlp:domain:") {
		t.Fatal(current, err)
	}

	input := legacy + " " + string(current) + " " + unknown
	expected := "old.test new.test " + unknown
	response := func(value string) string { return `{"choices":[{"message":{"content":"` + value + `"}}]}` }
	got, err := protocol.Demask(t.Context(), []byte(response(input)), domain.WireFormatOpenAIChat, &tr)
	if err != nil || string(got) != response(expected) {
		t.Fatalf("mixed JSON: %s, %v", got, err)
	}

	delta := func(s string) string { return wireDelta(domain.WireFormatOpenAIChat, 0, s) }
	const first = "<GODLP_DOMAIN_"
	events := delta(first) + delta(strings.TrimPrefix(legacy, first)+" "+string(current)+" "+unknown)
	got, err = io.ReadAll(protocol.NewWireStream(t.Context(), strings.NewReader(events), domain.WireFormatOpenAIChat, &tr, 2048))
	if err != nil || string(got) != delta("old.test")+delta(" new.test "+unknown) {
		t.Fatalf("mixed SSE: %s, %v", got, err)
	}
}
func TestTurnOwnership(t *testing.T) {
	g := testEngine(t)
	var tr Turn
	typed := func(typ domain.EntityType, s string) domain.Value {
		v, _ := domain.NewSecretText(s)
		return domain.Value{Category: typ.Category(), Type: typ, Original: v}
	}
	token, _ := placeholder.ForValue(tr.Key, typed("domain_name", "lab.test"))
	other, _ := domain.NewSecretText("another")
	tr.Snapshot.Pairs.Remember(token, other)
	_, err := tr.Mask(t.Context(), g, domain.Mask, domain.WireFormatOpenAIResponses, []byte(`{"input":"ada@lab.test"}`))
	if err == nil {
		t.Fatal("collision accepted")
	}
	l, _ := placeholder.ForValue(tr.Key, typed("email_local_part", "ada"))
	if _, ok := tr.Snapshot.Pairs.Lookup(l); ok {
		t.Fatal("partial transaction")
	}
	_, err = tr.Mask(t.Context(), g, domain.Mask, domain.WireFormatOpenAIResponses, []byte(`{"input":"x","input":"ada@lab.test"}`))
	if err == nil {
		t.Fatal("duplicate field accepted")
	}
	var independent Turn
	_, ok, _ := independent.Resolve(t.Context(), token)
	if ok {
		t.Fatal("foreign token")
	}
}

func TestNestedArgumentsAndSignedParts(t *testing.T) {
	eng := testEngine(t)
	var tr Turn
	for _, tc := range []struct {
		f    domain.WireFormat
		body string
	}{
		{domain.WireFormatOpenAIChat, `{"messages":[{"tool_calls":[{"type":"function","function":{"name":"synthetic","arguments":"{\"who\":\"ada@lab.test\",\"syntax\":\"x\\/y\"}"}}]}]}`},
		{domain.WireFormatClaude, `{"messages":[{"content":[{"type":"tool_use","name":"synthetic","input":{"who":"ada@lab.test"}}]}]}`},
		{domain.WireFormatGemini, `{"contents":[{"parts":[{"functionCall":{"name":"synthetic","args":{"who":"ada@lab.test"}}}]}]}`},
	} {
		masked, e := tr.Mask(t.Context(), eng, domain.Mask, tc.f, []byte(tc.body))
		if e != nil || bytes.Contains(masked, []byte("ada@lab.test")) || !bytes.Contains(masked, []byte("[dlp:login:")) {
			t.Fatal(tc.f, string(masked), e)
		}
	}
	raw := []byte(`{"contents":[{"parts":[{"text":"ada@lab.test","thoughtSignature":"signed"}]}],"instructions":"ada@lab.test"}`)
	masked, e := tr.Mask(t.Context(), eng, domain.Mask, domain.WireFormatGemini, raw)
	if e == nil || masked != nil {
		t.Fatal("signed user content requiring edits must make the request uninspectable")
	}
}

func TestToolFieldsBothDirectionsInput(t *testing.T) {
	eng := testEngine(t)
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	for _, tc := range []struct {
		format     domain.WireFormat
		body, path string
	}{
		{domain.WireFormatGemini, `{"contents":[{"parts":[{"functionResponse":{"name":"synthetic","response":{"logs":[["ada@lab.test"],["leo@other.test"]]}}}]}]}`, "/contents/0/parts/0/functionResponse/response/logs/1/0"},
		{domain.WireFormatOpenAIResponses, `{"tools":[{"type":"function","name":"synthetic","description":"ada@lab.test"}],"input":[{"type":"function_call","arguments":"{\"data\":[\"ada@lab.test\",\"leo@other.test\"]}"}]}`, "/input/0/arguments/data/1"},
		{domain.WireFormatClaude, `{"messages":[{"content":[{"type":"tool_use","input":{"subject":"ada@lab.test"}},{"type":"tool_result","content":[{"type":"text","text":"leo@other.test"}]}]}]}`, "/messages/0/content/1/content/0/text"},
		{domain.WireFormatOpenAIChat, `{"messages":[{"tool_calls":[{"id":"link","type":"function","function":{"name":"synthetic","arguments":"{\"data\":[\"ada@lab.test\",\"leo@other.test\"]}"}}]}]}`, "/messages/0/tool_calls/0/function/arguments/data/1"},
	} {
		tr := Turn{Key: domain.NewSessionKey(key)}
		got, err := tr.Mask(t.Context(), eng, domain.Mask, tc.format, []byte(tc.body))
		if err != nil || bytes.Contains(got, []byte("leo@other.test")) || bytes.Contains(got, []byte("ada@lab.test")) || !bytes.Contains(got, []byte(syntheticEmailMarker)) {
			t.Fatalf("%s: %s %v", tc.format, got, err)
		}
		checkRequestOccurrences(t, &tr, tc.body, got, tc.path)
	}
}

func TestOccurrenceRollback(t *testing.T) {
	tr := Turn{}
	eng := testEngine(t)
	if _, err := tr.Mask(t.Context(), eng, domain.Mask, domain.WireFormatOpenAIResponses, []byte(`{"input":"ada@lab.test"}`)); err != nil {
		t.Fatal(err)
	}
	before := len(tr.Occurrences)
	input := []byte(`{"input":[{"type":"message","content":"leo@other.test"},{"type":"function_call","arguments":"bad"}]}`)
	if _, err := tr.Mask(t.Context(), eng, domain.Mask, domain.WireFormatOpenAIResponses, input); err == nil || len(tr.Occurrences) != before {
		t.Fatal("partial publication", err)
	}
}

func checkRequestOccurrences(t *testing.T, tr *Turn, raw string, out []byte, wantPath string) {
	t.Helper()
	found := false
	for _, o := range tr.Occurrences {
		if o.Path == wantPath {
			found = true
		}
		if raw[o.Source.Start:o.Source.End] != o.Original.Reveal() || string(out[o.Result.Start:o.Result.End]) != string(o.Replacement) || o.RuleID == "" {
			t.Fatal("incorrect span or rule", o)
		}
	}
	if !found {
		t.Fatal("missing path", wantPath, tr.Occurrences)
	}
}

func TestObserveAndUninspectableField(t *testing.T) {
	eng := testEngine(t)
	tr := Turn{}
	raw := []byte(`{"tools":[{"type":"web_search"}],"input":"ada@lab.test","stream":true}`)
	doc, err := protocol.PrepareRequestDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := doc.MaskedStreamSupport(domain.WireFormatOpenAIResponses); !ok {
		t.Fatal("web_search blocked")
	}
	hits, _, err := tr.Observe(t.Context(), eng, domain.WireFormatOpenAIResponses, raw)
	if err != nil || len(hits) != 2 || len(tr.Occurrences) != 0 {
		t.Fatalf("observe %v %v", hits, err)
	}
	if _, ok := tr.Snapshot.Pairs.Lookup(hits[0].Replacement); ok {
		t.Fatal("observe published a pair")
	}
	for _, body := range []string{`{"input":[{"type":"message","content":{"invalid":"ada@lab.test"}}]}`, `{"input":[{"type":"function_call","arguments":42}]}`} {
		if _, err := tr.Mask(t.Context(), eng, domain.Mask, domain.WireFormatOpenAIResponses, []byte(body)); err == nil {
			t.Fatal("accepted malformed selected field", body)
		}
	}
}

func TestDSNAllCredentials(t *testing.T) {
	engine := testEngine(t)
	var tr Turn
	for _, value := range []string{"p:a@ss", "p@tcp(fake)@ss", "p@unix(fake)@ss", "p@tcp(fake)/nested"} {
		for _, transport := range []string{"tcp(db.test:3306)", "unix(/tmp/db.sock)"} {
			raw := "ada:" + value + "@" + transport + "/sales"
			body, _ := json.Marshal(map[string]string{"input": raw})
			masked, e := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, body)
			if e != nil {
				t.Fatal(e)
			}
			var result map[string]string
			json.Unmarshal(masked, &result)
			got := result["input"]
			user := markerIn(t, got, domain.EntityTypeUsername)
			password := markerIn(t, got, domain.EntityTypeSecret)
			if !strings.HasPrefix(got, user+":"+password+"@") {
				t.Errorf("%s: %s", raw, got)
				continue
			}
			orig, ok, _ := tr.Resolve(t.Context(), domain.Placeholder(password))
			if !ok || orig.Reveal() != value {
				t.Errorf("wrong password span for %q", raw)
			}
		}
	}
}
