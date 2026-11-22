package guard

import (
	"bytes"
	"llm-guard/internal/catalog"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/placeholder"
	"llm-guard/internal/protocol"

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
		raw := []byte(`x\/y \u0026 ada@lab.test [~gZ12345678~]`)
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
		{domain.WireFormatOpenAIChat, `{"messages":[{"tool_calls":[{"type":"function","function":{"name":"ada@lab.test","arguments":"{\"who\":\"ada@lab.test\",\"syntax\":\"x\\/y\"}"}}]}]}`},
		{domain.WireFormatClaude, `{"messages":[{"content":[{"type":"tool_use","name":"ada@lab.test","input":{"who":"ada@lab.test"}}]}]}`},
		{domain.WireFormatGemini, `{"contents":[{"parts":[{"functionCall":{"name":"ada@lab.test","args":{"who":"ada@lab.test"}}}]}]}`},
	} {
		masked, e := tr.Mask(t.Context(), eng, domain.Mask, tc.f, []byte(tc.body))
		if e != nil || bytes.Count(masked, []byte("ada@lab.test")) != 1 || !bytes.Contains(masked, []byte("~gL")) {
			t.Fatal(tc.f, string(masked), e)
		}
	}
	raw := []byte(`{"contents":[{"parts":[{"text":"ada@lab.test","thoughtSignature":"signed"}]}],"instructions":"ada@lab.test"}`)
	masked, e := tr.Mask(t.Context(), eng, domain.Mask, domain.WireFormatGemini, raw)
	if e != nil || !bytes.Equal(masked, raw) {
		t.Fatal("signed or non-protocol fields rewritten")
	}
}
