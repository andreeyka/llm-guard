package maskcore

import (
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/alias"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

// masksWith compiles the built-in rules with some modes switched.
func masksWith(t *testing.T, modes map[domain.RuleID]catalog.MaskMode) *alias.Set {
	t.Helper()
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range c.Rules {
		if mode, ok := modes[r.ID]; ok {
			c.Rules[i] = r.WithMaskMode(mode)
		}
	}
	set, err := alias.Compile(c.Rules)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// Each rule masks in its own mode within one request: a city alias, an
// email marker and a redacted phone, which keeps no pair to restore.
func TestRulesMaskInTheirOwnModes(t *testing.T) {
	masks := masksWith(t, map[domain.RuleID]catalog.MaskMode{
		"city_dictionary": catalog.MaskAlias,
		"phone_e164":      catalog.MaskRedact,
	})
	body := `{"messages":[{"role":"user","content":"Я из Москвы, пишите ` + "ada@lab.test" + `, звоните +7 912 345-67-89"}]}`
	tr := Turn{Masks: masks}
	out, err := tr.Mask(t.Context(), testEngine(t), domain.Mask, domain.WireFormatOpenAIChat, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if strings.Contains(text, "Москвы") || strings.Contains(text, "ada@lab.test") || strings.Contains(text, "912") {
		t.Fatalf("leaked: %s", text)
	}
	if !strings.Contains(text, "[dlp:login:") || !strings.Contains(text, "[dlp:domain:") || !strings.Contains(text, "[PHONE]") || strings.Contains(text, "[dlp:city") {
		t.Fatalf("modes: %s", text)
	}
	byRule := map[domain.RuleID]domain.Occurrence{}
	for _, o := range tr.Occurrences {
		byRule[o.RuleID] = o
	}
	city := byRule["city_dictionary"]
	if city.Replacement == "" || strings.HasPrefix(string(city.Replacement), "[") {
		t.Fatalf("city: %+v", city)
	}
	if _, kept := tr.Snapshot.Pairs.Lookup("[PHONE]"); kept {
		t.Fatal("a redaction kept a pair")
	}
	reply := strings.ReplaceAll(text, `"role":"user"`, `"role":"assistant"`)
	reply = `{"choices":[{"message":` + reply[strings.Index(reply, `{"role"`):strings.LastIndex(reply, "]")] + `}]}`
	restored, err := protocol.Demask(t.Context(), []byte(reply), domain.WireFormatOpenAIChat, &tr)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(restored); !strings.Contains(got, "Москвы") || !strings.Contains(got, "ada@lab.test") || !strings.Contains(got, "[PHONE]") {
		t.Fatalf("restored: %s", got)
	}
}

// Without an alias mode, the text of every rule is a marker.
func TestBuiltinMasksAreMarkers(t *testing.T) {
	tr := Turn{Masks: builtinMasks(t)}
	out, err := tr.Mask(t.Context(), testEngine(t), domain.Mask, domain.WireFormatOpenAIChat, []byte(`{"messages":[{"role":"user","content":"я из Москвы"}]}`))
	if err != nil || !strings.Contains(string(out), "[dlp:city:") {
		t.Fatalf("%s %v", out, err)
	}
}
