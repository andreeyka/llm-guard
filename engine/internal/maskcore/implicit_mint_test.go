package maskcore

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func TestEnhancedCityCapacityAndSnapshot(t *testing.T) {
	turn := Turn{Masks: aliasMasks(t)}
	names := make(map[domain.Placeholder]bool)
	for i := 0; i < 101; i++ {
		original, _ := domain.NewSecretText(fmt.Sprintf("Город%dск", i))
		v := domain.Value{Rule: "city_label", Type: domain.EntityTypeCity, Category: domain.CategoryPII, Original: original}
		p, err := turn.Mint(t.Context(), v)
		if err != nil || names[p] || strings.HasPrefix(string(p), "[dlp:") != (i == 100) {
			t.Fatalf("unexpected alias at %d: %s, %v", i, p, err)
		}
		names[p] = true
		repeated, err := turn.Mint(t.Context(), v)
		if err != nil || repeated != p {
			t.Fatalf("unstable assignment at %d", i)
		}
	}
}

func TestAliasTimestampKeepsInstant(t *testing.T) {
	turn := Turn{Masks: aliasMasks(t)}
	for _, original := range []string{"2024-01-01T00:10:00.120000+03:00", "2024-01-01t00:10-03:00", "2024-01-01 16:05+03:00"} {
		v, _ := domain.NewSecretText(original)
		p, err := turn.Mint(t.Context(), domain.Value{Rule: "timezone_field", Type: domain.EntityTypeTimezone, Category: domain.CategoryPII, Original: v})
		if err != nil || string(p) == original {
			t.Fatal(original, err)
		}
		layout := "2006-01-02" + original[10:11] + "15:04"
		if strings.Contains(original, "00.120000") {
			layout += ":05.000000"
		}
		layout += "Z07:00"
		before, _ := time.Parse(layout, original)
		after, err := time.Parse(layout, string(p))
		if err != nil || !after.Equal(before) {
			t.Fatal(p, err)
		}
	}
}

func TestCollisionWithLiteralInAnotherField(t *testing.T) {
	engine := testEngine(t)
	tr := Turn{Masks: aliasMasks(t)}
	baseline := tr
	v, _ := domain.NewSecretText("Москве")
	probe, err := baseline.mint(t.Context(), domain.Value{Rule: "city_label", Type: domain.EntityTypeCity, Category: domain.CategoryPII, Original: v}, "в ")
	if err != nil {
		t.Fatal(err)
	}
	original := fmt.Sprintf(`{"messages":[{"role":"user","content":"в Москве"},{"role":"system","content":"%s"}]}`, probe)
	out, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIChat, []byte(original))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) == original || strings.Count(string(out), string(probe)) != 1 {
		t.Fatalf("alias collided with literal: %s", out)
	}
}
