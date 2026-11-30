package protocol

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

type testAliases map[domain.Placeholder]domain.EntityType

func (forms testAliases) AliasForms() map[domain.Placeholder]domain.EntityType { return forms }
func (forms testAliases) Resolve(_ context.Context, p domain.Placeholder) (domain.SecretText, bool, error) {
	if _, ok := forms[p]; !ok {
		return domain.SecretText{}, false, nil
	}
	v, err := domain.NewSecretText("source")
	return v, true, err
}

func TestDemaskRecognizesOnlyIssuedWholeAliases(t *testing.T) {
	forms := testAliases{"lori.test": domain.EntityTypeDomainName, "ВЛТ": "timezone"}
	body := `{"choices":[{"message":{"content":"ВЛТ https://lori.test/u (lori.test). lori.test.extra sub.lori.test УВЛТ ВЛТский"}}]}`
	want := strings.Replace(body, "ВЛТ https://lori.test/u (lori.test)", "source https://source/u (source)", 1)
	out, hits, err := DemaskObserved(t.Context(), []byte(body), domain.WireFormatOpenAIChat, forms)
	if err != nil || string(out) != want || len(hits) != 3 {
		t.Fatalf("got %s, %d hits, %v", out, len(hits), err)
	}
}

func TestAliasesAcrossStreamBoundaries(t *testing.T) {
	forms := testAliases{"lori.test": domain.EntityTypeDomainName, "ВЛТ": "timezone"}
	frame := func(s string) string {
		return fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", s)
	}
	for _, tc := range []struct{ chunks, want []string }{
		{[]string{"В", "ЛТ", "!"}, []string{"source", "", "!"}},
		{[]string{"ВЛТ", "ский"}, []string{"ВЛТ", "ский"}},
		{[]string{"У", "ВЛТ "}, []string{"У", "ВЛТ "}},
		{[]string{"zz.", "lori.", "test "}, []string{"zz.", "lori.", "test "}},
		{[]string{"lori.test", ".", "extra"}, []string{"lori.test", ".", "extra"}},
		{[]string{"lori.", "test", ".", " Next"}, []string{"source", "", ".", " Next"}},
	} {
		var in, want strings.Builder
		for i, chunk := range tc.chunks {
			in.WriteString(frame(chunk))
			want.WriteString(frame(tc.want[i]))
		}
		in.WriteString("data: [DONE]\n\n")
		want.WriteString("data: [DONE]\n\n")
		r := NewWireStream(t.Context(), strings.NewReader(in.String()), domain.WireFormatOpenAIChat, forms, 65536)
		got, err := io.ReadAll(r)
		if err != nil || string(got) != want.String() || r.Incomplete() {
			t.Errorf("chunks %q: %s, %v", tc.chunks, got, err)
		}
	}
}

func TestISOTimezoneOffsetAfterClockAcrossFlush(t *testing.T) {
	forms := testAliases{"+06:00": domain.EntityTypeTimezone, "UTC+08": domain.EntityTypeTimezone}
	const clock = "2026-01-12T12:30:45.678"
	frame := func(s string) string {
		return fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", s)
	}
	const end = "data: [DONE]\n\n"
	in := frame(clock) + frame("+06") + frame(":00 ") + frame("UTC+08") + frame(":30") + end
	want := frame(clock) + frame("source") + frame(" ") + frame("UTC+08") + frame(":30") + end
	r := NewWireStream(t.Context(), strings.NewReader(in), domain.WireFormatOpenAIChat, forms, 65536)
	out, err := io.ReadAll(r)
	if err != nil || string(out) != want {
		t.Fatalf("got %s, %v", out, err)
	}
}

func TestEmailAliasOnlyAsCompleteLocalPart(t *testing.T) {
	forms := testAliases{"mira123": domain.EntityTypeUsername, "lavi456": domain.EntityTypeEmailLocalPart}
	frame := func(s string) string {
		return fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", s)
	}
	chunks := []string{"user+", "mira123@example.org lavi456", "+extra@example.org ", "x%", "lavi456 mira123", "%foo lavi456@example.org"}
	want := []string{"user+", "mira123@example.org lavi456", "+extra@example.org ", "x%", "lavi456 mira123", "%foo source@example.org"}
	var input, expected strings.Builder
	for i, chunk := range chunks {
		input.WriteString(frame(chunk))
		expected.WriteString(frame(want[i]))
	}
	const end = "data: [DONE]\n\n"
	r := NewWireStream(t.Context(), strings.NewReader(input.String()+end), domain.WireFormatOpenAIChat, forms, 65536)
	out, err := io.ReadAll(r)
	if err != nil || string(out) != expected.String()+end {
		t.Fatalf("streamed %s, %v", out, err)
	}
}

func TestGooglePointAliasFollowingMapMetadata(t *testing.T) {
	const point = "!3d22.12!4d44.31"
	forms := testAliases{point: domain.EntityTypeCoordinates}
	body := `{"choices":[{"message":{"content":"maps?data=!4m2` + point + `!16s"}}]}`
	out, _, err := DemaskObserved(t.Context(), []byte(body), domain.WireFormatOpenAIChat, forms)
	if err != nil || string(out) != strings.Replace(body, point, "source", 1) {
		t.Fatalf("map metadata boundary: %s, %v", out, err)
	}
}
