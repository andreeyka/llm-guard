package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

type streamArgumentsResolver struct{}

func (streamArgumentsResolver) Resolve(_ context.Context, token domain.Placeholder) (domain.SecretText, bool, error) {
	value, ok := map[domain.Placeholder]string{
		"[dlp:domain:XXXXXXXX]": "lab.test",
		"10.1234, -20.5678":     "55.7558, 37.6173",
	}[token]
	if !ok {
		return domain.SecretText{}, false, nil
	}
	secret, err := domain.NewSecretText(value)
	return secret, true, err
}

func TestStreamedArgumentsRestoreOutOfOrderEdits(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pieces []string
		want   string
		hits   int
	}{
		{"host before point", []string{`{"host":"[dlp:domain:XXXXXXXX]",`, `"lon":-20.5678,"lat":10.1234}`}, `{"host":"lab.test","lon":37.6173,"lat":55.7558}`, 3},
		{"split marker", []string{`{"host":"[dlp:dom`, `ain:XXXXXXXX]","lat":10.1234,"lon":-20.5678}`}, `{"host":"lab.test","lat":55.7558,"lon":37.6173}`, 3},
		{"longitude first", []string{`{"lon":-20.5678,`, `"lat":10.1234}`}, `{"lon":37.6173,"lat":55.7558}`, 2},
		{"GeoJSON", []string{`{"type":"Point","coordinates":[-20.5678,`, `10.1234]}`}, `{"type":"Point","coordinates":[37.6173,55.7558]}`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewPushStream(t.Context(), domain.WireFormatOpenAIChat, streamArgumentsResolver{}, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100})
			for _, piece := range tc.pieces {
				s.Feed(t.Context(), []byte(fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":%q}}]}}]}\n\n", piece)))
			}
			s.Feed(t.Context(), []byte("data: [DONE]\n\n"))
			s.End(t.Context(), io.EOF)
			var got strings.Builder
			for _, frame := range s.Take() {
				data := bytes.TrimSpace(bytes.TrimPrefix(frame, []byte("data: ")))
				if bytes.Equal(data, []byte("[DONE]")) {
					continue
				}
				var event struct {
					Choices []struct {
						Delta struct {
							ToolCalls []struct {
								Function struct{ Arguments string } `json:"function"`
							} `json:"tool_calls"`
						}
					}
				}
				if err := json.Unmarshal(data, &event); err != nil {
					t.Fatal(err)
				}
				for _, choice := range event.Choices {
					for _, call := range choice.Delta.ToolCalls {
						got.WriteString(call.Function.Arguments)
					}
				}
			}
			if got.String() != tc.want {
				t.Errorf("arguments = %s, want %s", got.String(), tc.want)
			}
			if hits := s.Restored(); len(hits) != tc.hits {
				t.Errorf("restored = %d, want %d", len(hits), tc.hits)
			}
			if s.PassThrough() {
				t.Errorf("unexpected rollback: %v", s.Cause())
			}
		})
	}
}

func TestCRFrameSurvivesUpstreamFailure(t *testing.T) {
	s := NewPushStream(t.Context(), domain.WireFormatOpenAIChat, syntheticResolver{}, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100})
	input := []byte("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"}}]}\r\r")
	s.Feed(t.Context(), input)
	s.End(t.Context(), io.ErrUnexpectedEOF)
	if got := bytes.Join(s.Take(), nil); !bytes.Equal(got, input) {
		t.Errorf("output = %q, want %q", got, input)
	}
	if !s.PassThrough() || s.Cause() != io.ErrUnexpectedEOF {
		t.Errorf("rollback = %t, cause = %v", s.PassThrough(), s.Cause())
	}
	if b, f := s.Pending(); b != 0 || f != 0 {
		t.Errorf("pending = (%d, %d)", b, f)
	}
}

func TestPendingIsZeroAfterRollback(t *testing.T) {
	for _, ending := range []string{"data: {not json}\n\ndata: tail", "data: unfinished", "data: \xff\n\n"} {
		t.Run(fmt.Sprintf("%q", ending), func(t *testing.T) {
			s := NewPushStream(t.Context(), domain.WireFormatOpenAIChat, syntheticResolver{}, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100})
			first := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"[dlp:dom\"}}]}\n\n"
			s.Feed(t.Context(), []byte(first+"data: "))
			s.Feed(t.Context(), []byte(strings.TrimPrefix(ending, "data: ")))
			s.End(t.Context(), io.EOF)
			if got := string(bytes.Join(s.Take(), nil)); got != first+ending {
				t.Errorf("output = %q, want %q", got, first+ending)
			}
			if !s.PassThrough() {
				t.Error("expected rollback")
			}
			if b, f := s.Pending(); b != 0 || f != 0 {
				t.Errorf("pending = (%d, %d)", b, f)
			}
			if s.framer.pending != nil {
				t.Error("framer retains pending storage")
			}
		})
	}
}
