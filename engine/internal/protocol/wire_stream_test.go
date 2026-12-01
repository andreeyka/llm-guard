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
	for _, format := range []domain.WireFormat{domain.WireFormatOpenAIChat, domain.WireFormatClaude} {
		t.Run(string(format), func(t *testing.T) {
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
					s := NewPushStream(t.Context(), format, streamArgumentsResolver{}, StreamOptions{MaxPendingBytes: 65536, MaxPendingFrames: 100})
					var input strings.Builder
					if format == domain.WireFormatClaude {
						start := "data: {\"type\":\"message_start\",\"message\":{\"id\":\"m\"}}\n\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"f\",\"input\":{}}}\n\n"
						input.WriteString(start)
						s.Feed(t.Context(), []byte(start))
					}
					for _, piece := range tc.pieces {
						frame := fmt.Sprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":%q}}]}}]}\n\n", piece)
						if format == domain.WireFormatClaude {
							frame = fmt.Sprintf("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%q}}\n\n", piece)
						}
						input.WriteString(frame)
						s.Feed(t.Context(), []byte(frame))
					}
					ending := "data: [DONE]\n\n"
					if format == domain.WireFormatClaude {
						ending = "data: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
					}
					input.WriteString(ending)
					s.Feed(t.Context(), []byte(ending))
					s.End(t.Context(), io.EOF)
					var got strings.Builder
					frames := s.Take()
					output := string(bytes.Join(frames, nil))
					for _, frame := range frames {
						if format == domain.WireFormatClaude {
							frame = frame[bytes.Index(frame, []byte("data: ")):]
						}
						data := bytes.TrimSpace(bytes.TrimPrefix(frame, []byte("data: ")))
						if bytes.Equal(data, []byte("[DONE]")) {
							continue
						}
						var event struct {
							Delta struct {
								PartialJSON string `json:"partial_json"`
							}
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
						got.WriteString(event.Delta.PartialJSON)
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
					if tc.name == "host before point" {
						prefix := "/choices/0/delta/tool_calls/0/function/arguments/"
						if format == domain.WireFormatClaude {
							prefix = "/delta/partial_json/"
						}
						wants := []struct{ field, original, token string }{
							{"host", "lab.test", "[dlp:domain:XXXXXXXX]"},
							{"lon", "37.6173", "-20.5678"},
							{"lat", "55.7558", "10.1234"},
						}
						for i, hit := range s.Restored() {
							if i >= len(wants) {
								break
							}
							want := wants[i]
							if hit.Path != prefix+want.field || hit.Original.Reveal() != want.original {
								t.Errorf("hit %d: path %q original %q, want %q %q", i, hit.Path, hit.Original.Reveal(), prefix+want.field, want.original)
							}
							var source strings.Builder
							for _, part := range hit.SourceParts {
								if part.Start < 0 || part.End < part.Start || part.End > domain.ByteOffset(input.Len()) {
									t.Fatalf("hit %d: invalid source part %+v", i, part)
								}
								source.WriteString(input.String()[part.Start:part.End])
							}
							if source.String() != want.token {
								t.Errorf("hit %d: source %q, want %q", i, source.String(), want.token)
							}
							// Result offsets must follow the same sorted edit order as the wire output.
							result := hit.Result
							if result.Start < 0 || result.End < result.Start || result.End > domain.ByteOffset(len(output)) {
								t.Fatalf("hit %d: invalid result %+v", i, result)
							}
							if got := output[result.Start:result.End]; got != want.original {
								t.Errorf("hit %d: result %q, want %q", i, got, want.original)
							}
						}
					}
					if s.PassThrough() {
						t.Errorf("unexpected rollback: %v", s.Cause())
					}
				})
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
