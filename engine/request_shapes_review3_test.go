package engine_test

import (
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestReview3OpaqueEncoding(t *testing.T) {
	for _, cache := range []bool{false, true} {
		w := newWorld(t)
		if cache {
			w = newWorld(t, withCache())
		}
		for _, value := range []string{"ada@lab.test", "Ivan Petrov passport 4509 123456", "data:text/plain,ada@lab.test", "data:image/png;base64,not encoded"} {
			for _, encoded := range []bool{false, true} {
				payload := value
				if encoded {
					payload = base64.StdEncoding.EncodeToString([]byte(value))
				}
				for _, tc := range []struct {
					format engine.Format
					body   string
				}{
					{engine.Claude, fmt.Sprintf(`{"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"ok","signature":%q}]}]}`, payload)},
					{engine.Claude, fmt.Sprintf(`{"messages":[{"role":"assistant","content":[{"type":"redacted_thinking","data":%q}]}]}`, payload)},
					{engine.OpenAIResponses, fmt.Sprintf(`{"input":[{"role":"user","content":[{"type":"input_file","file_data":%q}]}]}`, payload)},
					{engine.OpenAIChat, fmt.Sprintf(`{"messages":[{"content":[{"type":"image_url","image_url":{"url":%q}}]}]}`, dataURL(payload, encoded))},
					{engine.OpenAIResponses, fmt.Sprintf(`{"input":[{"role":"user","content":[{"type":"input_file","file_data":%q}]}]}`, dataURL(payload, encoded))},
				} {
					r := w.begin(tc.format, false).Mask(bg, doc(tc.format, tc.body))
					if encoded {
						if r.Action == engine.Reject {
							t.Errorf("cache=%v valid base64 rejected: %s %v", cache, tc.body, r.Fault)
						}
					} else if r.Action != engine.Reject || r.Body != nil || r.Fault == nil || string(r.Fault.Code) != "unsupported_input" {
						t.Errorf("cache=%v invalid encoding forwarded: %s fault=%v", cache, tc.body, r.Fault)
					}
				}
			}
		}
	}
}

func dataURL(payload string, encoded bool) string {
	if encoded {
		return "data:application/octet-stream;base64," + payload
	}
	return "data:text/plain," + payload
}
