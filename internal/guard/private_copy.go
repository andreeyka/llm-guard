package guard

import (
	"context"
	"encoding/json"
	"io"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/journal"
	"strings"
)

// A checked request can still contain structural fields intentionally left alone
// on the wire. Check keys and values before retaining a copy in private mode.
func privateCopy(ctx context.Context, engine *detect.Engine, b journal.Body) journal.Body {
	if !b.Available || b.Truncated || !json.Valid([]byte(b.Text)) {
		return journal.Body{}
	}
	var budget domain.WorkBudget
	remaining := 2 * journal.BodyLimit
	var safe func(string, int) bool
	safe = func(raw string, depth int) bool {
		remaining -= len(raw)
		if depth > 4 || remaining < 0 {
			return false
		}
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		for {
			t, e := dec.Token()
			if e == io.EOF {
				return true
			}
			if e != nil {
				return false
			}
			v, ok := t.(string)
			if !ok {
				continue
			}
			// These values can carry binary or signed content outside the text detector.
			switch v {
			case "inlineData", "inline_data", "image_url", "file_data", "data", "encrypted_content", "signature", "thoughtSignature", "thought_signature":
				return false
			}
			if strings.HasPrefix(v, "data:") {
				return false
			}
			scan, e := engine.DetectWithBudget(ctx, v, &budget)
			if e != nil || len(scan.Findings) > 0 {
				return false
			}
			candidate := strings.TrimSpace(v)
			if len(candidate) > 0 && (candidate[0] == '{' || candidate[0] == '[') && json.Valid([]byte(candidate)) && !safe(candidate, depth+1) {
				return false
			}
		}
	}
	if safe(b.Text, 0) {
		return b
	}
	return journal.Body{}
}
