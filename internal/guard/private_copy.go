package guard

import (
	"context"
	"encoding/json"
	"io"
	"llm-guard/internal/alias"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/journal"
	"llm-guard/internal/payload"
	"llm-guard/internal/protocol"
	"strings"
)

// A checked request can still contain structural fields intentionally left alone
// on the wire. Check keys and values before retaining a copy in private mode.
func privateCopy(ctx context.Context, engine *detect.Engine, b journal.Body, turn *Turn) journal.Body {
	if !b.Available || b.Truncated || !json.Valid([]byte(b.Text)) {
		return journal.Body{}
	}
	var matcher *payload.AliasMatcher
	var knownPoint func([2]string) bool
	var knownBox func(domain.Placeholder) bool
	enhanced := turn != nil && turn.MaskStyle == "enhanced"
	if enhanced {
		matcher = payload.NewAliasMatcher(turn.AliasForms())
		knownBox = func(key domain.Placeholder) bool { _, ok := turn.Snapshot.Pairs.Lookup(key); return ok }
		knownPoint = func(p [2]string) bool {
			token := domain.Placeholder(alias.CanonicalPoint(p[0], p[1]))
			return turn.AliasForms()[token] == domain.EntityTypeCoordinates
		}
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
		checkPoints := false
		argumentLabel := ""
		for {
			t, e := dec.Token()
			if e == io.EOF {
				return !checkPoints || protocol.KnownNumericPoints(raw, knownPoint, knownBox)
			}
			if e != nil {
				return false
			}
			label := argumentLabel
			argumentLabel = ""
			v, ok := t.(string)
			if !ok {
				continue
			}
			// These values can carry binary or signed content outside the text detector.
			switch strings.ToLower(v) {
			case "latitude", "lat", "coordinates", "bbox":
				checkPoints = true
			case "inlinedata", "inline_data", "image_url", "file_data", "data", "encrypted_content", "signature", "thoughtsignature", "thought_signature":
				return false
			}
			if strings.HasPrefix(v, "data:") {
				return false
			}
			scanText := v
			if label != "" {
				scanText = label + "=\"" + v + "\""
			}
			if strings.HasPrefix(strings.TrimLeft(raw[dec.InputOffset():], " \t\r\n"), ":") {
				argumentLabel, _ = detect.NamedArgumentLabel(v, enhanced)
			}
			for _, detector := range []*detect.Engine{engine, engine.Observer()} {
				if detector == nil {
					continue
				}
				scan, e := detector.DetectWithBudget(ctx, scanText, &budget)
				if e == nil && len(scan.Findings) > 0 && matcher != nil {
					scan, e = protectAliasSpans(scanText, matcher, scan, &budget)
				}
				if e != nil || len(scan.Findings) > 0 {
					return false
				}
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
