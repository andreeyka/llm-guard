package detect

import (
	"context"
	"slices"
	"strings"

	"llm-guard/internal/domain"
)

// NamedArgumentLabel supplies the canonical label for a tool argument whose
// member name adds context to the value. Other members use ordinary text scans.
func NamedArgumentLabel(key string, enhanced bool) (string, domain.EntityType) {
	key = strings.ToLower(key)
	switch key {
	case "geohash", "coordinates", "coords", "gps", "plus_code", "pluscode", "plus-code", "plus code":
		return key, domain.EntityTypeCoordinates
	}
	if enhanced {
		switch key {
		case "username", "user", "login", "user_name", "логин":
			return "username", domain.EntityTypeUsername
		case "city", "город":
			return "city", domain.EntityTypeCity
		case "timezone", "time_zone", "time-zone", "tz", "часовой пояс":
			return "timezone", domain.EntityTypeTimezone
		}
	}
	return "", ""
}

// DetectNamedArgument uses the member name as context for the ordinary scoped
// catalog rules. A contextual match must cover the whole argument; its offsets
// are relative to the actual string. Otherwise the caller scans the raw text.
func (e *Engine) DetectNamedArgument(ctx context.Context, key, text string, enhanced bool, budget *domain.WorkBudget, field FieldContext) (domain.ScanResult, bool, error) {
	label, kind := NamedArgumentLabel(key, enhanced)
	if label == "" || text == "" {
		return domain.ScanResult{}, false, nil
	}
	prefix := label + "=\""
	result, err := e.DetectField(ctx, prefix+text+"\"", budget, field)
	if err != nil {
		return domain.ScanResult{}, false, err
	}
	for _, f := range result.Findings {
		if f.Type == kind && int(f.Span.Start) == len(prefix) && int(f.Span.End) == len(prefix)+len(text) {
			f.Span = domain.Span{End: domain.ByteOffset(len(text))}
			lost := slices.DeleteFunc(result.Lost, func(p domain.Shadowed) bool { return p.By != f.RuleID })
			return domain.ScanResult{Findings: []domain.Finding{f}, Lost: lost}, true, nil
		}
	}
	return domain.ScanResult{}, false, nil
}
