package protocol

import (
	"strings"

	"llm-guard/internal/alias"
	"llm-guard/internal/domain"
)

// BoundingBox transforms a complete GeoJSON extent. Its members are
// west,south[,low],east,north[,high] and remain individual JSON numbers.
type BoundingBox func(path string, values []string) ([]string, error)

type visitBox func(path string, nodes []*jsonNumber, values []string) error

func geoObject(kind string) bool {
	_, ok := geometryDepth[kind]
	return ok || kind == "Feature" || kind == "FeatureCollection" || kind == "GeometryCollection"
}

func bboxNodes(value any) ([]*jsonNumber, []string, bool) {
	items, ok := jsonArrayItems(value)
	if !ok || len(items) != 4 && len(items) != 6 {
		return nil, nil, false
	}
	dim := len(items) / 2
	nodes := make([]*jsonNumber, len(items))
	values := make([]string, len(items))
	for i, v := range items {
		n, ok := v.(*jsonNumber)
		if !ok {
			return nil, nil, false
		}
		if i%dim < 2 && !validAxisReplacement(n.String(), 1-i%dim) {
			return nil, nil, false
		}
		nodes[i], values[i] = n, n.String()
	}
	south, _ := nodes[1].Float64()
	north, _ := nodes[dim+1].Float64()
	return nodes, values, south <= north
}

// BBoxKey is scoped to numeric GeoJSON extents and is never scanned in prose.
// Include dimensionality and height to avoid restoring a different box.
func BBoxKey(values []string) domain.Placeholder {
	var k strings.Builder
	k.WriteString("\x00geojson/bbox")
	for i := 0; i+1 < len(values); i += 2 {
		k.WriteByte('/')
		k.WriteString(alias.CanonicalPoint(values[i], values[i+1]))
	}
	return domain.Placeholder(k.String())
}

func (r *redaction) numericBox(path string, nodes []*jsonNumber, values []string) error {
	if r.box == nil {
		return nil
	}
	masked, err := r.box(path, values)
	if err != nil || masked == nil {
		return err
	}
	if len(masked) != len(nodes) {
		return &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	dim := len(values) / 2
	for i, n := range nodes {
		if i%dim == 2 {
			continue
		}
		if !validAxisReplacement(masked[i], 1-i%dim) {
			return &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		r.edits = append(r.edits, domain.BodyEdit{Start: n.start, End: n.end, Replacement: masked[i]})
		r.hits = append(r.hits, indexPath(path, i))
	}
	return nil
}

func (r *responseRestorer) restoreBox(_ string, nodes []*jsonNumber, values []string) error {
	key := BBoxKey(values)
	secret, ok, err := r.resolver.Resolve(r.ctx, key)
	if err != nil || !ok {
		return err
	}
	original := strings.Split(secret.Reveal(), ",")
	if len(original) != len(nodes) {
		return nil
	}
	dim := len(values) / 2
	for i, n := range nodes {
		if i%dim == 2 {
			continue
		}
		if !validAxisReplacement(original[i], 1-i%dim) {
			return &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		value, _ := domain.NewSecretText(original[i])
		h := domain.Occurrence{
			Direction: "response", Path: n.location.pointer(), Type: domain.EntityTypeCoordinates, RuleID: "coordinates_decimal",
			Original: value, Replacement: domain.Placeholder(n.String()), PairKey: key,
			Decoded: span(0, len(n.String())), Source: span(n.start, n.end), Result: span(0, len(original[i])),
		}
		if source, ok := r.resolver.(pairSource); ok {
			_, _, h.Origin = source.PairOrigin(key)
		}
		r.hits = append(r.hits, h)
		r.edits = append(r.edits, domain.BodyEdit{Start: n.start, End: n.end, Replacement: original[i]})
	}
	return nil
}
