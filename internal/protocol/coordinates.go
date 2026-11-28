package protocol

import (
	"encoding/json"
	"strconv"
	"strings"

	"llm-guard/internal/alias"
	"llm-guard/internal/domain"
	"llm-guard/internal/payload"
)

// CoordinatePaths includes every field of a point for atomic scope checks.
// Axis names the current pair in latitude, longitude order. All also includes
// repeated synonyms such as lat and latitude in the same object.
type CoordinatePaths struct {
	Axis [2]string
	All  []string
}

// CoordinateAxis transforms one JSON number belonging to a complete, typed
// point. Values are always ordered as latitude, longitude, including GeoJSON.
type CoordinateAxis func(paths CoordinatePaths, point [2]string, axis int) (string, error)

type pointNodes [2]*jsonNumber

type pointGroup struct {
	nodes    pointNodes
	allPaths []string
}

func axisKey(key string) int {
	switch strings.ToLower(key) {
	case "lat", "latitude":
		return 0
	case "lon", "lng", "long", "longitude":
		return 1
	default:
		return -1
	}
}

// Some geocoding APIs encode lat/lon as JSON strings. Treat their contents as
// numbers only in named coordinate pairs, preserving the quotes on the wire.
func numericMember(v any) *jsonNumber {
	switch n := v.(type) {
	case *jsonNumber:
		return n
	case *jsonString:
		if n.value != "" && strings.TrimSpace(n.value) == n.value && validJSONWire([]byte(n.value)) {
			if _, err := strconv.ParseFloat(n.value, 64); err == nil {
				return &jsonNumber{Number: json.Number(n.value), location: n.location, start: n.start + 1, end: n.end - 1}
			}
		}
	}
	return nil
}

func pointIn(o *jsonObject, path string) (group pointGroup, err error) {
	ambiguous := false
	for _, key := range o.keys {
		axis := axisKey(key)
		if axis < 0 {
			continue
		}
		node := numericMember(o.field(key))
		if node == nil {
			continue
		}
		if group.nodes[axis] != nil && group.nodes[axis].String() != node.String() {
			ambiguous = true
		}
		group.nodes[axis] = node
		group.allPaths = append(group.allPaths, joinPath(path, key))
	}
	if ambiguous && group.nodes[0] != nil && group.nodes[1] != nil {
		return pointGroup{}, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	return group, nil
}

func geoPoint(value any) pointNodes {
	var p pointNodes
	items, ok := jsonArrayItems(value)
	if ok && len(items) >= 2 {
		p[0], _ = items[1].(*jsonNumber)
		p[1], _ = items[0].(*jsonNumber)
	}
	return p
}

func (p pointNodes) valid() bool {
	for i, n := range p {
		if n == nil {
			return false
		}
		x, err := n.Float64()
		limit := float64(90 * (i + 1))
		if err != nil || x < -limit || x > limit {
			return false
		}
	}
	return true
}

// Visit numeric axes in wire order, along with normal string arguments. Keeping
// this order matters when projecting edits through an outer arguments string.
func visitPointArguments(value any, path string, parent pointGroup, text func(*jsonString, string) error, number func(*jsonNumber, CoordinatePaths, [2]string, int) error, box visitBox) error {
	switch v := value.(type) {
	case *jsonObject:
		p, err := pointIn(v, path)
		if err != nil {
			return err
		}
		kind := str(v.field("type"))
		depth, geometry := geometryDepth[kind]
		for _, key := range v.keys {
			child := v.field(key)
			points := p
			if key == "bbox" && geoObject(kind) && box != nil {
				if nodes, values, valid := bboxNodes(child); valid {
					if err := box(joinPath(path, key), nodes, values); err != nil {
						return err
					}
					continue
				}
			}
			if geometry && key == "coordinates" {
				if err := visitGeometry(child, joinPath(path, key), depth, text, number, box); err != nil {
					return err
				}
				continue
			}
			if axis := axisKey(key); axis >= 0 {
				if n := numericMember(child); n != nil {
					points.nodes[axis] = n
					child = n
				}
			}
			if err := visitPointArguments(child, joinPath(path, key), points, text, number, box); err != nil {
				return err
			}
		}
	case *jsonArray:
		for i, child := range v.items {
			if err := visitPointArguments(child, indexPath(path, i), parent, text, number, box); err != nil {
				return err
			}
		}
	case *jsonString:
		return text(v, path)
	case *jsonNumber:
		for axis, node := range parent.nodes {
			if node == v && parent.nodes.valid() {
				base := path[:strings.LastIndexByte(path, '/')]
				nodes := parent.nodes
				paths := CoordinatePaths{
					Axis: [2]string{joinPath(base, nodes[0].location.key), joinPath(base, nodes[1].location.key)},
					All:  parent.allPaths,
				}
				if len(paths.All) == 0 {
					paths.All = paths.Axis[:]
				}
				return number(v, paths, [2]string{nodes[0].String(), nodes[1].String()}, axis)
			}
		}
	}
	return nil
}

// Number of enclosing arrays outside each [longitude, latitude, ...] position.
var geometryDepth = map[string]int{
	"Point": 0, "MultiPoint": 1, "LineString": 1, "MultiLineString": 2, "Polygon": 2, "MultiPolygon": 3,
}

func visitGeometry(v any, path string, depth int, text func(*jsonString, string) error, number func(*jsonNumber, CoordinatePaths, [2]string, int) error, box visitBox) error {
	if items, ok := jsonArrayItems(v); depth > 0 && ok {
		for index, item := range items {
			if err := visitGeometry(item, indexPath(path, index), depth-1, text, number, box); err != nil {
				return err
			}
		}
		return nil
	}
	return visitPointArguments(v, path, pointGroup{nodes: geoPoint(v)}, text, number, box)
}

func validAxisReplacement(s string, axis int) bool {
	n, err := strconv.ParseFloat(s, 64)
	limit := float64(90 * (axis + 1))
	return err == nil && n >= -limit && n <= limit && validJSONWire([]byte(s))
}

func (r *redaction) numericAxis(node *jsonNumber, paths CoordinatePaths, point [2]string, axis int) error {
	replacement, err := r.coordinate(paths, point, axis)
	if err != nil || replacement == "" {
		return err
	}
	if !validAxisReplacement(replacement, axis) {
		return &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	r.edits = append(r.edits, domain.BodyEdit{Start: node.start, End: node.end, Replacement: replacement})
	r.hits = append(r.hits, paths.Axis[axis])
	return nil
}

func coordinateRestorationEnabled(r payload.Resolver) bool {
	source, ok := r.(interface{ RestoreCoordinates() bool })
	return ok && source.RestoreCoordinates()
}

func (r *boundedResolver) RestoreCoordinates() bool { return coordinateRestorationEnabled(r.source) }

func (r *responseRestorer) restoreAxis(node *jsonNumber, _ CoordinatePaths, point [2]string, axis int) error {
	key := domain.Placeholder(alias.CanonicalPoint(point[0], point[1]))
	original, ok, err := r.resolver.Resolve(r.ctx, key)
	if err != nil || !ok {
		return err
	}
	lat, lon, ok := strings.Cut(original.Reveal(), ",")
	parts := [2]string{strings.TrimSpace(lat), strings.TrimSpace(lon)}
	if !ok || !validAxisReplacement(parts[0], 0) || !validAxisReplacement(parts[1], 1) {
		return nil
	}
	value, _ := domain.NewSecretText(parts[axis])
	h := domain.Occurrence{
		Direction: "response", Path: node.location.pointer(), Type: domain.EntityTypeCoordinates, RuleID: "coordinates_decimal",
		Original: value, Replacement: domain.Placeholder(node.String()), PairKey: key,
		Decoded: span(0, len(node.String())), Source: span(node.start, node.end), Result: span(0, len(parts[axis])),
	}
	if source, ok := r.resolver.(pairSource); ok {
		_, _, h.Origin = source.PairOrigin(key)
	}
	r.hits = append(r.hits, h)
	r.edits = append(r.edits, domain.BodyEdit{Start: node.start, End: node.end, Replacement: parts[axis]})
	return nil
}

// KnownNumericPoints checks a private journal copy, including numeric points
// in metadata that the provider's request schema intentionally leaves alone.
func KnownNumericPoints(raw string, known func([2]string) bool, knownBox func(domain.Placeholder) bool) bool {
	root, err := parseJSONSpans([]byte(raw))
	if err != nil {
		return false
	}
	check := func(_ *jsonNumber, _ CoordinatePaths, point [2]string, _ int) error {
		if known == nil || !known(point) {
			return &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		return nil
	}
	checkBox := func(_ string, _ []*jsonNumber, values []string) error {
		if knownBox == nil || !knownBox(BBoxKey(values)) {
			return &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
		return nil
	}
	return visitPointArguments(root, "", pointGroup{}, func(*jsonString, string) error { return nil }, check, checkBox) == nil
}
