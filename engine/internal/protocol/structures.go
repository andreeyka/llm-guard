package protocol

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// Member names of a point, with true for longitude.
var axisMembers = map[string]bool{"lat": false, "latitude": false, "lon": true, "lng": true, "long": true, "longitude": true}

// Some geocoding APIs encode lat and lon as JSON strings. Read their contents
// as numbers only inside a point; the quotes stay on the wire.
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

// pointOf returns the point held by the lat and lon members of an object and
// the members it uses. Synonyms that disagree, such as lat 1 and latitude 2,
// name no single point.
func pointOf(o *jsonObject, path string) (Field, map[string]bool, bool) {
	var axes [2]component
	axes[1].longitude = true
	members := make(map[string]bool, 2)
	for _, key := range o.keys {
		longitude, ok := axisMembers[strings.ToLower(key)]
		if !ok {
			continue
		}
		node := numericMember(o.field(key))
		if node == nil {
			continue
		}
		axis := &axes[0]
		if longitude {
			axis = &axes[1]
		}
		if len(axis.nodes) > 0 && axis.nodes[0].String() != node.String() {
			return Field{}, nil, false
		}
		axis.add(node, joinPath(path, key))
		members[key] = true
	}
	point, ok := newStructure(domain.GeoPoint, path, []string{", "}, axes[:]...)
	if !ok {
		return Field{}, nil, false
	}
	return point, members, true
}

// positionOf reads a GeoJSON position: [longitude, latitude, height...].
// Height stays outside the point and is never changed.
func positionOf(v any, path string) (Field, bool) {
	items, ok := jsonArrayItems(v)
	if !ok || len(items) < 2 {
		return Field{}, false
	}
	lon, lonOK := items[0].(*jsonNumber)
	lat, latOK := items[1].(*jsonNumber)
	if !lonOK || !latOK {
		return Field{}, false
	}
	return newStructure(domain.GeoPoint, path, []string{", "},
		component{nodes: []*jsonNumber{lat}, paths: []string{indexPath(path, 1)}},
		component{nodes: []*jsonNumber{lon}, paths: []string{indexPath(path, 0)}, longitude: true})
}

// boxOf reads a GeoJSON bbox: west, south[, low], east, north[, high]. The
// rendering lists the south-west and north-east corners latitude first.
func boxOf(v any, path string) (Field, bool) {
	items, ok := jsonArrayItems(v)
	if !ok || len(items) != 4 && len(items) != 6 {
		return Field{}, false
	}
	nodes := make([]*jsonNumber, len(items))
	for i, item := range items {
		if nodes[i], ok = item.(*jsonNumber); !ok {
			return Field{}, false
		}
	}
	dim := len(items) / 2
	south, _ := nodes[1].Float64()
	north, _ := nodes[dim+1].Float64()
	if south > north {
		return Field{}, false
	}
	corner := func(i int, longitude bool) component {
		return component{nodes: []*jsonNumber{nodes[i]}, paths: []string{indexPath(path, i)}, longitude: longitude}
	}
	return newStructure(domain.GeoBox, path, []string{", ", "; ", ", "},
		corner(1, false), corner(0, true), corner(dim+1, false), corner(dim, true))
}

// Number of enclosing arrays outside each position of a GeoJSON geometry.
var geometryDepth = map[string]int{
	"Point": 0, "MultiPoint": 1, "LineString": 1, "MultiLineString": 2, "Polygon": 2, "MultiPolygon": 3,
}

// geoObject reports whether a GeoJSON object of this type may carry a bbox.
func geoObject(kind string) bool {
	_, geometry := geometryDepth[kind]
	return geometry || kind == "Feature" || kind == "FeatureCollection" || kind == "GeometryCollection"
}
