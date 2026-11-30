package domain

// Structure names a value that the protocol assembles from several JSON
// numbers. Rules see it as one text, for example "55.7558, 37.6173", and its
// replacement must keep the same shape: a marker cannot stand in for a number.
type Structure string

const (
	// GeoPoint is a latitude and longitude pair: an object with lat and lon
	// members, or a GeoJSON position. Its text is "lat, lon".
	GeoPoint Structure = "geo_point"
	// GeoBox is a GeoJSON bounding box. Its text lists the south-west and the
	// north-east corners: "south, west; north, east".
	GeoBox Structure = "geo_bbox"
)

func (s Structure) Description() string {
	switch s {
	case GeoPoint:
		return "Latitude and longitude as JSON numbers, rendered as \"lat, lon\""
	case GeoBox:
		return "GeoJSON bounding box, rendered as \"south, west; north, east\""
	default:
		return ""
	}
}

// Structures lists every structure the protocol can recognise.
func Structures() []Structure { return []Structure{GeoPoint, GeoBox} }
