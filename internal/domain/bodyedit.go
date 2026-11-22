package domain

// BodyEdit replaces the half-open source byte interval [Start, End).
type BodyEdit struct {
	Start, End  int
	Replacement string
}
