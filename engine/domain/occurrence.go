package domain

// Origin identifies the request occurrence that first established a reversible pair.
type Origin struct {
	ExchangeID, OccurrenceID, RuleVersion string
}

// Occurrence describes one component edit. Source and Result are half-open byte
// ranges in the actual input and output. Decoded is relative to the text leaf.
// Original is always the sensitive cleartext, including on response restoration.
type Occurrence struct {
	ID, Direction, Path     string
	RuleID                  RuleID
	Type                    EntityType
	Decoded, Source, Result Span
	Original                SecretText
	Replacement             Placeholder
	// PairKey identifies a composite alias when this edit covers just one component.
	PairKey     Placeholder `json:"-"`
	SourceParts []Span
	Frames      []int
	Origin      *Origin
	// Observed marks a match of a rule in observe mode: nothing was replaced.
	Observed bool
	// CoveredBy names the rule whose masking already covers an observed match.
	CoveredBy RuleID
}
