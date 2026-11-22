package journal

import "time"

type Body struct {
	Text      string `json:"text"`
	Available bool   `json:"available"`
	Truncated bool   `json:"truncated"`
}

type Hit struct {
	ID           string `json:"id"`
	FlowID       string `json:"flow_id"`
	Direction    string `json:"direction"`
	Path         string `json:"path"`
	RuleID       string `json:"rule_id"`
	Revision     string `json:"revision"`
	Type         string `json:"type"`
	Original     string `json:"original"`
	Replacement  string `json:"replacement"`
	SourceID     string `json:"source_id"`
	SourceFlowID string `json:"source_flow_id"`
	Start        int    `json:"start"`
	End          int    `json:"end"`
	OutputStart  int    `json:"output_start"`
	OutputEnd    int    `json:"output_end"`
	DecodedStart int    `json:"decoded_start"`
	DecodedEnd   int    `json:"decoded_end"`
	Frame        int    `json:"frame"`
	Frames       []int  `json:"frames"`
	SourceParts  []Span `json:"source_parts"`
}

type Span struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

type Rule struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
	LastFlow string `json:"last_flow"`
	LastHit  string `json:"last_hit"`
	Count    int    `json:"count"`
}

type Record struct {
	OriginalsOmitted bool              `json:"originals_omitted"`
	ID               string            `json:"id"`
	Endpoint         string            `json:"endpoint"`
	Format           string            `json:"format"`
	Method           string            `json:"method"`
	Path             string            `json:"path"`
	Status           string            `json:"status"`
	Reason           string            `json:"reason"`
	Revision         string            `json:"revision"`
	Mode             string            `json:"mode"`
	Started          time.Time         `json:"started"`
	Finished         time.Time         `json:"finished"`
	OriginalRequest  Body              `json:"original_request"`
	SentRequest      Body              `json:"sent_request"`
	ReceivedResponse Body              `json:"received_response"`
	ClientResponse   Body              `json:"client_response"`
	Partial          bool              `json:"partial"`
	Hits             []Hit             `json:"hits"`
	RuleYAML         map[string]string `json:"-"`
}
