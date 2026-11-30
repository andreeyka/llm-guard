package inspector

import (
	"encoding/json"
	"errors"
	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/evaluation"

	"net/http"

	"strconv"

	"time"

	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/journal"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/domain"
)

type handlers struct {
	alerts      func() alerts.Status
	reader      Reader
	info        func() Status
	exceptions  func() []rulesmgr.ExceptionEntry
	control     RuleControl
	promote     bool
	ruleStatus  func() rulesmgr.Status
	previewPack func(string, bool) (*rulesmgr.Snapshot, *rulesmgr.Snapshot, string, error)
	hideReplay  bool
	history     RuleHistory
	analytics   analyticsView
	costs       func() rulesmgr.Costs
	eval        *evaluation.Service
	snapshot    func() *rulesmgr.Snapshot
	// replaySlots bounds concurrent journal replays (backtests, pack previews).
	replaySlots chan struct{}
	transport   console.UITransportConfig
}

// number reads an optional bounded integer query parameter.
func number(r *http.Request, name string, fallback, lo, hi int) (int, bool) {
	q := r.URL.Query()
	if !q.Has(name) {
		return fallback, true
	}
	n, err := strconv.Atoi(q.Get(name))
	return n, err == nil && n >= lo && n <= hi
}

type flowSummary struct {
	ID                  string    `json:"id"`
	Endpoint            string    `json:"endpoint"`
	Format              string    `json:"format"`
	Method              string    `json:"method"`
	Path                string    `json:"path"`
	Status              string    `json:"status"`
	Partial             bool      `json:"partial"`
	Started             time.Time `json:"started"`
	Finished            time.Time `json:"finished"`
	RequestBodyBytes    *int64    `json:"request_body_bytes"`
	RequestProcessingNS *int64    `json:"request_processing_ns"`
	RequestFindings     *int64    `json:"request_findings"`
	ObservedFindings    *int64    `json:"observed_findings,omitempty"`
	ObserveSkipped      bool      `json:"observe_skipped,omitempty"`
}

func summarize(r journal.Record) flowSummary {
	return flowSummary{
		ID: r.ID, Endpoint: r.Endpoint, Format: r.Format, Method: r.Method, Path: r.Path,
		Status: r.Status, Partial: r.Partial, Started: r.Started, Finished: r.Finished,
		RequestBodyBytes: r.RequestBodyBytes, RequestProcessingNS: r.RequestProcessingNS, RequestFindings: r.RequestFindings,
		ObservedFindings: r.ObservedFindings, ObserveSkipped: r.ObserveSkipped,
	}
}

type page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty"`
}

type bodyInfo struct {
	Available bool `json:"available"`
	Truncated bool `json:"truncated"`
	Bytes     int  `json:"bytes"`
}

type flowDetail struct {
	flowSummary
	Reason           string              `json:"reason"`
	Revision         string              `json:"revision"`
	Mode             string              `json:"mode"`
	MaskStyle        string              `json:"mask_style,omitempty"`
	OriginalsOmitted bool                `json:"originals_omitted"`
	BodiesOmitted    bool                `json:"bodies_omitted"`
	Bodies           map[string]bodyInfo `json:"bodies"`
	Hits             []journal.Hit       `json:"hits"`
}

func bodies(r journal.Record) map[string]journal.Body {
	return map[string]journal.Body{
		"original_request": r.OriginalRequest, "sent_request": r.SentRequest,
		"received_response": r.ReceivedResponse, "client_response": r.ClientResponse,
	}
}

type conversationPage struct {
	Available bool      `json:"available"`
	Parsed    bool      `json:"parsed"`
	Truncated bool      `json:"truncated"`
	Complete  bool      `json:"complete"`
	Total     int       `json:"total"`
	Start     int       `json:"start"`
	Messages  []Message `json:"messages"`
}

// A JSON string may use two six-byte Unicode escapes per rune.
const maxAuditBody = 8 << 10

type changeNote struct {
	Reason string `json:"reason"`
}

// Zero means the client omitted "for". Every supplied value must be a positive duration.
type switchDuration time.Duration

func (d *switchDuration) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < time.Minute || duration > 30*24*time.Hour {
		return errors.New("switch duration must be between one minute and thirty days")
	}
	*d = switchDuration(duration)
	return nil
}

type switchRequest struct {
	changeNote
	Action domain.RuleAction `json:"action"`
	For    switchDuration    `json:"for,omitempty"`
}
