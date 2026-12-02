package inspector

import (
	"context"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
)

type handlers struct {
	alerts       func() alerts.Status
	reader       Reader
	info         func() Status
	exceptions   func() []rulesmgr.ExceptionEntry
	control      RuleControl
	setMaskStyle func(context.Context, string, string) error
	promote      bool
	ruleStatus   func() rulesmgr.Status
	previewPack  func(string, bool) (*rulesmgr.Snapshot, *rulesmgr.Snapshot, string, error)
	hideReplay   bool
	history      RuleHistory
	analytics    analyticsView
	costs        func() rulesmgr.Costs
	eval         *evaluation.Service
	snapshot     func() *rulesmgr.Snapshot
	// replaySlots bounds concurrent journal replays (backtests, pack previews).
	replaySlots chan struct{}
	transport   console.UITransportConfig
}

func bodies(r journal.Record) map[string]journal.Body {
	return map[string]journal.Body{
		"original_request": r.OriginalRequest, "sent_request": r.SentRequest,
		"received_response": r.ReceivedResponse, "client_response": r.ClientResponse,
	}
}

// A JSON string may use two six-byte Unicode escapes per rune.
const maxAuditBody = 8 << 10
