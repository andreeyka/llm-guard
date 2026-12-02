package inspector

import (
	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl"
)

type handlers struct {
	alerts     func() alerts.Status
	reader     Reader
	info       func() Status
	policy     *policyctl.Controller
	hideReplay bool
	analytics  analyticsView
	transport  console.UITransportConfig
}

func bodies(r journal.Record) map[string]journal.Body {
	return map[string]journal.Body{
		"original_request": r.OriginalRequest, "sent_request": r.SentRequest,
		"received_response": r.ReceivedResponse, "client_response": r.ClientResponse,
	}
}
