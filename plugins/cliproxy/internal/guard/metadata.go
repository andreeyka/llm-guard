package guard

import (
	"strings"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// Host metadata keys. The attestation keys come from the local CPA patch (b)
// (09 §2.2) and are not constants of the stock v8.1.8 SDK; route_operation is
// the follow-up S4 adds for Gemini countTokens (09 G7).
const (
	mdRequestID      = "request_id"
	mdRequestPath    = "request_path"
	mdSelected       = "selected_executor"
	mdRouteKind      = "route_target_kind"
	mdRouteID        = "route_id"
	mdRouteOperation = "route_operation"
	mdAttempt        = "execution_attempt"

	routeKindPluginExecutor = "plugin_executor"
)

func mdString(md map[string]any, key string) string {
	s, _ := md[key].(string)
	return s
}

// exchangeKey identifies a prepared exchange between intercept_before and the
// executor. CPA passes no execution generation (07 §1a); request_id plus the
// opaque caller scope is the v0 key.
type exchangeKey struct{ scope, requestID string }

func keyOf(md map[string]any, callerScope string) exchangeKey {
	scope := callerScope
	if scope == "" {
		scope = mdString(md, pluginapi.CallerScopeMetadataKey)
	}
	return exchangeKey{scope: scope, requestID: mdString(md, mdRequestID)}
}

// attestation is the host's statement about the resolved route.
type attestation struct {
	present        bool
	selected, kind string
	routeID        string
}

func attestationOf(md map[string]any) attestation {
	_, hasKind := md[mdRouteKind]
	_, hasSel := md[mdSelected]
	return attestation{
		present:  hasKind && hasSel,
		selected: mdString(md, mdSelected),
		kind:     mdString(md, mdRouteKind),
		routeID:  mdString(md, mdRouteID),
	}
}

func (a attestation) selects(pluginID string) bool {
	return a.present && a.kind == routeKindPluginExecutor && a.selected == pluginID
}

// operationRule maps host evidence to an engine operation. Host attestation
// (route_operation) wins; otherwise the request path decides. Unknown
// attested values are refused rather than guessed.
var routeOperations = map[string]engine.Operation{
	"execute":      engine.Generate,
	"stream":       engine.Generate,
	"generate":     engine.Generate,
	"count":        engine.CountTokens,
	"count_tokens": engine.CountTokens,
	"counttokens":  engine.CountTokens,
}

// countTokensPaths are request path suffixes of token-counting endpoints.
// Gemini's route template "/v1beta/models/*action" hides ":countTokens"
// until the host sends route_operation (09 G7).
var countTokensPaths = []string{"/count_tokens", ":countTokens"}

func operationOf(md map[string]any) (engine.Operation, bool) {
	if v, ok := md[mdRouteOperation]; ok {
		s, _ := v.(string)
		op, known := routeOperations[strings.ToLower(strings.TrimSpace(s))]
		return op, known
	}
	path := mdString(md, mdRequestPath)
	for _, suffix := range countTokensPaths {
		if strings.HasSuffix(path, suffix) {
			return engine.CountTokens, true
		}
	}
	return engine.Generate, true
}
