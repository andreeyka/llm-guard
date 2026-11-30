package guard

import (
	"net/http"
	"strings"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// Plugin refusal codes. They are stable, secret-free and appear in client
// errors, counters and the status endpoint.
const (
	codeDraining           = "draining"
	codeNotReady           = "engine_unavailable"
	codeUnsupportedFmt     = "unsupported_format"
	codeUnsupportedOp      = "unsupported_operation"
	codeNoRequestID        = "missing_request_id"
	codeOverloaded         = "overloaded"
	codeDuplicate          = "duplicate_admission"
	codeMaskTimeout        = "mask_timeout"
	codeRestoreTimeout     = "restore_timeout"
	codeInternal           = "internal_failure"
	codeNotAttested        = "route_not_attested"
	codeBypass             = "route_bypasses_guard"
	codeNoAdmission        = "no_admission"
	codeFormatMismatch     = "format_mismatch"
	codeDigestMismatch     = "digest_mismatch"
	codeRouteMismatch      = "route_mismatch"
	codeDoubleExecution    = "duplicate_execution"
	codeEmptyBody          = "empty_protected_body"
	codeResponseAborted    = "response_aborted"
	codeStreamAborted      = "stream_aborted"
	codeCountTokens        = "count_tokens_unsupported"
	codeHTTPUnsupported    = "http_request_unsupported"
	codeUpstreamStatus     = "upstream_status"
	codeStrictCountToken   = "count_tokens_requires_body"
	codeCredentialMismatch = "continuation_credential_mismatch"
)

// faultStatus maps engine fault code fragments to client statuses. Unknown
// codes refuse with 422: the request itself could not be protected.
var faultStatus = []struct {
	fragment string
	status   int
}{
	{"not_implemented", http.StatusServiceUnavailable},
	{"unavailable", http.StatusServiceUnavailable},
	{"closed", http.StatusServiceUnavailable},
	{"timeout", http.StatusGatewayTimeout},
	{"deadline", http.StatusGatewayTimeout},
	{"canceled", http.StatusGatewayTimeout},
	{"budget", http.StatusRequestEntityTooLarge},
	{"limit", http.StatusRequestEntityTooLarge},
	{"too_large", http.StatusRequestEntityTooLarge},
	{"body", http.StatusRequestEntityTooLarge},
}

func engineRefusalStatus(f *engine.Fault) int {
	if f != nil {
		for _, m := range faultStatus {
			if strings.Contains(f.Code, m.fragment) {
				return m.status
			}
		}
	}
	return http.StatusUnprocessableEntity
}

func engineCode(f *engine.Fault, fallback string) string {
	if f != nil && f.Code != "" {
		return f.Code
	}
	return fallback
}

// terminate is the only way a request hook refuses: a successful RPC with
// Terminate=true. Any RPC error would make CPA forward the original body
// (03 F1).
func terminate(render func(int, string, string) []byte, status int, code, message string) pluginapi.RequestInterceptResponse {
	return pluginapi.RequestInterceptResponse{
		Terminate:       true,
		StatusCode:      status,
		ResponseHeaders: http.Header{"Content-Type": {"application/json"}},
		ResponseBody:    render(status, code, message),
	}
}

func refusalCode(e *pluginabi.Error) string {
	if e == nil || e.Code == "" {
		return codeInternal
	}
	return e.Code
}

// execError is the executor refusal: a structured pluginabi.Error that CPA
// renders in the client format (03 E5(в)). The code is request-scoped so CPA
// neither cools down nor rotates credentials because of a guard decision.
func execError(status int, code, message string) *pluginabi.Error {
	return &pluginabi.Error{
		Code:       pluginabi.ErrorCodeRequestScoped,
		Message:    "llm-guard " + code + ": " + message,
		HTTPStatus: status,
	}
}
