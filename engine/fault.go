package engine

import (
	"context"
	"errors"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// Fault is a safe diagnostic without secrets, raw payloads or dependency errors.
// A nil *Fault means no fault. Only PassUpstream may carry a diagnostic Fault
// together with output; every request Fault and every other response Fault refuses.
// Code is one of the Code* constants, Stage one of the Stage* constants.
type Fault struct {
	Code, Stage, Reason string
	Diagnostics         []Diagnostic
}

// Diagnostic is a machine-addressable, safe problem description for editors and
// control adapters. Code is stable; Field is a schema field path, Rule a rule ID,
// File a logical Layer.Name (not an arbitrary host filesystem path). Empty locator
// fields mean unknown. Detail and Message are sanitized explanatory text, never
// raw payloads, secret values, dependency errors or stack traces. Consumers must
// not parse Message to invent locators. Compile/New/Reload errors use *Fault with
// Diagnostics when available; editor validation uses the same type directly.
type Diagnostic struct{ Code, Field, Rule, File, Detail, Message string }

// Error implements error for control-plane and dependency failure reporting.
// Success paths must still return a literal nil error, never a typed-nil *Fault.
func (f *Fault) Error() string {
	if f == nil {
		return ""
	}
	return f.Code
}

// Fault codes. They are stable identifiers; Reason may add a safe detail.
const (
	CodeInvalidPolicy      = "invalid_policy"       // Compile/New/Reload: rules or settings rejected
	CodeInvalidOptions     = "invalid_options"      // New: options or dependencies cannot serve the policy
	CodeUnavailable        = "engine_unavailable"   // zero, nil or closed engine
	CodeInvalidInput       = "invalid_input"        // malformed call arguments or payload
	CodeInvalidState       = "invalid_state"        // lifecycle order violated or operation repeated
	CodeInvalidFraming     = "invalid_framing"      // FramingInvalid or unknown framing
	CodeFormatMismatch     = "format_mismatch"      // declared format differs from Begin
	CodeOperationMismatch  = "operation_mismatch"   // declared operation differs from Begin
	CodeDigestMismatch     = "digest_mismatch"      // Verify: payload is not the Mask output
	CodeBackendMismatch    = "backend_mismatch"     // terminal: another backend was bound
	CodeBackendRequired    = "backend_required"     // parent history needs a bound backend
	CodeAttemptMismatch    = "attempt_mismatch"     // another attempt ID was bound
	CodeKeyUnavailable     = "key_unavailable"      // key provider failed or returned bad material
	CodeBodyLimit          = "body_limit"           // body larger than MaxBodyBytes
	CodeWorkBudget         = "work_budget_exceeded" // a measured work counter ran out
	CodeUnsupported        = "unsupported_input"    // the walker refuses an item it cannot cover
	CodeUnsupportedStream  = "unsupported_stream"   // streamed response cannot be restored safely
	CodeProviderCredential = "provider_credential"  // the request carries a provider credential under ProviderCredentialsBlock
	CodeMissingParent      = "missing_parent"       // parent response unknown, expired or continuity disabled
	CodeHistory            = "history_unavailable"  // state store failed
	CodeObserveFailed      = "observe_failed"       // observer rules failed without best effort
	CodeAuditFailed        = "audit_failed"         // required event sink refused the event
	CodeCanceled           = "canceled"             // context canceled
	CodeDeadline           = "deadline_exceeded"    // context deadline or MaskTimeout passed
	CodeIdleTimeout        = "idle_timeout"         // no useful stream progress within StreamIdleTimeout
	CodeRestoreFailed      = "restore_failed"       // response could not be restored; passed upstream
	CodeUpstreamFailure    = "upstream_failure"     // upstream stream broke
	CodeClientCanceled     = "client_canceled"      // host reported client cancellation
)

// Stages name the operation a fault comes from.
const (
	StageCompile  = "compile"
	StageNew      = "new"
	StageReload   = "reload"
	StageStatus   = "status"
	StageClose    = "close"
	StageBegin    = "begin"
	StageBind     = "bind"
	StageMask     = "mask"
	StageVerify   = "verify"
	StageRestore  = "restore"
	StageStream   = "stream"
	StageFinish   = "finish"
	StageEvaluate = "evaluate"
)

func fault(code, stage string) *Fault { return &Fault{Code: code, Stage: stage} }

func contextFault(stage string, err error) *Fault {
	if errors.Is(err, context.DeadlineExceeded) {
		return fault(CodeDeadline, stage)
	}
	return fault(CodeCanceled, stage)
}

// coreFault maps a core failure to a safe fault, never exposing its text.
func coreFault(stage string, err error) *Fault {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return contextFault(stage, err)
	}
	var de *domain.Error
	if errors.As(err, &de) {
		switch de.Code {
		case domain.ErrorCodeWorkBudgetExceeded:
			return fault(CodeWorkBudget, stage)
		case domain.ErrorCodeInvalidInput, domain.ErrorCodeInvalidWireFormat, domain.ErrorCodeUnsupportedInput:
			return &Fault{Code: CodeUnsupported, Stage: stage, Reason: string(de.Code)}
		}
		return &Fault{Code: CodeInvalidInput, Stage: stage, Reason: string(de.Code)}
	}
	return fault(CodeInvalidInput, stage)
}
