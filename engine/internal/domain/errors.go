package domain

import "fmt"

// ErrorCode is a closed machine-readable failure vocabulary.
type ErrorCode string

const (
	ErrorCodeInvalidCategory      ErrorCode = "invalid_category"
	ErrorCodeInvalidEntityType    ErrorCode = "invalid_entity_type"
	ErrorCodeInvalidRuleAction    ErrorCode = "invalid_rule_action"
	ErrorCodeInvalidMode          ErrorCode = "invalid_mode"
	ErrorCodeInvalidNamespace     ErrorCode = "invalid_namespace"
	ErrorCodeInvalidWireFormat    ErrorCode = "invalid_wire_format"
	ErrorCodeInvalidInput         ErrorCode = "invalid_input"
	ErrorCodeUnsupportedInput     ErrorCode = "unsupported_input"
	ErrorCodeInvalidProtobuf      ErrorCode = "invalid_protobuf"
	ErrorCodeInvalidPlaceholder   ErrorCode = "invalid_placeholder"
	ErrorCodeSessionUnavailable   ErrorCode = "session_unavailable"
	ErrorCodePlaceholderCollision ErrorCode = "placeholder_collision"
	ErrorCodeRequestConflict      ErrorCode = "request_conflict"
	ErrorCodeStoreClosed          ErrorCode = "store_closed"
	ErrorCodeInvalidLease         ErrorCode = "invalid_lease"
	ErrorCodeStoreInUse           ErrorCode = "store_in_use"
	ErrorCodeSessionExpired       ErrorCode = "session_expired"
	ErrorCodeWorkBudgetExceeded   ErrorCode = "work_budget_exceeded"

	ErrorCodeInvalidLayoutGeometry  ErrorCode = "invalid_layout_geometry"
	ErrorCodeInvalidOpaqueComponent ErrorCode = "invalid_opaque_component"
)

func (c ErrorCode) Description() string {
	switch c {
	case ErrorCodeInvalidCategory:
		return "Invalid category"
	case ErrorCodeInvalidEntityType:
		return "Invalid entity type"
	case ErrorCodeInvalidRuleAction:
		return "Invalid rule action"
	case ErrorCodeInvalidMode:
		return "Invalid transformation mode"
	case ErrorCodeInvalidNamespace:
		return "Invalid placeholder namespace"
	case ErrorCodeInvalidWireFormat:
		return "Invalid wire format"
	case ErrorCodeInvalidInput:
		return "Invalid input"
	case ErrorCodeUnsupportedInput:
		return "Unsupported input"
	case ErrorCodeInvalidProtobuf:
		return "Invalid protobuf"
	case ErrorCodeInvalidPlaceholder:
		return "Invalid placeholder"
	case ErrorCodeSessionUnavailable:
		return "Session unavailable"
	case ErrorCodePlaceholderCollision:
		return "Placeholder collision"
	case ErrorCodeRequestConflict:
		return "Request conflict"
	case ErrorCodeStoreClosed:
		return "State store closed"
	case ErrorCodeInvalidLease:
		return "Invalid lease"
	case ErrorCodeStoreInUse:
		return "State store in use"
	case ErrorCodeSessionExpired:
		return "Session expired"
	case ErrorCodeWorkBudgetExceeded:
		return "Request protection work budget exceeded"
	case ErrorCodeInvalidLayoutGeometry:
		return "Invalid masking layout geometry"
	case ErrorCodeInvalidOpaqueComponent:
		return "Cannot verify an opaque masking component"
	default:
		return ""
	}
}

func (c ErrorCode) Validate() error {
	if c.Description() == "" {
		return &Error{Code: ErrorCodeInvalidInput}
	}
	return nil
}

// Error intentionally has no original value, request body, or arbitrary message.
type Error struct {
	Code ErrorCode
}

func (e *Error) Error() string {
	if description := e.Code.Description(); description != "" {
		return "pii-guard: " + description
	}
	return "pii-guard: Invalid error code"
}

// Format also protects diagnostics for an externally constructed invalid code.
func (e *Error) Format(state fmt.State, verb rune) {
	fmt.Fprint(state, e.Error())
}
