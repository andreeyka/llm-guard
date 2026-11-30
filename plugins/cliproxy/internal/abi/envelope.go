// Package abi implements the CPA plugin RPC envelope, a typed method dispatcher
// and typed host callbacks. It owns no plugin policy: every method registers
// its own fail-closed refusal, and the dispatcher guarantees that a decoding
// error, handler error or panic produces exactly that refusal.
package abi

import (
	"encoding/json"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// envelope mirrors pluginabi.Envelope with encoding/json, which the plugin
// uses for every payload so request and response bytes round-trip unchanged.
type envelope struct {
	OK     bool             `json:"ok"`
	Result json.RawMessage  `json:"result,omitempty"`
	Error  *pluginabi.Error `json:"error,omitempty"`
}

// marshalFailure is the last-resort reply when even an error cannot be encoded.
var marshalFailure = []byte(`{"ok":false,"error":{"code":"llm_guard_encode","message":"llm-guard could not encode its reply","http_status":500}}`)

// OK encodes a successful envelope. An unencodable result becomes an error
// envelope rather than a partial success.
func OK(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return Fail(pluginabi.NewError("llm_guard_encode", "llm-guard could not encode its reply", 500))
	}
	out, err := json.Marshal(envelope{OK: true, Result: raw})
	if err != nil {
		return marshalFailure
	}
	return out
}

// Fail encodes a failed envelope carrying a structured error.
func Fail(e *pluginabi.Error) []byte {
	if e == nil {
		e = pluginabi.NewError("llm_guard_internal", "llm-guard internal failure", 500)
	}
	out, err := json.Marshal(envelope{Error: e})
	if err != nil {
		return marshalFailure
	}
	return out
}

// decodeReply decodes a host envelope into out.
func decodeReply(raw []byte, out any) *pluginabi.Error {
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return pluginabi.NewError("host_envelope", "host returned an undecodable envelope", 502)
	}
	if !env.OK {
		if env.Error != nil {
			return env.Error
		}
		return pluginabi.NewError("host_failed", "host call failed", 502)
	}
	if out == nil || len(env.Result) == 0 {
		return nil
	}
	if err := json.Unmarshal(env.Result, out); err != nil {
		return pluginabi.NewError("host_result", "host returned an undecodable result", 502)
	}
	return nil
}
