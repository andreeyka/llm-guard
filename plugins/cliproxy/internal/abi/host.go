package abi

import (
	"encoding/json"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// Transport performs one raw host callback (host_api.call). The cgo
// trampoline implements it in production; tests use an in-memory host.
type Transport interface {
	Call(method string, request []byte) ([]byte, error)
}

// HostCall encodes req, performs a host callback and decodes the result into Resp.
// Transport failures and failed envelopes are returned as structured errors.
func HostCall[Resp any](t Transport, method string, req any) (Resp, *pluginabi.Error) {
	var zero Resp
	if t == nil {
		return zero, pluginabi.NewError("host_unavailable", "host callbacks are not initialized", 503)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return zero, pluginabi.NewError("llm_guard_encode", "llm-guard could not encode a host request", 500)
	}
	out, err := t.Call(method, raw)
	if err != nil && len(out) == 0 {
		return zero, pluginabi.NewError("host_call", "host call "+method+" failed", 502)
	}
	var resp Resp
	if perr := decodeReply(out, &resp); perr != nil {
		return zero, perr
	}
	if err != nil {
		return zero, pluginabi.NewError("host_call", "host call "+method+" failed with non-zero status", 502)
	}
	return resp, nil
}
