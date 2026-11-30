// Command observer is a second CPA plugin for the llm-guard stand
// (scripts/e2e.sh), built as observer.so. It plays a foreign, trusted
// plugin next to llm-guard (03 E5(е), 07 §1в, 09 G1/G2):
//
//	route: ""|provider|self|executor:<id>   model router decision
//	executor: true                          pass-through executor (nested host call)
//	mutate_after: space|secret              rewrites the body in intercept_after
//
// It is test tooling: no masking, no persistence.
package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct { void* ptr; size_t len; } cliproxy_buffer;
typedef struct { uint32_t abi_version; void* host_ctx; void* call; void* free_buffer; } cliproxy_host_api;
typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);
typedef struct { uint32_t abi_version; cliproxy_plugin_call_fn call; cliproxy_plugin_free_fn free_buffer; cliproxy_plugin_shutdown_fn shutdown; } cliproxy_plugin_api;
typedef int (*cliproxy_host_call_fn)(void*, char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

static cliproxy_host_api g_host;
static int g_host_set;
static void obs_set_host(cliproxy_host_api* h) { if (h) { g_host = *h; g_host_set = 1; } }
static int obs_host_call(char* m, uint8_t* d, size_t n, cliproxy_buffer* out) {
	if (!g_host_set || !g_host.call) return -1;
	return ((cliproxy_host_call_fn)g_host.call)(g_host.host_ctx, m, d, n, out);
}
static void obs_host_free(void* p, size_t n) {
	if (g_host_set && g_host.free_buffer && p) ((cliproxy_host_free_fn)g_host.free_buffer)(p, n);
}
extern int observerCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void observerFree(void*, size_t);
extern void observerShutdown(void);
*/
import "C"

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"unsafe"

	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/abi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	"gopkg.in/yaml.v3"
)

func main() {}

type config struct {
	ID          string `yaml:"id"`
	Route       string `yaml:"route"`
	Executor    bool   `yaml:"executor"`
	MutateAfter string `yaml:"mutate_after"`
	Secret      string `yaml:"secret"`
}

var (
	mu       sync.RWMutex
	cfg      config
	dispatch = build()
)

func current() config {
	mu.RLock()
	defer mu.RUnlock()
	return cfg
}

type lifecycle struct {
	ConfigYAML    []byte `json:"config_yaml"`
	SchemaVersion uint32 `json:"schema_version"`
}

type execReq struct {
	pluginapi.ExecutorRequest
	StreamID       string `json:"stream_id,omitempty"`
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type hostModelReq struct {
	pluginapi.HostModelExecutionRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type streamUpdate struct {
	StreamID string `json:"stream_id"`
	Payload  []byte `json:"payload,omitempty"`
	Error    string `json:"error,omitempty"`
}

type interceptReq struct {
	pluginapi.RequestInterceptRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

var sdkFormats = []string{"openai", "openai-response", "claude", "gemini"}

func build() *abi.Dispatcher {
	d := abi.NewDispatcher()
	register := func(_ context.Context, r lifecycle) (map[string]any, *pluginabi.Error) {
		var c config
		_ = yaml.Unmarshal(r.ConfigYAML, &c)
		if c.ID == "" {
			c.ID = "observer"
		}
		mu.Lock()
		cfg = c
		mu.Unlock()
		caps := map[string]any{
			"request_interceptor":                  true,
			"request_interceptor_omit_body_before": true,
			"model_router":                         c.Route != "",
		}
		if c.Executor {
			caps["executor"] = true
			caps["executor_model_scope"] = "static"
			caps["executor_input_formats"] = sdkFormats
			caps["executor_output_formats"] = sdkFormats
		}
		return map[string]any{
			"schema_version": min(r.SchemaVersion, pluginabi.SchemaVersion),
			"metadata":       pluginapi.Metadata{Name: c.ID, Version: "0.0.1-stand", Author: "llm-guard stand", GitHubRepository: "https://github.com/andreeyka/llm-guard"},
			"capabilities":   caps,
		}, nil
	}
	abi.Handle(d, pluginabi.MethodPluginRegister, nil, register)
	abi.Handle(d, pluginabi.MethodPluginReconfigure, nil, register)
	abi.Handle(d, pluginabi.MethodModelRoute, nil, func(context.Context, struct{}) (pluginapi.ModelRouteResponse, *pluginabi.Error) {
		c := current()
		switch {
		case c.Route == "provider":
			return pluginapi.ModelRouteResponse{Handled: true, TargetKind: pluginapi.ModelRouteTargetProvider, Target: "openai-compatibility"}, nil
		case c.Route == "self":
			return pluginapi.ModelRouteResponse{Handled: true, TargetKind: pluginapi.ModelRouteTargetSelf}, nil
		case strings.HasPrefix(c.Route, "executor:"):
			return pluginapi.ModelRouteResponse{Handled: true, TargetKind: pluginapi.ModelRouteTargetExecutor, Target: strings.TrimPrefix(c.Route, "executor:")}, nil
		}
		return pluginapi.ModelRouteResponse{}, nil
	})
	abi.Handle(d, pluginabi.MethodRequestInterceptBefore, nil, func(context.Context, interceptReq) (pluginapi.RequestInterceptResponse, *pluginabi.Error) {
		return pluginapi.RequestInterceptResponse{}, nil
	})
	abi.Handle(d, pluginabi.MethodRequestInterceptAfter, nil, func(_ context.Context, r interceptReq) (pluginapi.RequestInterceptResponse, *pluginabi.Error) {
		c := current()
		switch c.MutateAfter {
		case "space":
			return pluginapi.RequestInterceptResponse{Body: append(append([]byte(nil), r.Body...), ' ')}, nil
		case "secret":
			// Re-inserts a secret after llm-guard masked the body (review V5).
			return pluginapi.RequestInterceptResponse{Body: []byte(strings.Replace(string(r.Body), "please", "please "+c.Secret, 1))}, nil
		}
		return pluginapi.RequestInterceptResponse{}, nil
	})
	abi.Handle(d, pluginabi.MethodExecutorIdentifier, nil, func(context.Context, struct{}) (map[string]string, *pluginabi.Error) {
		return map[string]string{"identifier": current().ID}, nil
	})
	abi.Handle(d, pluginabi.MethodExecutorExecute, nil, func(_ context.Context, r execReq) (map[string]any, *pluginabi.Error) {
		reply, err := abi.HostCall[pluginapi.HostModelExecutionResponse](transport{}, pluginabi.MethodHostModelExecute, nested(r, false))
		if err != nil {
			return nil, err
		}
		return map[string]any{"payload": reply.Body, "headers": http.Header{"Content-Type": {reply.Headers.Get("Content-Type")}}}, nil
	})
	abi.Handle(d, pluginabi.MethodExecutorExecuteStream, nil, func(_ context.Context, r execReq) (map[string]any, *pluginabi.Error) {
		up, err := abi.HostCall[pluginapi.HostModelStreamResponse](transport{}, pluginabi.MethodHostModelExecuteStream, nested(r, true))
		if err != nil {
			return nil, err
		}
		go pump(up.StreamID, r.StreamID)
		ct := up.Headers.Get("Content-Type")
		if ct == "" {
			ct = "text/event-stream"
		}
		return map[string]any{"headers": http.Header{"Content-Type": {ct}}}, nil
	})
	abi.Handle(d, pluginabi.MethodExecutorCountTokens, nil, func(context.Context, execReq) (struct{}, *pluginabi.Error) {
		return struct{}{}, pluginabi.NewError(pluginabi.ErrorCodeNotImplemented, "observer does not count tokens", 501)
	})
	return d
}

func nested(r execReq, stream bool) hostModelReq {
	path, _ := r.Metadata["request_path"].(string)
	scope, _ := r.Metadata[pluginapi.CallerScopeMetadataKey].(string)
	return hostModelReq{HostCallbackID: r.HostCallbackID, HostModelExecutionRequest: pluginapi.HostModelExecutionRequest{
		EntryProtocol: r.Format, ExitProtocol: r.Format, Model: r.Model, Stream: stream, Body: r.Payload,
		Headers: r.Headers, Query: r.Query, Alt: r.Alt, Path: path, CallerScope: scope,
	}}
}

func pump(upID, outID string) {
	defer func() { _ = recover() }()
	defer abi.HostCall[struct{}](transport{}, pluginabi.MethodHostModelStreamClose, pluginapi.HostModelStreamCloseRequest{StreamID: upID})
	for {
		c, err := abi.HostCall[pluginapi.HostModelStreamReadResponse](transport{}, pluginabi.MethodHostModelStreamRead, pluginapi.HostModelStreamReadRequest{StreamID: upID})
		if err != nil {
			abi.HostCall[struct{}](transport{}, pluginabi.MethodHostStreamClose, streamUpdate{StreamID: outID, Error: err.Message})
			return
		}
		if len(c.Payload) > 0 {
			if _, err := abi.HostCall[struct{}](transport{}, pluginabi.MethodHostStreamEmit, streamUpdate{StreamID: outID, Payload: c.Payload}); err != nil {
				return
			}
		}
		if c.Done || c.Error != "" {
			abi.HostCall[struct{}](transport{}, pluginabi.MethodHostStreamClose, streamUpdate{StreamID: outID, Error: c.Error})
			return
		}
	}
}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, api *C.cliproxy_plugin_api) C.int {
	if api == nil {
		return 1
	}
	C.obs_set_host(host)
	api.abi_version = C.uint32_t(pluginabi.ABIVersion)
	api.call = C.cliproxy_plugin_call_fn(C.observerCall)
	api.free_buffer = C.cliproxy_plugin_free_fn(C.observerFree)
	api.shutdown = C.cliproxy_plugin_shutdown_fn(C.observerShutdown)
	return 0
}

//export observerCall
func observerCall(method *C.char, request *C.uint8_t, n C.size_t, response *C.cliproxy_buffer) C.int {
	defer func() { _ = recover() }()
	var req []byte
	if request != nil && n > 0 {
		req = C.GoBytes(unsafe.Pointer(request), C.int(n))
	}
	out := dispatch.Call(context.Background(), C.GoString(method), req)
	response.ptr, response.len = C.CBytes(out), C.size_t(len(out))
	return 0
}

//export observerFree
func observerFree(p unsafe.Pointer, _ C.size_t) {
	if p != nil {
		C.free(p)
	}
}

//export observerShutdown
func observerShutdown() {}

type transport struct{}

func (transport) Call(method string, req []byte) ([]byte, error) {
	cm := C.CString(method)
	defer C.free(unsafe.Pointer(cm))
	var cd unsafe.Pointer
	if len(req) > 0 {
		cd = C.CBytes(req)
		defer C.free(cd)
	}
	var buf C.cliproxy_buffer
	rc := C.obs_host_call(cm, (*C.uint8_t)(cd), C.size_t(len(req)), &buf)
	var out []byte
	if buf.ptr != nil {
		defer C.obs_host_free(buf.ptr, buf.len)
		out = C.GoBytes(buf.ptr, C.int(buf.len))
	}
	if rc != 0 {
		return out, errors.New("host call failed")
	}
	return out, nil
}
