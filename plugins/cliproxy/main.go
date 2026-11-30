// Command cliproxy is the llm-guard plugin for CLIProxyAPI (CPA) v8.1.8,
// built as a c-shared library:
//
//	go build -buildmode=c-shared -o llm-guard.so .
//
// This file is only the native C ABI (init, call, free_buffer, shutdown) and
// the host callback trampoline; the plugin lives in internal/guard.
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

static void llmguard_set_host(cliproxy_host_api* h) {
	if (h) { g_host = *h; g_host_set = 1; }
}
static int llmguard_host_call(char* m, uint8_t* d, size_t n, cliproxy_buffer* out) {
	if (!g_host_set || !g_host.call) return -1;
	return ((cliproxy_host_call_fn)g_host.call)(g_host.host_ctx, m, d, n, out);
}
static void llmguard_host_free(void* p, size_t n) {
	if (g_host_set && g_host.free_buffer && p) ((cliproxy_host_free_fn)g_host.free_buffer)(p, n);
}

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);
*/
import "C"

import (
	"errors"
	"math"
	"unsafe"

	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/guard"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/history"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/journal"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

func main() {}

var plugin = newPlugin()

// newPlugin wires the production plugin: the durable history store is
// selectable as history.store: sqlite, the console journal as
// journal.store: console.
func newPlugin() *guard.Plugin {
	_ = history.Register()
	_ = journal.Register()
	return guard.New(guard.Options{Annotate: journal.Annotate})
}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, api *C.cliproxy_plugin_api) (rc C.int) {
	defer func() {
		if recover() != nil {
			rc = 1
		}
	}()
	if api == nil {
		return 1
	}
	C.llmguard_set_host(host)
	plugin.SetHost(cTransport{})
	api.abi_version = C.uint32_t(pluginabi.ABIVersion)
	api.call = C.cliproxy_plugin_call_fn(C.cliproxyPluginCall)
	api.free_buffer = C.cliproxy_plugin_free_fn(C.cliproxyPluginFree)
	api.shutdown = C.cliproxy_plugin_shutdown_fn(C.cliproxyPluginShutdown)
	return 0
}

// cliproxyPluginCall always answers with an envelope and rc=0: refusals are
// encoded by the dispatcher, and a panic here never reaches the host process
// (a plugin panic otherwise kills CPA, 03 F1). The outermost barrier answers
// with the method's precomputed refusal, so a request hook still terminates.
//
//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) (rc C.int) {
	if response == nil || method == nil {
		return 1
	}
	response.ptr, response.len = nil, 0
	name := C.GoString(method)
	defer func() {
		if recover() != nil {
			response.ptr, response.len = nil, 0
			write(response, plugin.LastResort(name))
			rc = 0
		}
	}()
	var req []byte
	if request != nil && requestLen > 0 {
		if uint64(requestLen) > maxABIBytes {
			write(response, plugin.LastResort(name))
			return 0
		}
		req = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}
	write(response, plugin.Call(name, req))
	return 0
}

// maxABIBytes bounds buffers copied across the C ABI: C.GoBytes takes a C int.
const maxABIBytes = math.MaxInt32

func write(response *C.cliproxy_buffer, raw []byte) {
	if len(raw) == 0 {
		return
	}
	response.ptr = C.CBytes(raw)
	response.len = C.size_t(len(raw))
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {
	defer func() { _ = recover() }()
	plugin.Shutdown()
}

// cTransport calls host_api.call through the C trampoline.
type cTransport struct{}

var errHostCall = errors.New("host call failed")

func (cTransport) Call(method string, request []byte) ([]byte, error) {
	if uint64(len(request)) > maxABIBytes {
		return nil, errHostCall
	}
	cm := C.CString(method)
	defer C.free(unsafe.Pointer(cm))
	var cd unsafe.Pointer
	if len(request) > 0 {
		cd = C.CBytes(request)
		defer C.free(cd)
	}
	var buf C.cliproxy_buffer
	rc := C.llmguard_host_call(cm, (*C.uint8_t)(cd), C.size_t(len(request)), &buf)
	if buf.ptr != nil {
		// Free the host buffer even if copying it fails.
		defer C.llmguard_host_free(buf.ptr, buf.len)
	}
	var out []byte
	if buf.ptr != nil && buf.len > 0 {
		if uint64(buf.len) > maxABIBytes {
			return nil, errHostCall
		}
		out = C.GoBytes(buf.ptr, C.int(buf.len))
	}
	if rc != 0 {
		return out, errHostCall
	}
	return out, nil
}
