// Minimal ABI-1/schema-11 smoke plugin, matching CPA v8.1.8 dbe641f.
// It only exposes a synthetic store probe; this is not the production plugin.
package main

/*
#include <stdint.h>
#include <stdlib.h>
typedef struct { void* ptr; size_t len; } cliproxy_buffer;
typedef int (*host_call_fn)(void*,const char*,const uint8_t*,size_t,cliproxy_buffer*);
typedef void (*host_free_fn)(void*,size_t);
typedef struct { uint32_t abi_version; void* host_ctx; host_call_fn call; host_free_fn free_buffer; } cliproxy_host_api;
typedef int (*plugin_call_fn)(char*,uint8_t*,size_t,cliproxy_buffer*);
typedef void (*plugin_free_fn)(void*,size_t);
typedef void (*plugin_shutdown_fn)(void);
typedef struct { uint32_t abi_version; plugin_call_fn call; plugin_free_fn free_buffer; plugin_shutdown_fn shutdown; } cliproxy_plugin_api;
extern int cliproxyPluginCall(char*,uint8_t*,size_t,cliproxy_buffer*);
extern void cliproxyPluginFree(void*,size_t);
extern void cliproxyPluginShutdown(void);
*/
import "C"

import (
	"encoding/json"
	"unsafe"
)

var probeName = "s10-state-a"

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) (ret C.int) {
	defer func() {
		if recover() != nil {
			ret = 1
		}
	}()
	if host == nil || host.abi_version != 1 || plugin == nil {
		return 1
	}
	plugin.abi_version = 1
	plugin.call = C.plugin_call_fn(C.cliproxyPluginCall)
	plugin.free_buffer = C.plugin_free_fn(C.cliproxyPluginFree)
	plugin.shutdown = C.plugin_shutdown_fn(C.cliproxyPluginShutdown)
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) (ret C.int) {
	defer func() {
		if recover() != nil {
			ret = 1
		}
	}()
	if response == nil || method == nil {
		return 1
	}
	response.ptr = nil
	response.len = 0
	var result any
	switch C.GoString(method) {
	case "plugin.register", "plugin.reconfigure":
		if StateStoreABIProbe() != 1 {
			return 1
		}
		result = map[string]any{"schema_version": 11, "metadata": map[string]any{"Name": probeName, "Version": "2.0.0", "Author": "S10 smoke", "GitHubRepository": "https://github.com/andreeyka/llm-guard"}, "capabilities": map[string]bool{"management_api": true}}
	case "management.register":
		result = map[string]any{"resources": []map[string]string{{"Path": "/status", "Menu": "S10 smoke"}}}
	case "management.handle":
		if StateStoreABIProbe() != 1 {
			return 1
		}
		result = map[string]any{"StatusCode": 200, "Headers": map[string][]string{"Content-Type": {"text/plain"}}, "Body": []byte("S10 SQLite Publish/Load PASS")}
	default:
		result = map[string]any{}
	}
	body, err := json.Marshal(map[string]any{"ok": true, "result": result})
	if err != nil {
		return 1
	}
	response.ptr = C.CBytes(body)
	response.len = C.size_t(len(body))
	return 0
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, _ C.size_t) { C.free(ptr) }

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {}
