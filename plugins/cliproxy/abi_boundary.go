package main

import (
	"math"
	"unsafe"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// maxABIBytes bounds buffers copied across the C ABI: C.GoBytes takes a C int.
const maxABIBytes = math.MaxInt32

func validHost(abiVersion uint32, call, free unsafe.Pointer) bool {
	return abiVersion == pluginabi.ABIVersion && call != nil && free != nil
}

// requestShape rejects a nil pointer with a length or an oversize length.
func requestShape(ptrNil bool, n uint64) (copyLen int, ok bool) {
	if n > maxABIBytes || (ptrNil && n > 0) {
		return 0, false
	}
	return int(n), true
}
