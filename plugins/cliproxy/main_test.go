package main

import (
	"testing"
	"unsafe"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

func TestValidHost(t *testing.T) {
	var value byte
	p := unsafe.Pointer(&value)
	for _, tc := range []struct {
		name       string
		version    uint32
		call, free unsafe.Pointer
		want       bool
	}{
		{"valid", pluginabi.ABIVersion, p, p, true},
		{"version", pluginabi.ABIVersion + 1, p, p, false},
		{"call", pluginabi.ABIVersion, nil, p, false},
		{"free", pluginabi.ABIVersion, p, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validHost(tc.version, tc.call, tc.free); got != tc.want {
				t.Fatalf("validHost = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRequestShape(t *testing.T) {
	for _, tc := range []struct {
		name    string
		nilPtr  bool
		n       uint64
		wantLen int
		wantOK  bool
	}{
		{"nil with length", true, 16, 0, false},
		{"oversize", false, maxABIBytes + 1, 0, false},
		{"empty nil", true, 0, 0, true},
		{"empty nonnil", false, 0, 0, true},
		{"normal", false, 16, 16, true},
		{"maximum", false, maxABIBytes, maxABIBytes, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, ok := requestShape(tc.nilPtr, tc.n)
			if n != tc.wantLen || ok != tc.wantOK {
				t.Fatalf("requestShape = (%d, %v), want (%d, %v)", n, ok, tc.wantLen, tc.wantOK)
			}
		})
	}
}
