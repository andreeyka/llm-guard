package abi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

type echoReq struct{ Text string }
type echoResp struct{ Echo string }

func decode(t *testing.T, raw []byte) envelope {
	t.Helper()
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("reply is not an envelope: %v: %s", err, raw)
	}
	return env
}

func newTestDispatcher(refused *[]Cause) *Dispatcher {
	d := NewDispatcher()
	refuse := func(c Cause) []byte {
		*refused = append(*refused, c)
		return OK(map[string]bool{"terminate": true})
	}
	Handle(d, "echo", refuse, func(_ context.Context, r echoReq) (echoResp, *pluginabi.Error) {
		switch r.Text {
		case "panic":
			panic("boom sk-SECRET")
		case "fail":
			return echoResp{}, pluginabi.NewError("nope", "refused", 403)
		}
		return echoResp{Echo: r.Text}, nil
	})
	Handle(d, "exec", nil, func(_ context.Context, r echoReq) (echoResp, *pluginabi.Error) {
		return echoResp{}, pluginabi.NewError("x", "executor refused", 500)
	})
	*refused = nil // registration renders each refusal once as the last resort
	return d
}

func TestDispatcherTypedSuccess(t *testing.T) {
	var refused []Cause
	d := newTestDispatcher(&refused)
	env := decode(t, d.Call(context.Background(), "echo", []byte(`{"Text":"hi"}`)))
	var r echoResp
	if !env.OK || json.Unmarshal(env.Result, &r) != nil || r.Echo != "hi" || len(refused) != 0 {
		t.Fatalf("env=%+v r=%+v refused=%v", env, r, refused)
	}
}

func TestDispatcherRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		panic      bool
	}{
		{"decode", `{not json`, false},
		{"handler error", `{"Text":"fail"}`, false},
		{"panic", `{"Text":"panic"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var refused []Cause
			d := newTestDispatcher(&refused)
			raw := d.Call(context.Background(), "echo", []byte(tc.body))
			env := decode(t, raw)
			if !env.OK || len(refused) != 1 || refused[0].Panic != tc.panic || refused[0].Err == nil {
				t.Fatalf("env=%+v refused=%+v", env, refused)
			}
			if strings.Contains(string(raw), "SECRET") || strings.Contains(refused[0].Err.Message, "SECRET") {
				t.Fatalf("panic value leaked: %s", raw)
			}
			if tc.panic && d.Panics() != 1 {
				t.Fatalf("panics=%d", d.Panics())
			}
		})
	}
}

func TestDispatcherDefaultRefusalIsErrorEnvelope(t *testing.T) {
	var refused []Cause
	d := newTestDispatcher(&refused)
	env := decode(t, d.Call(context.Background(), "exec", nil))
	if env.OK || env.Error == nil || env.Error.HTTPStatus != 500 {
		t.Fatalf("env=%+v", env)
	}
}

func TestDispatcherUnknownMethod(t *testing.T) {
	d := NewDispatcher()
	env := decode(t, d.Call(context.Background(), "plugin.quiesce", nil))
	if env.OK || env.Error.Code != "unknown_method" {
		t.Fatalf("env=%+v", env)
	}
}

func TestDispatcherRefusalPanicDegradesToError(t *testing.T) {
	d := NewDispatcher()
	Handle(d, "m", func(Cause) []byte { panic("refusal broken") }, func(context.Context, struct{}) (struct{}, *pluginabi.Error) {
		panic("handler broken")
	})
	env := decode(t, d.Call(context.Background(), "m", nil))
	if env.OK || env.Error == nil {
		t.Fatalf("env=%+v", env)
	}
}

func TestDuplicateMethodPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate registration accepted")
		}
	}()
	d := NewDispatcher()
	fn := func(context.Context, struct{}) (struct{}, *pluginabi.Error) { return struct{}{}, nil }
	Handle(d, "m", nil, fn)
	Handle(d, "m", nil, fn)
}

type transportFunc func(string, []byte) ([]byte, error)

func TestHostCallNonZeroStatusWithOKEnvelopeFails(t *testing.T) {
	for _, tc := range []struct {
		name, raw, code string
		status          int
	}{
		{"success envelope", `{"ok":true,"result":{}}`, "host_call", 502},
		{"error envelope", `{"ok":false,"error":{"code":"upstream","http_status":429}}`, "upstream", 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := transportFunc(func(string, []byte) ([]byte, error) { return []byte(tc.raw), errors.New("rc=1") })
			_, err := HostCall[struct{}](transport, "m", nil)
			if err == nil || err.Code != tc.code || err.HTTPStatus != tc.status {
				t.Fatalf("error = %v, want %s/%d", err, tc.code, tc.status)
			}
		})
	}
}

func (f transportFunc) Call(m string, b []byte) ([]byte, error) { return f(m, b) }

func TestHostCall(t *testing.T) {
	if _, err := HostCall[echoResp](nil, "m", nil); err == nil || err.HTTPStatus != 503 {
		t.Fatalf("nil transport: %v", err)
	}
	failing := transportFunc(func(string, []byte) ([]byte, error) { return nil, errors.New("rc=1") })
	if _, err := HostCall[echoResp](failing, "m", nil); err == nil {
		t.Fatal("transport failure accepted")
	}
	errEnv := transportFunc(func(string, []byte) ([]byte, error) {
		return Fail(pluginabi.NewError("upstream", "bad", 429)), errors.New("rc=1")
	})
	if _, err := HostCall[echoResp](errEnv, "m", nil); err == nil || err.HTTPStatus != 429 {
		t.Fatalf("error envelope: %v", err)
	}
	ok := transportFunc(func(m string, b []byte) ([]byte, error) {
		var r echoReq
		_ = json.Unmarshal(b, &r)
		return OK(echoResp{Echo: m + ":" + r.Text}), nil
	})
	r, err := HostCall[echoResp](ok, "m", echoReq{Text: "x"})
	if err != nil || r.Echo != "m:x" {
		t.Fatalf("r=%+v err=%v", r, err)
	}
	garbage := transportFunc(func(string, []byte) ([]byte, error) { return []byte("{"), nil })
	if _, err := HostCall[echoResp](garbage, "m", nil); err == nil {
		t.Fatal("garbage accepted")
	}
}
