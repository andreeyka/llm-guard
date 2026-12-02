package guard

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestCodings(t *testing.T) {
	for _, tc := range []struct {
		fields []string
		want   []string
		bad    bool
	}{
		{nil, nil, false},
		{[]string{"GZIP"}, []string{"gzip"}, false},
		{[]string{"x-gzip"}, []string{"gzip"}, false},
		{[]string{"Identity"}, nil, false},
		{[]string{"identity, GZIP"}, []string{"gzip"}, false},
		{[]string{"identity", "br"}, []string{"br"}, false},
		{[]string{" , gzip, , BR, "}, []string{"gzip", "br"}, false},
		{[]string{"gzip, br, deflate"}, []string{"gzip", "br", "deflate"}, false},
		{[]string{"gzip, br, gzip, br"}, nil, true},
		{[]string{"compress"}, nil, true},
	} {
		h := http.Header{"Content-Encoding": tc.fields}
		got, err := codings(h)
		if (err != nil) != tc.bad || !slices.Equal(got, tc.want) {
			t.Errorf("%q: %v, %v", tc.fields, got, err)
		}
		if err == nil {
			setCodings(h, got)
			again, err := codings(h)
			if err != nil || !slices.Equal(again, got) || len(h.Values("Content-Encoding")) > 1 {
				t.Errorf("normalized header: %v", h)
			}
		}
	}
}

func TestDecodeEncodeStack(t *testing.T) {
	body := bytes.Repeat([]byte("hello world "), 100)
	for _, cs := range [][]string{nil, {"gzip", "br"}, {"deflate"}, {"zstd", "gzip", "br"}} {
		wire, err := encode(body, cs)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decode(wire, cs, int64(len(body)))
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("%v: body=%q err=%v", cs, got, err)
		}
		if _, err := decode(wire, cs, int64(len(body)-1)); !errors.Is(err, errBodyLimit) {
			t.Fatalf("%v limit: %v", cs, err)
		}
	}
	got, err := decode(rawDeflate(t, body), []string{"deflate"}, int64(len(body)))
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("raw deflate: %q %v", got, err)
	}
	// The decoded result fits, but an intermediate coding exceeds the limit.
	var inner bytes.Buffer
	w := gzip.NewWriter(&inner)
	w.Name = strings.Repeat("a", 1000)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	wire, err := encode(inner.Bytes(), []string{"br"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decode(wire, []string{"gzip", "br"}, int64(len(wire))); !errors.Is(err, errBodyLimit) {
		t.Fatalf("intermediate limit: wire=%d err=%v", len(wire), err)
	}
}

func rawDeflate(t *testing.T, body []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestRequestUppercaseGzipMasked(t *testing.T) {
	for _, header := range []string{"GZIP", "x-gzip", "identity, GZIP"} {
		t.Run(header, func(t *testing.T) {
			a, _ := fixtureAddon(t)
			wire, err := encode([]byte(`{"input":"ada@lab.test"}`), []string{"gzip"})
			if err != nil {
				t.Fatal(err)
			}
			f := flowFor("/v1/responses", string(wire))
			f.Request.Header.Set("Content-Encoding", header)
			a.Requestheaders(f)
			a.Request(f)
			if f.Response != nil {
				t.Fatalf("request refused: %s", f.Response.Body)
			}
			body, err := decode(f.Request.Body, []string{"gzip"}, 1<<20)
			if err != nil || bytes.Contains(body, []byte("ada@lab.test")) || !bytes.Contains(body, []byte("[dlp:")) {
				t.Fatalf("body=%q err=%v", body, err)
			}
			if got := f.Request.Header.Get("Content-Encoding"); got != "gzip" {
				t.Fatalf("coding=%q", got)
			}
		})
	}
}

func TestBufferedCodingStack(t *testing.T) {
	a, _ := fixtureAddon(t)
	cs := []string{"gzip", "br"}
	wire, err := encode([]byte(`{"input":"ada@lab.test"}`), cs)
	if err != nil {
		t.Fatal(err)
	}
	f := flowFor("/v1/responses", string(wire))
	f.Request.Header["Content-Encoding"] = []string{"Identity, X-GZIP", "BR"}
	a.Requestheaders(f)
	a.Request(f)
	if f.Response != nil {
		t.Fatalf("refused: %s", f.Response.Body)
	}
	body, err := decode(f.Request.Body, cs, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	token := markerIn(t, string(body), "domain")
	if bytes.Contains(body, []byte("ada@lab.test")) {
		t.Fatal("request not masked")
	}
	wire, err = encode([]byte(`{"id":"A","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"`+token+`"}]}]}`), cs)
	if err != nil {
		t.Fatal(err)
	}
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"GZIP", "BR"}}, Body: wire}
	a.Response(f)
	body, err = decode(f.Response.Body, cs, 1<<20)
	if err != nil || !bytes.Contains(body, []byte("lab.test")) || bytes.Contains(body, []byte(token)) {
		t.Fatalf("response=%q err=%v", body, err)
	}
	for _, h := range []http.Header{f.Request.Header, f.Response.Header} {
		if !slices.Equal(h.Values("Content-Encoding"), []string{"gzip, br"}) {
			t.Fatalf("header=%v", h)
		}
	}
	a.FlowFinished(f, int64(len(f.Response.Body)), true)
}
