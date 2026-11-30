package guard

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"llm-guard/internal/config"
)

// Codex's realtime transcript upload and its OpenTelemetry export, registered
// for a local provider the way the built-in registry registers chatgpt.com
// and ab.chatgpt.com. JSON is masked like any document; OTLP protobuf cannot
// be read and is refused with its reason before a byte reaches the provider.
func TestCodexRecordAndOTLP(t *testing.T) {
	provider := newEchoCompletions(t)
	cfg, err := config.Read(strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	entries := "endpoints:\n" +
		"  - {id: local-record, url: '" + provider.URL + "/backend-api/record', format: json, operation: store}\n" +
		"  - {id: local-otlp-metrics, url: '" + provider.URL + "/otlp/v1/metrics', format: json, operation: store}\n"
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	a := newAddon(t, cfg, m, Services{State: memoryStore(t, nil)})
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)

	for _, tc := range []struct{ path, body string }{
		{"/backend-api/record", `{"chunk":{"text":"my mail is ` + canaryEmail + `","seq":1}}`},
		{"/otlp/v1/metrics", `{"resourceMetrics":[{"resource":{"attributes":[{"key":"user.email","value":{"stringValue":"` + canaryEmail + `"}}]}}]}`},
	} {
		before := len(provider.received())
		status, reply := postThroughProxy(t, addr, provider.URL+tc.path, []byte(tc.body))
		got := provider.received()
		if status != 200 || len(got) != before+1 || strings.Contains(got[len(got)-1], canaryEmail) {
			t.Fatalf("%s: %d %s, provider read %q", tc.path, status, reply, got[before:])
		}
	}

	// OTLP protobuf: the attribute is there in clear, and the proxy cannot read it.
	before := len(provider.received())
	pu, _ := url.Parse("http://" + addr)
	client := testClient(t, &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true})
	protobuf := append([]byte{0x0a, 0x20, 0x12}, []byte("user.email "+canaryEmail)...)
	req, _ := http.NewRequest(http.MethodPost, provider.URL+"/otlp/v1/metrics", bytes.NewReader(protobuf))
	req.Header.Set("Content-Type", "application/x-protobuf")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var reply bytes.Buffer
	reply.ReadFrom(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(reply.String(), `"reason":"unsupported_media_type"`) || len(provider.received()) != before {
		t.Fatalf("protobuf OTLP: %d %s, provider read %d", res.StatusCode, reply.String(), len(provider.received())-before)
	}
}
