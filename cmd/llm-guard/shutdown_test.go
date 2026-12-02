package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/andreeyka/llm-guard/console/journal"
	"llm-guard/internal/config"
)

type observedListener struct {
	net.Listener
	once   sync.Once
	closed chan struct{}
}

func (l *observedListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { close(l.closed) })
	return err
}

// Exercise the complete run lifecycle, including the deferred writer/store
// closes. A bare Close in runContext loses the response or its journal record.
func TestRunContextDrainsBeforeClosingJournal(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LLM_GUARD_PROJECT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("LLM_GUARD_ADMIN_KEY", testAdminKey)
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"resp_1","status":"completed","output":[]}`)
	}))
	defer provider.Close()
	defer unblock()
	endpoints := filepath.Join(dir, "endpoints")
	must(t, os.Mkdir(endpoints, 0700))
	must(t, os.WriteFile(filepath.Join(endpoints, "local.yaml"), []byte(fmt.Sprintf("endpoints:\n  - {id: local, url: '%s/v1/responses', format: openai-responses}\n", provider.URL)), 0600))
	file := filepath.Join(dir, "config.yaml")
	source := fmt.Sprintf("listen: 127.0.0.1:0\nca_dir: %s\nadmin: {listen: '127.0.0.1:0'}\njournal: {dir: %s}\nendpoints: {extra_dir: %s}\n", filepath.Join(dir, "ca"), filepath.Join(dir, "journal"), endpoints) + ruleSetsConfig(t, dir)
	must(t, os.WriteFile(file, []byte(source), 0600))
	ready := make(chan *observedListener, 1)
	calls := 0
	listen := func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		calls++
		if calls == 2 {
			observed := &observedListener{Listener: ln, closed: make(chan struct{})}
			ready <- observed
			return observed, nil
		}
		return ln, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runContext(ctx, file, listen) }()
	var ln *observedListener
	select {
	case ln = <-ready:
	case err := <-done:
		t.Fatalf("startup: %v", err)
	}
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer transport.CloseIdleConnections()
	response := make(chan error, 1)
	go func() {
		res, err := (&http.Client{Transport: transport}).Post(provider.URL+"/v1/responses", "application/json", strings.NewReader(`{"model":"m","input":"hello"}`))
		if err == nil {
			body, e := io.ReadAll(res.Body)
			res.Body.Close()
			err = e
			if res.StatusCode != http.StatusOK || string(body) != `{"id":"resp_1","status":"completed","output":[]}` {
				err = fmt.Errorf("incomplete response: %d %s", res.StatusCode, body)
			}
		}
		response <- err
	}()
	<-started
	cancel()
	<-ln.closed
	unblock()
	responseErr := <-response
	runErr := <-done
	if responseErr != nil {
		t.Errorf("client: %v", responseErr)
	}
	if runErr != nil {
		t.Errorf("run: %v", runErr)
	}
	cfg, err := config.Read(strings.NewReader(source))
	must(t, err)
	store, err := openJournal(cfg)
	must(t, err)
	defer store.Close()
	page, err := store.Flows(context.Background(), journal.FlowQuery{Limit: 10})
	must(t, err)
	if len(page.Items) != 1 {
		t.Fatalf("journal after run returned: %d records", len(page.Items))
	}
}
