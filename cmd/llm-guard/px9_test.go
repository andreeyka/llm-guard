package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/access"
	"llm-guard/internal/config"
)

func TestDistinctSecrets(t *testing.T) {
	names := []string{"LLM_GUARD_PROJECT_KEY", "LLM_GUARD_PROXY_KEY", "LLM_GUARD_ADMIN_KEY", "LLM_GUARD_HISTORY_KEY", "LLM_GUARD_HISTORY_INDEX_KEY", "LLM_GUARD_HISTORY_KEY_PREVIOUS"}
	for i := range names {
		for j := i + 1; j < len(names); j++ {
			t.Run(names[i]+"/"+names[j], func(t *testing.T) {
				all := make([]secret, len(names))
				for k, name := range names {
					raw, _ := config.SecretKey(name, encodedKey(byte(k+1)))
					all[k] = secret{name, access.KeyFromBytes(raw)}
				}
				if err := distinctSecrets(all); err != nil {
					t.Fatal(err)
				}
				raw, _ := config.SecretKey(names[i], encodedKey(byte(i+1)))
				encoded := hex.EncodeToString(raw)
				key, err := access.ParseKey(names[j], encoded)
				if err != nil {
					t.Fatal(err)
				}
				all[j].key = key
				err = distinctSecrets(all)
				if err == nil || !strings.Contains(err.Error(), names[i]) || !strings.Contains(err.Error(), names[j]) || strings.Contains(err.Error(), encoded) || strings.Contains(err.Error(), encodedKey(byte(i+1))) {
					t.Fatalf("collision: %v", err)
				}
			})
		}
	}
	// An absent project key does not reserve the all-zero value.
	cfg := config.Config{}
	if _, err := loadProcessSecrets(cfg, nil, env(map[string]string{"LLM_GUARD_ADMIN_KEY": strings.Repeat("00", 32)})); err != nil {
		t.Fatal(err)
	}
}

func TestProcessSecretPairs(t *testing.T) {
	names := []string{"LLM_GUARD_PROJECT_KEY", "LLM_GUARD_PROXY_KEY", "LLM_GUARD_ADMIN_KEY", "LLM_GUARD_HISTORY_KEY", "LLM_GUARD_HISTORY_INDEX_KEY", "LLM_GUARD_HISTORY_KEY_PREVIOUS"}
	encode := func(name string, b byte) string {
		value := encodedKey(b)
		if name == "LLM_GUARD_PROXY_KEY" || name == "LLM_GUARD_ADMIN_KEY" {
			raw, _ := config.SecretKey(name, value)
			return hex.EncodeToString(raw)
		}
		return value
	}
	cfg := config.Config{TLS: &config.TLSConfig{}, State: config.StateConfig{Store: config.StoreSQLite}}
	for i := range names {
		for j := i + 1; j < len(names); j++ {
			t.Run(names[i]+"/"+names[j], func(t *testing.T) {
				vars := map[string]string{}
				for k, name := range names {
					vars[name] = encode(name, byte(k+1))
				}
				project, _ := config.SecretKey(names[0], vars[names[0]])
				if _, err := loadProcessSecrets(cfg, project, env(vars)); err != nil {
					t.Fatal(err)
				}
				vars[names[j]] = encode(names[j], byte(i+1))
				_, err := loadProcessSecrets(cfg, project, env(vars))
				if err == nil || !strings.Contains(err.Error(), names[i]) || !strings.Contains(err.Error(), names[j]) {
					t.Fatalf("missing registry pair: %v", err)
				}
			})
		}
	}
	vars := map[string]string{"LLM_GUARD_HISTORY_KEY": encodedKey(1), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(2), "LLM_GUARD_HISTORY_KEY_PREVIOUS": encodedKey(3) + "," + encodedKey(3)}
	cfg.TLS = nil
	if _, err := loadProcessSecrets(cfg, nil, env(vars)); err == nil {
		t.Fatal("duplicate previous key accepted")
	}
}

func TestHistoryRelativePathChecksWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	cfg, err := config.Read(strings.NewReader("state: {store: sqlite, path: history.sqlite}"))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0755, 0700} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		h, err := openTestHistory(cfg, nil, env(map[string]string{"LLM_GUARD_HISTORY_KEY": encodedKey(1), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(2)}))
		if h != nil {
			h.close()
		}
		if (err != nil) != (mode == 0755) {
			t.Fatalf("relative path in %o: %v", mode, err)
		}
	}
}

func TestConsoleKeyErrorReleasesListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	source := fmt.Sprintf("bootstrap: {group_actions: {'*': observe}}\nca_dir: %s\njournal: {dir: %s}\nadmin: {listen: %s}\n", filepath.Join(dir, "ca"), filepath.Join(dir, "journal"), addr) + ruleSetsConfig(t, dir)
	if err := os.WriteFile(file, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LLM_GUARD_ADMIN_KEY", "")
	t.Setenv("LLM_GUARD_PROJECT_KEY", "")
	if err := os.MkdirAll(filepath.Join(dir, "ca", "console.key"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "ca"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := run(file); err == nil || !strings.Contains(err.Error(), "console.key") {
		t.Fatalf("expected console key file error, got %v", err)
	}
	ln, err = net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}

type drainRecorder struct {
	proxy.BaseAddon
	writer   *journal.Writer
	finished chan struct{}
	release  chan struct{}
}

func (a *drainRecorder) FlowFinished(f *proxy.Flow, n int64, complete bool) {
	close(a.finished)
	<-a.release
	a.writer.TryRecord(journal.Record{ID: f.Id.String(), Started: time.Now(), Status: "passed"})
}

func TestRunDrainsInFlightRequest(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	writer := journal.NewWriter(store, false, false)
	defer writer.Close()
	a := &drainRecorder{writer: writer, finished: make(chan struct{}), release: make(chan struct{})}
	p, err := proxy.NewProxy(&proxy.Options{CaRootPath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	p.AddAddon(a)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- p.Serve(ln) }()
	defer p.Close()
	started, providerRelease := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-providerRelease
		io.WriteString(w, "complete response")
	}))
	defer upstream.Close()
	u, _ := url.Parse("http://" + ln.Addr().String())
	tr := &http.Transport{Proxy: http.ProxyURL(u)}
	defer tr.CloseIdleConnections()
	response := make(chan error, 1)
	go func() {
		resp, err := (&http.Client{Transport: tr}).Get(upstream.URL)
		if err == nil {
			body, e := io.ReadAll(resp.Body)
			resp.Body.Close()
			err = e
			if string(body) != "complete response" {
				err = fmt.Errorf("incomplete response: %q", body)
			}
		}
		response <- err
	}()
	<-started
	drained := make(chan struct{})
	go func() { shutdownServers(nil, p); close(drained) }()
	// Serve returns as soon as shutdown closes the listener, while FlowFinished
	// is still blocked. This makes the early-close regression deterministic.
	<-served
	close(providerRelease)
	<-a.finished
	select {
	case <-drained:
		t.Error("shutdown returned before FlowFinished")
	default:
	}
	close(a.release)
	<-drained
	if err := <-response; err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	page, err := store.Flows(context.Background(), journal.FlowQuery{Limit: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("journal records=%d: %v", len(page.Items), err)
	}
}

func TestHistoryDirOwnerOnly(t *testing.T) {
	for _, mode := range []os.FileMode{0755, 0700} {
		t.Run(mode.String(), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Read(strings.NewReader("state: {store: sqlite, path: '" + filepath.Join(dir, "h.sqlite") + "'}"))
			if err != nil {
				t.Fatal(err)
			}
			h, err := openTestHistory(cfg, nil, env(map[string]string{"LLM_GUARD_HISTORY_KEY": encodedKey(2), "LLM_GUARD_HISTORY_INDEX_KEY": encodedKey(3)}))
			if h != nil {
				h.close()
			}
			if (err != nil) != (mode == 0755) {
				t.Fatalf("mode %o: %v", mode, err)
			}
		})
	}
}

func TestCADownloadHeaders(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, []byte("certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	withCADownload(http.NotFoundHandler(), file).ServeHTTP(w, httptest.NewRequest("GET", "https://localhost/ca.pem", nil))
	for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "Strict-Transport-Security": "max-age=31536000"} {
		if w.Header().Get(k) != v {
			t.Errorf("%s = %q", k, w.Header().Get(k))
		}
	}
}

func TestLocalAdminKeyMustDiffer(t *testing.T) {
	for _, name := range []string{"LLM_GUARD_PROJECT_KEY", "LLM_GUARD_HISTORY_KEY"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("LLM_GUARD_PROJECT_KEY", encodedKey(1))
			t.Setenv("LLM_GUARD_HISTORY_KEY", encodedKey(2))
			t.Setenv("LLM_GUARD_HISTORY_INDEX_KEY", encodedKey(3))
			raw, _ := config.SecretKey(name, os.Getenv(name))
			t.Setenv("LLM_GUARD_ADMIN_KEY", hex.EncodeToString(raw))
			file := filepath.Join(t.TempDir(), "config.yaml")
			// Invalid CA path prevents an unfixed run from starting servers.
			source := "ca_dir: /dev/null/ca\nstate: {store: sqlite, path: history/h.sqlite}\njournal: {enabled: false}\n"
			if err := os.WriteFile(file, []byte(source), 0600); err != nil {
				t.Fatal(err)
			}
			err := run(file)
			if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "LLM_GUARD_ADMIN_KEY") {
				t.Fatalf("expected key collision before filesystem access, got %v", err)
			}
		})
	}
}
