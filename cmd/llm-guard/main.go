// Llm-guard is a proxy between AI agents and model providers. It masks
// secrets and personal data in requests with markers or aliases before they
// leave, and restores the originals in responses.
//
// Usage:
//
//	llm-guard [-config config.yaml]
//	llm-guard rules audit [-file rules.yaml ...] [-dir dir] [-no-builtins] [-all-enabled] [-probe text ...] [-cost] [-json] [-strict]
//	llm-guard rules import-gitleaks [-prefix gl_] [-action observe] [-existing skip|override|all] [-o file.yaml] gitleaks.toml
//	llm-guard rulesets list|status [-config config.yaml]
//	llm-guard rulesets update [-config config.yaml] [-apply=true] [id]
//	llm-guard rulesets verify <rules.yaml | dir>
//
// Without a subcommand it runs the proxy configured by the -config file
// (default config.yaml) on listen and, when the journal is enabled, the
// console on admin.listen. SIGINT or SIGTERM drains both listeners and
// stops; SIGHUP reloads the certificate files in public mode.
//
// "rules audit" compiles a catalog and reports how its rules interact;
// "rules import-gitleaks" converts a gitleaks configuration into a YAML
// rule file. "rulesets list" shows the rule-set subscriptions of the policy
// in data_dir and their cache state, "rulesets update" checks them for new
// revisions and promotes them, and "rulesets verify" checks that a YAML
// rule-set compiles.
//
// Keys come from the environment: LLM_GUARD_PROJECT_KEY (marker key),
// LLM_GUARD_PROXY_KEY (required in public mode), LLM_GUARD_ADMIN_KEY
// (console key, required in public mode with the journal), and
// LLM_GUARD_HISTORY_KEY, LLM_GUARD_HISTORY_INDEX_KEY and
// LLM_GUARD_HISTORY_KEY_PREVIOUS for the SQLite history store.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/access"
	"llm-guard/internal/config"
	"llm-guard/internal/guard"
	"llm-guard/internal/securefs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// secret names a process key without exposing its value in diagnostics.
type secret struct {
	name string
	key  access.Key
}

func distinctSecrets(secrets []secret) error {
	for i, a := range secrets {
		for _, b := range secrets[i+1:] {
			if a.key.Equal(b.key) {
				return fmt.Errorf("%s and %s must differ", a.name, b.name)
			}
		}
	}
	return nil
}

type processSecrets struct {
	proxy   access.Key
	admin   *access.Key
	history *historyKeys
}

func loadProcessSecrets(cfg config.Config, project []byte, getenv func(string) string) (processSecrets, error) {
	var out processSecrets
	var all []secret
	if project != nil {
		all = append(all, secret{"LLM_GUARD_PROJECT_KEY", access.KeyFromBytes(project)})
	}
	for _, item := range []struct {
		name     string
		required bool
	}{
		{"LLM_GUARD_PROXY_KEY", cfg.Public()},
		{"LLM_GUARD_ADMIN_KEY", cfg.Public() && cfg.Journal.Enabled},
	} {
		value := getenv(item.name)
		if value == "" && !item.required {
			continue
		}
		key, err := access.ParseKey(item.name, value)
		if err != nil {
			return out, err
		}
		all = append(all, secret{item.name, key})
		if item.name == "LLM_GUARD_PROXY_KEY" {
			out.proxy = key
		} else {
			out.admin = &key
		}
	}
	if cfg.State.Store == config.StoreSQLite {
		var err error
		out.history, err = loadHistoryKeys(getenv)
		if err != nil {
			return out, err
		}
		all = append(all, out.history.secrets...)
	}
	return out, distinctSecrets(all)
}

func run(file string) error {
	signals, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	// Restore the default signal action as soon as shutdown is requested, so
	// a second interrupt can abort a long drain.
	restore := context.AfterFunc(signals, stopSignals)
	defer restore()
	return runContext(signals, file, net.Listen)
}

// runContext accepts cancellation and a listener factory so embedders and tests
// can own the lifecycle without process-wide signals or choosing unused ports.
func runContext(signals context.Context, file string, listen func(string, string) (net.Listener, error)) (result error) {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	cfg, err := config.Read(f)
	f.Close()
	if err != nil {
		return err
	}
	key, err := config.ProjectKey(os.Getenv("LLM_GUARD_PROJECT_KEY"))
	if err != nil {
		return err
	}
	secrets, err := loadProcessSecrets(cfg, key, os.Getenv)
	if err != nil {
		return err
	}
	pub, err := loadPublic(cfg, secrets.proxy)
	if err != nil {
		return err
	}
	catalog, err := loadEndpoints(cfg)
	if err != nil {
		return err
	}
	if err = securefs.OwnerDir(cfg.DataDir); err != nil {
		return err
	}
	marker, err := markerKey(key, cfg.DataDir)
	if err != nil {
		return err
	}
	var store *journal.Store
	if cfg.Journal.Enabled {
		store, err = openJournal(cfg)
		if err != nil {
			return fmt.Errorf("open journal: %w", err)
		}
		defer func() { result = errors.Join(result, store.Close()) }()
	}
	ctl, err := openPolicy(signals, cfg, catalog)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, ctl.Close()) }()
	if err = securefs.OwnerDir(cfg.CADir); err != nil {
		return err
	}
	opts := &proxy.Options{Addr: cfg.Listen, StreamLargeBodies: cfg.MaxBodyBytes + 1, CaRootPath: cfg.CADir}
	if pub != nil {
		opts.DenyRawTunnel = true
		opts.TLSConfig = pub.certs.Config()
		opts.DialControl = access.DialControl(cfg.Egress.Ports, pub.allow)
		opts.ReadHeaderTimeout = 10 * time.Second
	}
	p, err := proxy.NewProxy(opts)
	if err != nil {
		return err
	}
	if pub != nil {
		p.SetEntryFilter(access.ProxyFilter(pub.proxyKey, cfg.Egress.Ports))
	}
	p.SetShouldInterceptRule(func(req *http.Request) bool { return !cfg.Bypassed(req.URL.Hostname()) })
	history, err := openHistory(cfg, secrets.history)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, history.close()) }()
	services := guard.Services{State: history.store}
	var writer *journal.Writer
	if cfg.Journal.Enabled {
		writer = journal.NewWriter(store, cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies)
		defer func() { result = errors.Join(result, writer.Close()) }()
		services.Journal, services.Fingerprinter = journal.NewSink(writer), writer.Fingerprinter()
		services.Capture = guard.JournalCapture(cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies)
	}
	addon, err := guard.New(cfg, ctl, catalog, marker, services)
	if err != nil {
		return fmt.Errorf("start masking engine: %w", err)
	}
	defer addon.Close()
	p.AddAddon(addon)
	detector := alerts.New(cfg.Alerts, time.Now)
	ctl.SetPublisher(func(ctx context.Context, b *policyctl.CompiledBundle) error {
		err := addon.Publish(ctx, b)
		if err != nil {
			detector.Reload(&alerts.Problem{})
		} else {
			detector.Reload(nil)
		}
		return err
	})
	var alertJournal alerts.Journal
	var viewer *http.Server
	var listener net.Listener
	if cfg.Journal.Enabled {
		alertJournal = store
		adminKey, err := consoleKey(secrets.admin, key, filepath.Join(cfg.CADir, "console.key"), os.Stderr)
		if err != nil {
			return err
		}
		if listener, err = listen("tcp", cfg.Admin.Listen); err != nil {
			return fmt.Errorf("listen for journal viewer: %w", err)
		}
		defer listener.Close()
		handler, err := consolePortal(cfg, pub, adminKey, consoleParts{store: store, writer: writer, policy: ctl, detector: detector})
		if err != nil {
			return fmt.Errorf("console: %w", err)
		}
		viewer = &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
		if pub != nil {
			viewer.TLSConfig = pub.certs.Config()
		}
		defer viewer.Close()
	}

	proxyListener, err := listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen for proxy: %w", err)
	}
	defer proxyListener.Close()
	ctx, stop := context.WithCancel(context.Background())
	var bg sync.WaitGroup
	spawn := func(f func()) { bg.Add(1); go func() { defer bg.Done(); f() }() }
	defer func() { stop(); bg.Wait() }()
	if alertJournal != nil || cfg.Alerts.Webhook.URL != "" {
		spawn(func() { detector.Run(ctx, alertJournal) })
	}
	spawn(func() { _ = ctl.Run(ctx) })
	spawn(func() { history.run(ctx) })
	if pub != nil && pub.acme != nil {
		spawn(func() { pub.acme.Run(ctx) })
	}
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	spawn(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-reload:
				if pub != nil {
					if e := pub.certs.Reload(); e != nil {
						fmt.Fprintln(os.Stderr, "reload certificate:", e)
					}
				}
			}
		}
	})
	serveErrors := make(chan error, 2)
	if viewer != nil && pub != nil {
		go func() { serveErrors <- viewer.ServeTLS(listener, "", "") }()
	} else if viewer != nil {
		go func() { serveErrors <- viewer.Serve(listener) }()
	}
	go func() { serveErrors <- p.Serve(proxyListener) }()
	servers := 1
	if viewer != nil {
		servers++
	}
	select {
	case <-signals.Done():
	case err = <-serveErrors:
		servers--
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	shutdownServers(viewer, p)
	for ; servers > 0; servers-- {
		e := <-serveErrors
		if e != nil && !errors.Is(e, http.ErrServerClosed) {
			err = errors.Join(err, e)
		}
	}
	return err
}

// shutdownServers drains both listeners before callers stop background tasks and stores.
func shutdownServers(viewer *http.Server, p *proxy.Proxy) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	drain := func(server string, shutdown func(context.Context) error, close func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := shutdown(ctx); err != nil {
				slog.Warn("graceful shutdown failed, closing connections", "server", server, "error", err)
				_ = close()
			}
		}()
	}
	if viewer != nil {
		drain("console", viewer.Shutdown, viewer.Close)
	}
	drain("proxy", p.Shutdown, p.Close)
	wg.Wait()
}

// withCADownload serves the public MITM CA certificate at /ca.pem without a
// key: proxy clients hold only the proxy key, and the certificate is public
// by nature. Its private key is never served.
func withCADownload(next http.Handler, file string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ca.pem", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="llm-guard-ca.pem"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		http.ServeFile(w, r, file)
	})
	mux.Handle("/", next)
	return mux
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "rules" {
		os.Exit(rulesCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "rulesets" {
		os.Exit(rulesetsCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	file := flag.String("config", "config.yaml", "configuration file")
	flag.Parse()
	if err := run(*file); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
