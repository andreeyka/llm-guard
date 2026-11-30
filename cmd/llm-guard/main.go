package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/access"
	"llm-guard/internal/config"
	"llm-guard/internal/guard"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func run(file string) (result error) {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	cfg, err := config.Read(f)
	f.Close()
	if err != nil {
		return err
	}
	key, err := config.ProjectKey(cfg.Mode, os.Getenv("LLM_GUARD_PROJECT_KEY"))
	if err != nil {
		return err
	}
	pub, err := loadPublic(cfg, key)
	if err != nil {
		return err
	}
	dir := "./rules.d"
	optional := cfg.Rules.ExtraDir == nil
	if !optional {
		dir = *cfg.Rules.ExtraDir
	}
	endpointDir := "./endpoints.d"
	optionalEndpoints := cfg.Endpoints.ExtraDir == nil
	if !optionalEndpoints {
		endpointDir = *cfg.Endpoints.ExtraDir
	}
	var store *journal.Store
	var ruleLog *rulehistory.Store
	var listeners []func(rulesmgr.Change)
	if cfg.Journal.Enabled {
		epoch := cfg.Journal.KeyEpoch
		if epoch == "" {
			epoch = "1"
		}
		store, err = journal.Open(cfg.Journal.Dir, time.Duration(cfg.Journal.TTL), time.Now, journal.FileKeys{Dir: filepath.Join(cfg.Journal.Dir, "keys"), Epoch: epoch})
		if err != nil {
			return fmt.Errorf("open journal: %w", err)
		}
		defer func() { result = errors.Join(result, store.Close()) }()
		ruleLog, err = rulehistory.Open(filepath.Join(cfg.Journal.Dir, "rules-history.db"))
		if err != nil {
			return fmt.Errorf("open rule history: %w", err)
		}
		defer func() { result = errors.Join(result, ruleLog.Close()) }()
		// Subscribe before loading so switches that expired while offline get their own events.
		listeners = append(listeners, recordRuleChange(ruleLog))
	}
	rules, err := rulesmgr.NewWithSources(dir, optional, endpointDir, optionalEndpoints, cfg.Rules.Packs, cfg.Rules.Remote, listeners...)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(cfg.CADir, 0700); err != nil {
		return err
	}
	info, err := os.Stat(cfg.CADir)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("CA directory requires owner-only permissions")
	}
	opts := &proxy.Options{Addr: cfg.Listen, DisableSSERecording: true, StreamLargeBodies: cfg.MaxBodyBytes + 1, CaRootPath: cfg.CADir}
	if pub != nil {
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
	history, err := openHistory(cfg, key, os.Getenv)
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
	addon, err := guard.New(cfg, rules, key, services)
	if err != nil {
		return fmt.Errorf("start masking engine: %w", err)
	}
	defer addon.Close()
	p.AddAddon(addon)
	detector := alerts.New(cfg.Alerts, time.Now)
	rules.OnReloadProblem(detector.Reload)
	var alertJournal alerts.Journal
	var viewer *http.Server
	var listener net.Listener
	if cfg.Journal.Enabled {
		alertJournal = store
		if listener, err = net.Listen("tcp", cfg.Admin.Listen); err != nil {
			return fmt.Errorf("listen for journal viewer: %w", err)
		}
		adminKey, err := consoleKey(pub, key, filepath.Join(cfg.CADir, "console.key"), os.Stderr)
		if err != nil {
			return err
		}
		handler := consolePortal(cfg, pub, adminKey, consoleParts{store: store, writer: writer, history: ruleLog, rules: rules, detector: detector, costs: addon.RuleCosts, policy: addon.PolicyRevision})
		viewer = &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
		if pub != nil {
			viewer.TLSConfig = pub.certs.Config()
		}
		defer viewer.Close()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if alertJournal != nil || cfg.Alerts.Webhook.URL != "" {
		done := make(chan struct{})
		go func() { defer close(done); detector.Run(ctx, alertJournal) }()
		defer func() { stop(); <-done }()
	}
	sourcesDone := make(chan struct{})
	go func() { defer close(sourcesDone); rules.RunSources(ctx) }()
	defer func() { stop(); <-sourcesDone }()
	historyDone := make(chan struct{})
	go func() { defer close(historyDone); history.run(ctx) }()
	defer func() { stop(); <-historyDone }()
	go rules.RunExpiry(ctx.Done())
	if pub != nil && pub.acme != nil {
		go pub.acme.Run(ctx)
	}
	if every := time.Duration(cfg.Rules.Watch); every > 0 {
		go rules.Watch(ctx.Done(), every)
	}
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	go func() {
		for {
			select {
			case <-ctx.Done():
				p.Close()
				return
			case <-reload:
				// The manager logs the outcome and the console shows it.
				_ = rules.Reload()
				if pub != nil {
					if e := pub.certs.Reload(); e != nil {
						fmt.Fprintln(os.Stderr, "reload certificate:", e)
					}
				}
			}
		}
	}()
	serveErrors := make(chan error, 2)
	if viewer != nil && pub != nil {
		go func() { serveErrors <- viewer.ServeTLS(listener, "", "") }()
	} else if viewer != nil {
		go func() { serveErrors <- viewer.Serve(listener) }()
	}
	go func() { serveErrors <- p.Start() }()
	err = <-serveErrors
	if viewer != nil {
		viewer.Close()
	}
	p.Close()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func recordRuleChange(history *rulehistory.Store) func(rulesmgr.Change) {
	return func(c rulesmgr.Change) {
		state := make(map[string]string, len(c.Next.RuleYAML))
		for id, y := range c.Next.RuleYAML {
			state[string(id)] = y
		}
		deadlines := make(map[string]time.Time, len(c.Next.Expires))
		for id, deadline := range c.Next.Expires {
			deadlines[string(id)] = deadline
		}
		details := rulehistory.Attribution{Failed: c.Failure != nil, BundleBefore: c.BundleBefore, BundleAfter: c.BundleAfter, Actor: c.Actor, Principal: c.Principal, AuditID: c.ID, Operation: c.Operation, Reason: c.Reason, Remote: c.Remote, Expires: deadlines, ExceptionsYAML: c.Next.ExceptionsYAML}
		if n, err := history.Record(context.Background(), time.Now(), string(c.Trigger), state, details); err != nil {
			slog.Warn("rule history not recorded", "error", err)
		} else if n > 0 {
			slog.Info("rule changes recorded", "trigger", c.Trigger, "rules", n)
		}
	}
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
		http.ServeFile(w, r, file)
	})
	mux.Handle("/", next)
	return mux
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "rules" {
		os.Exit(rulesCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	file := flag.String("config", "config.yaml", "configuration file")
	flag.Parse()
	if err := run(*file); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
