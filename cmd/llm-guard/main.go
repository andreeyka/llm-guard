package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/inspector"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/state"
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
		store, err = journal.Open(cfg.Journal.Dir, time.Duration(cfg.Journal.TTL), time.Now)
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
	history := state.NewMemoryHistory(cfg.State.TTL, time.Now)
	p.SetShouldInterceptRule(func(req *http.Request) bool { return !cfg.Bypassed(req.URL.Hostname()) })
	addon := guard.New(cfg, rules, history, key)
	defer addon.Close()
	detector := alerts.New(cfg.Alerts, time.Now)
	rules.OnReloadProblem(detector.Reload)
	var alertJournal alerts.Journal
	var viewer *http.Server
	var listener net.Listener
	if cfg.Journal.Enabled {
		alertJournal = store
		writer := journal.NewWriter(store, cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies)
		defer func() { result = errors.Join(result, writer.Close()) }()
		p.AddAddon(guard.WithEvents(addon, journal.NewSink(writer), writer.Fingerprinter(), cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies))
		if listener, err = net.Listen("tcp", cfg.Admin.Listen); err != nil {
			return fmt.Errorf("listen for journal viewer: %w", err)
		}
		reader := inspector.WithCatalog(store, rules)
		if !cfg.Journal.StoreOriginals {
			reader = inspector.PrivateView{Reader: reader}
		}
		if !cfg.Journal.StoreBodies {
			reader = inspector.MetadataView{Reader: reader}
		}
		status := func() inspector.Status {
			return inspector.Status{StoreOriginals: cfg.Journal.StoreOriginals, StoreBodies: cfg.Journal.StoreBodies,
				RetentionSeconds: int64(time.Duration(cfg.Journal.TTL).Seconds()), BodyLimitBytes: journal.BodyLimit,
				Dropped: writer.Dropped(), DiskBytes: store.DiskBytes(), ConsoleAuth: pub != nil}
		}
		if pub != nil && pub.acme != nil {
			base := status
			status = func() inspector.Status { s := base(); s.TLS = pub.acme.Status(); return s }
		}
		opts := []inspector.Option{inspector.WithAlerts(detector.Snapshot), inspector.WithRuleStatus(rules.Status), inspector.WithPackPreview(rules.PreviewPack), inspector.WithExceptions(rules.Exceptions), inspector.WithRuleHistory(ruleLog), inspector.WithRuleCosts(rules.Costs),
			inspector.WithAnalytics(store, cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies)}
		if cfg.Rules.Console == config.RulesConsoleWrite {
			opts = append(opts, inspector.WithRuleControl(rules), inspector.WithRulePromotion(cfg.Rules.Promote && cfg.Rules.Remote == nil))
		}
		portal := inspector.NewHandler(reader, status, opts...)
		var handler http.Handler = portal
		if pub != nil {
			handler = inspector.RequireKey(portal, pub.adminKey, time.Now, console.SessionPolicy{})
			handler = withCADownload(handler, filepath.Join(cfg.CADir, "mitmproxy-ca-cert.pem"))
		}
		viewer = &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
		if pub != nil {
			viewer.TLSConfig = pub.certs.Config()
		}
		defer viewer.Close()
	} else {
		// No journal: nothing is buffered per exchange and no viewer port is opened.
		p.AddAddon(addon)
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
	go history.Run(ctx)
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
		details := rulehistory.Attribution{BundleBefore: c.BundleBefore, BundleAfter: c.BundleAfter, Actor: c.Actor, Reason: c.Reason, Remote: c.Remote, Expires: deadlines, ExceptionsYAML: c.Next.ExceptionsYAML}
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
