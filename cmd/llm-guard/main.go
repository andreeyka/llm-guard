package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/access"
	"llm-guard/internal/config"
	"llm-guard/internal/guard"
	"llm-guard/internal/inspector"
	"llm-guard/internal/journal"
	"llm-guard/internal/rulesmgr"
	"llm-guard/internal/state"
	"net"
	"net/http"
	"os"
	"os/signal"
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
	rules, err := rulesmgr.NewWithEndpoints(dir, optional, endpointDir, optionalEndpoints)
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
	var viewer *http.Server
	var listener net.Listener
	if cfg.Journal.Enabled {
		store, err := journal.Open(cfg.Journal.Dir, time.Duration(cfg.Journal.TTL), time.Now)
		if err != nil {
			return fmt.Errorf("open journal: %w", err)
		}
		defer func() { result = errors.Join(result, store.Close()) }()
		writer := journal.NewWriter(store, cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies)
		defer func() { result = errors.Join(result, writer.Close()) }()
		p.AddAddon(guard.WithJournal(addon, writer, cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies))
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
		handler := inspector.NewHandler(reader, status)
		if pub != nil {
			handler = inspector.RequireKey(handler, pub.adminKey, time.Now)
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
	go history.Run(ctx)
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
				if e := rules.Reload(); e != nil {
					fmt.Fprintln(os.Stderr, e)
				}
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
func main() {
	file := flag.String("config", "config.yaml", "configuration file")
	flag.Parse()
	if err := run(*file); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
