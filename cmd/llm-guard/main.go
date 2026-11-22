package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
	"llm-guard/internal/guard"
	"llm-guard/internal/rulesmgr"
	"llm-guard/internal/state"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func run(file string) error {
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
	p, err := proxy.NewProxy(&proxy.Options{Addr: cfg.Listen, StreamLargeBodies: cfg.MaxBodyBytes + 1, CaRootPath: cfg.CADir})
	if err != nil {
		return err
	}
	history := state.NewMemoryHistory(cfg.State.TTL, time.Now)
	p.SetShouldInterceptRule(func(req *http.Request) bool { return !cfg.Bypassed(req.URL.Hostname()) })
	p.AddAddon(guard.New(cfg, rules, history, key))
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
			}
		}
	}()
	err = p.Start()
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
