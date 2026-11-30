package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/inspector"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"llm-guard/internal/access"
	"llm-guard/internal/config"
)

// consoleParts are what the proxy hands to the console module: the journal
// and its writer, the rule history, rule control and the alert detector.
type consoleParts struct {
	store    *journal.Store
	writer   *journal.Writer
	history  *rulehistory.Store
	rules    *rulesmgr.Manager
	detector *alerts.Detector
	costs    func() rulesmgr.Costs
	policy   func() string
}

// consoleKey is the credential of the L console. Model L requires it in every
// mode, loopback included: LLM_GUARD_ADMIN_KEY when set (public mode requires
// it), otherwise a key derived from the project key, so it is stable across
// restarts, or a persisted random key without a project key. Only creation
// prints the key; operators can explicitly read keyPath (mode 0600).
func consoleKey(pub *public, project []byte, keyPath string, stderr io.Writer) (access.Key, error) {
	if pub != nil {
		return pub.adminKey, nil
	}
	if v := os.Getenv("LLM_GUARD_ADMIN_KEY"); v != "" {
		return access.ParseKey("LLM_GUARD_ADMIN_KEY", v)
	}
	previous, readErr := os.ReadFile(keyPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return access.Key{}, readErr
	}
	if project == nil && readErr == nil {
		return access.ParseKey("console key file", strings.TrimSpace(string(previous)))
	}
	var raw []byte
	if project != nil {
		m := hmac.New(sha256.New, project)
		m.Write([]byte("llm-guard/console-key/v1"))
		raw = m.Sum(nil)
	} else {
		raw = make([]byte, access.MinKeyBytes)
		if _, err := rand.Read(raw); err != nil {
			return access.Key{}, err
		}
	}
	encoded := hex.EncodeToString(raw)
	if strings.TrimSpace(string(previous)) == encoded {
		return access.KeyFromBytes(raw), nil
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		return access.Key{}, err
	}
	f, err := os.CreateTemp(filepath.Dir(keyPath), ".console-key-*")
	if err != nil {
		return access.Key{}, err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(encoded + "\n"); err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return access.Key{}, err
	}
	if err = os.Rename(f.Name(), keyPath); err != nil {
		return access.Key{}, err
	}
	fmt.Fprintf(stderr, "console key (LLM_GUARD_ADMIN_KEY overrides): %s\n", hex.EncodeToString(raw))
	return access.KeyFromBytes(raw), nil
}

// consolePortal assembles the L portal of the proxy on admin.listen: the
// legacy /api/v1 transport and the viewer, always behind the console key.
func consolePortal(cfg config.Config, pub *public, key access.Key, c consoleParts) http.Handler {
	reader := inspector.WithCatalog(c.store, c.rules)
	if !cfg.Journal.StoreOriginals {
		reader = inspector.PrivateView{Reader: reader}
	}
	if !cfg.Journal.StoreBodies {
		reader = inspector.MetadataView{Reader: reader}
	}
	status := func() inspector.Status {
		s := inspector.Status{StoreOriginals: cfg.Journal.StoreOriginals, StoreBodies: cfg.Journal.StoreBodies,
			RetentionSeconds: int64(time.Duration(cfg.Journal.TTL).Seconds()), BodyLimitBytes: journal.BodyLimit,
			Dropped: c.writer.Dropped(), DiskBytes: c.store.DiskBytes(), JournalMaintenanceError: c.store.MaintenanceError(), ConsoleAuth: true, PolicyRevision: c.policy()}
		if pub != nil && pub.acme != nil {
			s.TLS = pub.acme.Status()
		}
		return s
	}
	opts := []inspector.Option{inspector.WithAlerts(c.detector.Snapshot), inspector.WithRuleStatus(c.rules.Status), inspector.WithPackPreview(c.rules.PreviewPack),
		inspector.WithExceptions(c.rules.Exceptions), inspector.WithRuleHistory(c.history), inspector.WithRuleCosts(c.costs),
		inspector.WithAnalytics(c.store, cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies), inspector.WithEvaluation(evaluationService()), inspector.WithSnapshots(c.rules.Snapshot)}
	if cfg.Rules.Console == config.RulesConsoleWrite {
		opts = append(opts, inspector.WithRuleControl(c.rules), inspector.WithRulePromotion(cfg.Rules.Promote && cfg.Rules.Remote == nil))
	}
	portal := inspector.NewHandler(reader, status, opts...)
	handler := inspector.RequireKey(portal, key, time.Now, console.SessionPolicy{})
	if pub == nil {
		return handler
	}
	return withCADownload(handler, filepath.Join(cfg.CADir, "mitmproxy-ca-cert.pem"))
}

// evaluationService gives the console an engine for its isolated analyses
// (editor samples, examples, snippets, backtests). Evaluate takes the policy
// per call, so this engine's own policy is only a placeholder; observe mode
// needs no marker keys. If the engine cannot start, the analyses report not
// implemented and the rest of the console keeps working.
func evaluationService() *evaluation.Service {
	ctx := context.Background()
	policy, err := engine.Compile(ctx, engine.PolicySpec{Mode: engine.ObserveMode, Budget: engine.DefaultBudget()})
	var e *engine.Engine
	if err == nil {
		e, err = engine.New(policy, engine.Options{}, engine.Dependencies{})
	}
	if err != nil {
		slog.Info("console rule evaluation unavailable", "reason", err)
		return evaluation.New(nil, engine.Compile)
	}
	return evaluation.New(e, engine.Compile)
}
