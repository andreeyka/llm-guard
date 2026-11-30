package main

import (
	"context"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/inspector"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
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
}

// consolePortal assembles the L portal of the proxy on admin.listen: the
// legacy /api/v1 transport and the viewer, behind the admin key in public mode.
func consolePortal(cfg config.Config, pub *public, c consoleParts) http.Handler {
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
			Dropped: c.writer.Dropped(), DiskBytes: c.store.DiskBytes(), ConsoleAuth: pub != nil}
		if pub != nil && pub.acme != nil {
			s.TLS = pub.acme.Status()
		}
		return s
	}
	opts := []inspector.Option{inspector.WithAlerts(c.detector.Snapshot), inspector.WithRuleStatus(c.rules.Status), inspector.WithPackPreview(c.rules.PreviewPack),
		inspector.WithExceptions(c.rules.Exceptions), inspector.WithRuleHistory(c.history), inspector.WithRuleCosts(c.rules.Costs),
		inspector.WithAnalytics(c.store, cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies), inspector.WithEvaluation(evaluationService())}
	if cfg.Rules.Console == config.RulesConsoleWrite {
		opts = append(opts, inspector.WithRuleControl(c.rules), inspector.WithRulePromotion(cfg.Rules.Promote && cfg.Rules.Remote == nil))
	}
	portal := inspector.NewHandler(reader, status, opts...)
	if pub == nil {
		return portal
	}
	handler := inspector.RequireKey(portal, pub.adminKey, time.Now, console.SessionPolicy{})
	return withCADownload(handler, filepath.Join(cfg.CADir, "mitmproxy-ca-cert.pem"))
}

// evaluationService gives the console an engine for its isolated analyses
// (editor samples, examples, snippets, backtests). Evaluate takes the policy
// per call, so this engine's own policy is only a placeholder; observe mode
// needs no marker keys. If the engine cannot start, the analyses report not
// implemented and the rest of the console keeps working.
func evaluationService() *evaluation.Service {
	ctx := context.Background()
	policy, err := engine.Compile(ctx, engine.PolicySpec{Builtins: rules.FS, Mode: engine.ObserveMode, Budget: engine.DefaultBudget()})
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
