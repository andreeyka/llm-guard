// Package alerts monitors catalog reloads and aggregate journal counts.
package alerts

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
)

const historyLimit = 100
const minBaselineHours = 6

// Alert is one alert condition as shown in the console and sent to the
// webhook. Kind is reload, spike, drop, false_positive or observe_skipped;
// Rule is empty for conditions not tied to a rule. Severity is warning while
// the condition is active and info once it is resolved.
type Alert struct {
	Kind     string    `json:"kind"`
	Rule     string    `json:"rule"`
	Severity string    `json:"severity"`
	Message  string    `json:"message"`
	At       time.Time `json:"at"`
}

// Entry is an alert in a [Status] list together with whether it is resolved.
type Entry struct {
	Alert
	Resolved bool `json:"resolved"`
}

// WebhookStatus reports webhook delivery health. Failures counts failed and
// dropped deliveries since start.
type WebhookStatus struct {
	Configured    bool      `json:"configured"`
	Failures      uint64    `json:"failures"`
	LastError     string    `json:"last_error,omitempty"`
	LastErrorAt   time.Time `json:"last_error_at,omitzero"`
	LastSuccessAt time.Time `json:"last_success_at,omitzero"`
}

// Status is a point-in-time view of the detector. Active counts all active
// conditions even when Alerts is truncated to the history limit.
type Status struct {
	Active  int           `json:"active"`
	Alerts  []Entry       `json:"alerts"`
	Webhook WebhookStatus `json:"webhook"`
}

type key struct{ kind, rule string }

// Detector tracks active and recently resolved alerts and delivers alert
// transitions to the configured webhook. It is safe for concurrent use.
type Detector struct {
	cfg      Config
	now      func() time.Time
	mu       sync.Mutex
	active   map[key]Alert
	resolved []Entry
	queue    chan Alert
	webhook  WebhookStatus
	dropped  uint64
}

// New returns a detector using cfg and the clock now. A webhook queue is
// created only when cfg.Webhook.URL is set.
func New(cfg Config, now func() time.Time) *Detector {
	d := &Detector{cfg: cfg, now: now, active: make(map[key]Alert)}
	if cfg.Webhook.URL != "" {
		d.queue = make(chan Alert, 64)
		d.webhook.Configured = true
	}
	return d
}

// Snapshot returns active alerts first, then resolved ones, each newest
// first, limited to the most recent 100 entries.
func (d *Detector) Snapshot() Status {
	d.mu.Lock()
	s := Status{Active: len(d.active), Webhook: d.webhook, Alerts: make([]Entry, 0, len(d.active)+len(d.resolved))}
	for _, a := range d.active {
		s.Alerts = append(s.Alerts, Entry{Alert: a})
	}
	s.Alerts = append(s.Alerts, d.resolved...)
	d.mu.Unlock()
	sort.Slice(s.Alerts, func(i, j int) bool {
		a, b := s.Alerts[i], s.Alerts[j]
		if a.Resolved != b.Resolved {
			return !a.Resolved
		}
		if !a.At.Equal(b.At) {
			return a.At.After(b.At)
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Rule < b.Rule
	})
	// Count all active conditions even when the list is truncated.
	s.Alerts = s.Alerts[:min(len(s.Alerts), historyLimit)]
	return s
}

func (d *Detector) notify(a Alert) {
	if d.queue == nil {
		return
	}
	select {
	case d.queue <- a:
	default:
		d.webhook.Failures++
		d.dropped++
		d.webhook.LastError = "Очередь вебхука заполнена"
		d.webhook.LastErrorAt = d.now()
	}
}

func (d *Detector) raise(k key, rule, message string, now time.Time) {
	a, ok := d.active[k]
	if ok && (k.kind == "reload" || now.Sub(a.At) < d.cfg.Cooldown) {
		a.Rule, a.Message = rule, message
		d.active[k] = a
		return
	}
	a = Alert{Kind: k.kind, Rule: rule, Severity: "warning", Message: message, At: now}
	d.active[k] = a
	d.notify(a)
}

func (d *Detector) resolve(k key, now time.Time) {
	a, ok := d.active[k]
	if !ok {
		return
	}
	delete(d.active, k)
	a.At, a.Severity = now, "info"
	if k.kind == "reload" {
		a.Message = "Политика снова применена"
		d.notify(a)
	}
	if len(d.resolved) == historyLimit {
		copy(d.resolved, d.resolved[1:])
		d.resolved = d.resolved[:historyLimit-1]
	}
	d.resolved = append(d.resolved, Entry{Alert: a, Resolved: true})
}

// Problem locates a policy that could not be applied. It carries locations
// only: diagnostics may contain input values.
type Problem struct {
	File, Rule, Field string
}

// Reload reports whether the last policy publication failed (p != nil) or
// succeeded (nil). It uses only the error location.
func (d *Detector) Reload(p *Problem) {
	d.mu.Lock()
	defer d.mu.Unlock()
	k := key{kind: "reload"}
	if p == nil {
		d.resolve(k, d.now())
		return
	}
	parts := []string{"Политика не применена"}
	for _, s := range []string{p.File, p.Rule, p.Field} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	d.raise(k, p.Rule, strings.Join(parts, " · "), d.now())
}

// Journal supplies the aggregate rule counts that rule alerts are computed
// from.
type Journal interface {
	AlertStats(context.Context, time.Time) (journal.AlertStats, error)
}

func (d *Detector) evaluate(ctx context.Context, j Journal) {
	now := d.now()
	s, err := j.AlertStats(ctx, now)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("rule alert check failed", "error", err)
		}
		return
	}
	current := map[key]string{}
	for _, r := range s.Rules {
		if s.BaselineHours >= minBaselineHours && s.HasBaselineTraffic {
			avg := float64(r.Previous) / s.BaselineHours
			message := fmt.Sprintf("Правило %s: за час %d срабатываний при среднем %.1f", r.Rule, r.Hour, avg)
			if r.Hour >= d.cfg.Spike.MinHits && float64(r.Hour) >= avg*d.cfg.Spike.Factor {
				if r.Previous == 0 {
					message = fmt.Sprintf("Правило %s: за час %d срабатываний, раньше не срабатывало", r.Rule, r.Hour)
				}
				current[key{"spike", r.Rule}] = message
			}
			if s.Flows > 0 && r.Hour == 0 && avg >= float64(d.cfg.Spike.MinHits) {
				current[key{"drop", r.Rule}] = message
			}
		}
		if r.Day >= d.cfg.Spike.MinHits && float64(r.FalseHits)/float64(r.Day) > d.cfg.FalseShare {
			current[key{"false_positive", r.Rule}] = fmt.Sprintf("Правило %s: ложных срабатываний за сутки %d из %d", r.Rule, r.FalseHits, r.Day)
		}
	}
	if s.Flows > 0 && float64(s.Skipped)/float64(s.Flows) > 0.1 {
		current[key{kind: "observe_skipped"}] = fmt.Sprintf("За час наблюдение не выполнено в %d из %d обменов", s.Skipped, s.Flows)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for k := range d.active {
		if _, ok := current[k]; k.kind != "reload" && !ok {
			d.resolve(k, now)
		}
	}
	for k, msg := range current {
		d.raise(k, k.rule, msg, now)
	}
}

// Run evaluates journal counts every cfg.Interval and runs webhook delivery
// until ctx is done. With a nil j only webhook delivery runs. Run returns
// after the delivery goroutine has stopped.
func (d *Detector) Run(ctx context.Context, j Journal) {
	var wg sync.WaitGroup
	if d.queue != nil {
		wg.Add(1)
		go func() { defer wg.Done(); d.sendLoop(ctx) }()
	}
	defer wg.Wait()
	if j == nil {
		<-ctx.Done()
		return
	}
	ticker := time.NewTicker(d.cfg.Interval)
	defer ticker.Stop()
	for {
		d.evaluate(ctx, j)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
