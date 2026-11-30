package guard

import (
	"context"
	"log/slog"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// These additive S4d wire types deliberately keep the stock CPA SDK buildable.
type registrationResult struct {
	Generation uint64              `json:"generation"`
	Routes     []registrationRoute `json:"routes"`
	Error      string              `json:"error,omitempty"`
}
type registrationRoute struct {
	Kind             string `json:"kind"`
	Method           string `json:"method,omitempty"`
	Path             string `json:"path"`
	FullPath         string `json:"full_path,omitempty"`
	Accepted         bool   `json:"accepted"`
	Reason           string `json:"reason,omitempty"`
	ConflictPluginID string `json:"conflict_plugin_id,omitempty"`
}

func (p *Plugin) managementRegistered(_ context.Context, result registrationResult) (struct{}, *pluginabi.Error) {
	m := p.currentPortal()
	if m == nil || m.adapter == nil {
		return struct{}{}, nil
	}
	m.checkMu.Lock()
	defer m.checkMu.Unlock()
	if result.Generation == 0 || result.Generation <= m.generation {
		return struct{}{}, nil
	}
	m.generation = result.Generation
	m.confirmed = true
	m.checked = true
	m.checks = map[string]string{}
	routes, resources := m.registration()
	for _, r := range routes {
		m.checks[r.Method+" /v0/management"+r.Path] = "missing_result"
	}
	for _, r := range resources {
		m.checks["GET "+r.Path] = "missing_result"
	}
	for _, r := range result.Routes {
		path := r.Path
		if r.Kind == "management" {
			path = "/v0/management" + r.Path
		}
		method := r.Method
		if method == "" && r.Kind == "resource" {
			method = "GET"
		}
		key := method + " " + path
		if _, ok := m.checks[key]; !ok {
			continue
		}
		outcome := "accepted"
		if !r.Accepted {
			outcome = r.Reason
			if outcome == "" {
				outcome = "rejected"
			}
			if r.ConflictPluginID != "" {
				outcome += ":" + r.ConflictPluginID
			}
		} else if r.FullPath != path {
			outcome = "path_mismatch"
		}
		m.checks[key] = outcome
	}
	if result.Error != "" {
		m.checks["registration"] = "registration_failed"
	}
	failed := false
	for route, outcome := range m.checks {
		if outcome != "accepted" {
			failed = true
			slog.Error("console route rejected", "instance", m.instance, "route", route, "reason", strings.SplitN(outcome, ":", 2)[0])
		}
	}
	if m.broker != nil {
		m.broker.SetEnabled(!failed)
	}
	return struct{}{}, nil
}
