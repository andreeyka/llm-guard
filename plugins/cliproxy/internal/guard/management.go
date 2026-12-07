package guard

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// managementPrefix is where CPA mounts plugin Management API routes. Only
// management routes are used: CPA resource routes are unauthenticated (03 F3).
const managementPrefix = "/v0/management"

// ManagementEndpoint is one authenticated Management API route. It is the
// extension point for the portal (S13): register more endpoints with
// AddManagement before plugin.register.
type ManagementEndpoint struct {
	Method      string
	Path        string // relative to /v0/management, e.g. "/llm-guard/status"
	Description string
	Handle      func(context.Context, pluginapi.ManagementRequest) pluginapi.ManagementResponse
}

// AddManagement adds authenticated management endpoints.
func (p *Plugin) AddManagement(eps ...ManagementEndpoint) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.endpoints = append(p.endpoints, eps...)
}

func (p *Plugin) builtinEndpoints() []ManagementEndpoint {
	return []ManagementEndpoint{
		{Method: http.MethodGet, Path: "/llm-guard/status", Description: "llm-guard plugin status", Handle: p.statusEndpoint},
		{Method: http.MethodGet, Path: "/llm-guard/health", Description: "llm-guard readiness", Handle: p.healthEndpoint},
	}
}

type managementRoutes struct {
	Routes    []pluginapi.ManagementRoute `json:"routes,omitempty"`
	Resources []pluginapi.ResourceRoute   `json:"resources,omitempty"`
}

func (p *Plugin) managementRegister(context.Context, pluginapi.ManagementRegistrationRequest) (managementRoutes, *pluginabi.Error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := managementRoutes{}
	m := p.currentPortal()
	if m != nil {
		out.Routes, out.Resources = m.registration()
		if m.adapter != nil {
			out.Routes = append(out.Routes, pluginapi.ManagementRoute{Method: "GET", Path: "/llm-guard/plugin-status", Description: "llm-guard plugin status"})
		}
	}
	for _, ep := range p.endpoints {
		if m != nil && m.adapter != nil && ep.Path == "/llm-guard/status" {
			continue
		}
		out.Routes = append(out.Routes, pluginapi.ManagementRoute{Method: ep.Method, Path: ep.Path, Description: ep.Description})
	}
	return out, nil
}

type managementRequest struct {
	pluginapi.ManagementRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

func (p *Plugin) managementHandle(ctx context.Context, r managementRequest) (pluginapi.ManagementResponse, *pluginabi.Error) {
	if m := p.currentPortal(); m != nil {
		if r.Method == "GET" && r.Path == "/v0/management/llm-guard/plugin-status" {
			return p.statusEndpoint(ctx, r.ManagementRequest), nil
		}
		if out, ok := m.handle(ctx, r.ManagementRequest); ok {
			return out, nil
		}
	}
	path := strings.TrimRight(strings.TrimPrefix(r.Path, managementPrefix), "/")
	method := strings.ToUpper(r.Method)
	if method == "" {
		method = http.MethodGet
	}
	p.mu.Lock()
	eps := p.endpoints
	p.mu.Unlock()
	for _, ep := range eps {
		if ep.Path == path && strings.EqualFold(ep.Method, method) {
			return ep.Handle(ctx, r.ManagementRequest), nil
		}
	}
	return jsonResponse(http.StatusNotFound, map[string]string{"error": "not found"}), nil
}

// Status is the secret-free status document. ConfigErrors explains why the
// last configuration CPA sent was not applied: the plugin then refuses
// traffic (fault config_invalid) or keeps the previous configuration
// (counter reconfigure_rejected:config_invalid).
type Status struct {
	Plugin             string                 `json:"plugin"`
	Version            string                 `json:"version"`
	Ready              bool                   `json:"ready"`
	Fault              string                 `json:"fault,omitempty"`
	ConfigErrors       []string               `json:"config_errors,omitempty"`
	Revision           string                 `json:"revision,omitempty"`
	Strict             string                 `json:"strict"`
	Fallback           bool                   `json:"fallback"`
	HostAttestation    bool                   `json:"host_attestation_seen"`
	SchemaVersion      uint32                 `json:"schema_version"`
	Draining           bool                   `json:"draining"`
	ActiveExchanges    int                    `json:"active_exchanges"`
	EngineActive       uint64                 `json:"engine_active_exchanges"`
	MaxExchanges       int                    `json:"max_exchanges"`
	History            HistoryStatus          `json:"history"`
	Counters           map[string]uint64      `json:"counters"`
	Timings            map[string]TimingStats `json:"timings"`
	Events             EventStats             `json:"events"`
	Journal            JournalStatus          `json:"journal"`
	PortalFault        string                 `json:"portal_fault,omitempty"`
	PortalRegistration string                 `json:"portal_registration,omitempty"`
	PortalGeneration   uint64                 `json:"portal_generation,omitempty"`
	PortalRoutes       map[string]string      `json:"portal_routes,omitempty"`
	Warnings           []string               `json:"warnings,omitempty"`
}

// HistoryStatus says whether continuity can work (secret-free).
type HistoryStatus struct {
	Store        string `json:"store"`
	BackendBound bool   `json:"backend_bound"`
	// Identity is where the history Backend comes from: host (credential
	// attested by CPA, patch S4c), manual (history.backend) or none.
	Identity   string `json:"identity"`
	Warning    string `json:"warning,omitempty"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

func (p *Plugin) historyStatus(cfg Config) HistoryStatus {
	h := HistoryStatus{Store: cfg.History.Store, TTLSeconds: int64(cfg.History.TTL.Seconds()), Identity: identityNone}
	switch {
	case cfg.History.Store == historyOff:
	case p.attestedCredential.Load():
		h.Identity, h.BackendBound = identityHost, true
	case cfg.History.Backend != "":
		h.Identity, h.BackendBound = identityManual, true
		h.Warning = "CPA does not attest the serving credential; history.backend is an operator attestation that all upstream credentials share one response-ID namespace"
	default:
		h.Warning = "continuations are refused: CPA does not attest the serving credential and history.backend is empty"
	}
	return h
}

// Status returns the current status snapshot.
func (p *Plugin) Status() Status {
	rt := p.runtime()
	es := rt.status()
	s := Status{
		Plugin: rt.cfg.ID, Version: Version, Ready: rt.ready() && !p.isDraining(), Fault: rt.fault,
		Revision: string(es.Revision), Strict: string(rt.cfg.Strict),
		Fallback: rt.cfg.FallbackEnabled(), HostAttestation: p.attested.Load(), SchemaVersion: p.schema.Load(),
		Draining: p.isDraining(), ActiveExchanges: p.busy(), MaxExchanges: cap(rt.slots),
		Counters: p.counters.snapshot(), EngineActive: es.ActiveExchanges,
		History: p.historyStatus(rt.cfg),
		Timings: p.table.timings.snapshot(), Events: p.events.stats(), Journal: p.journalStatus(rt.cfg),
	}
	if problems := p.configErrors.Load(); problems != nil {
		s.ConfigErrors = slices.Clone(*problems)
	}
	p.portalMu.RLock()
	s.PortalFault = p.portalFault
	p.portalMu.RUnlock()
	if m := p.currentPortal(); m != nil && m.adapter != nil {
		status := m.routeStatus()
		s.PortalRegistration = status.registration
		s.PortalGeneration = status.generation
		s.PortalRoutes = status.routes
		if s.PortalFault == "" {
			s.PortalFault = status.fault
		}
	}
	if id, _ := p.hostPluginID.Load().(string); id != "" && id != rt.cfg.ID {
		s.Warnings = append(s.Warnings, "config id "+rt.cfg.ID+" differs from the CPA plugin id "+id+": strict routes and executor attestation fail; set id or rename the .so")
	}
	if len(rt.cfg.Unknown) > 0 {
		s.Warnings = append(s.Warnings, "unknown configuration keys (ignored): "+strings.Join(rt.cfg.Unknown, ", "))
	}
	if es.Fault != nil && s.Fault == "" {
		s.Fault = es.Fault.Code
	}
	return s
}

func (p *Plugin) statusEndpoint(context.Context, pluginapi.ManagementRequest) pluginapi.ManagementResponse {
	return jsonResponse(http.StatusOK, p.Status())
}

func (p *Plugin) healthEndpoint(context.Context, pluginapi.ManagementRequest) pluginapi.ManagementResponse {
	s := p.Status()
	status := http.StatusOK
	if !s.Ready || s.PortalFault != "" {
		status = http.StatusServiceUnavailable
	}
	fault := s.Fault
	if fault == "" {
		fault = s.PortalFault
	}
	return jsonResponse(status, map[string]any{"ready": status == http.StatusOK, "fault": fault})
}

func jsonResponse(status int, v any) pluginapi.ManagementResponse {
	body, err := json.Marshal(v)
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"encode"}`)
	}
	return pluginapi.ManagementResponse{StatusCode: status, Headers: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}, "X-Content-Type-Options": {"nosniff"}}, Body: body}
}
