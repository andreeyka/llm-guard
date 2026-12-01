package guard

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"time"
)

type routeVerdict uint8

const (
	routesPending routeVerdict = iota
	routesAccepted
	routesRejected
)

const routeCheckTimeout = 15 * time.Second

// verdictLocked must be called with m.checkMu held.
func (m *portalMount) verdictLocked() routeVerdict {
	if !m.confirmed && !m.checked {
		return routesPending
	}
	if len(m.checks) == 0 {
		return routesRejected
	}
	for _, outcome := range m.checks {
		if outcome != "accepted" {
			return routesRejected
		}
	}
	return routesAccepted
}

// Credentials are used transiently and never stored, logged or sent off-origin.
type probeHeader struct{ name, value string }
type probeCredential []probeHeader

func probeCredentialFrom(h http.Header) (probeCredential, bool) {
	var out probeCredential
	for _, name := range []string{"Authorization", "X-Management-Key"} {
		if value := h.Get(name); value != "" {
			out = append(out, probeHeader{name, value})
		}
	}
	return out, len(out) > 0
}

// Stock CPA cannot acknowledge registration. The first authenticated management
// request supplies credentials for sequential probes of every registered route.
// Probes bypass operations, so POST/DELETE checks have no side effects.
func (m *portalMount) checkRoutes(parent context.Context, cred probeCredential) error {
	m.checkMu.Lock()
	defer m.checkMu.Unlock()
	switch m.verdictLocked() {
	case routesRejected:
		return fmt.Errorf("route_conflict")
	case routesAccepted:
		return nil
	}
	if err := safeProbeOrigin(m.checkOrigin); err != nil {
		return err
	}
	if time.Now().Before(m.retryAt) {
		return fmt.Errorf("route_check_pending")
	}
	ctx, cancel := context.WithTimeout(parent, routeCheckTimeout)
	defer cancel()
	tr := &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 2}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	failed := false
	transient := false
	permanent := false
	checks := make(map[string]string)
	management, resources := m.registration()
	for _, route := range management {
		path := "/v0/management" + route.Path
		key := route.Method + " " + path
		req, err := http.NewRequestWithContext(ctx, route.Method, m.checkOrigin+path, nil)
		if err != nil {
			permanent = true
			checks[key] = "invalid_origin"
			failed = true
			continue
		}
		for _, h := range cred {
			req.Header.Set(h.name, h.value)
		}
		req.Header.Set("X-LLMGuard-Route-Probe", m.probe)
		resp, err := client.Do(req)
		if err != nil {
			transient = true
			checks[key] = "unreachable"
			failed = true
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 500 || resp.StatusCode == 429 {
			transient = true
		}
		if resp.StatusCode != 204 || subtle.ConstantTimeCompare([]byte(resp.Header.Get("X-LLMGuard-Route-Probe")), []byte(m.probe)) != 1 {
			permanent = permanent || (resp.StatusCode < 500 && resp.StatusCode != 429)
			checks[key] = "route_conflict"
			failed = true
		} else {
			checks[key] = "accepted"
		}
	}
	for _, route := range resources {
		key := "GET " + route.Path
		req, err := http.NewRequestWithContext(ctx, "GET", m.checkOrigin+route.Path, nil)
		if err != nil {
			permanent = true
			checks[key] = "invalid_origin"
			failed = true
			continue
		}
		req.Header.Set("X-LLMGuard-Route-Probe", m.probe)
		resp, err := client.Do(req)
		if err != nil {
			transient = true
			checks[key] = "unreachable"
			failed = true
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		expected := httptest.NewRecorder()
		if route.Path == "/v0/resource/plugins/llm-guard/portal-s" {
			expected.WriteString(scopedPortalHelp)
		} else {
			m.adapter.Resource(expected, req)
		}
		if err != nil || resp.StatusCode >= 500 || resp.StatusCode == 429 {
			transient = true
		}
		if err != nil || resp.StatusCode != 200 || !bytes.Equal(body, expected.Body.Bytes()) {
			permanent = permanent || (err == nil && resp.StatusCode < 500 && resp.StatusCode != 429)
			checks[key] = "route_conflict"
			failed = true
		} else {
			checks[key] = "accepted"
		}
	}
	m.checks = checks
	m.checked = permanent || !transient
	if transient && !permanent {
		if m.retryDelay == 0 {
			m.retryDelay = 100 * time.Millisecond
		} else {
			m.retryDelay = min(30*time.Second, m.retryDelay*2)
		}
		m.retryAt = time.Now().Add(m.retryDelay)
		return fmt.Errorf("route_check_pending")
	}
	if failed {
		if m.broker != nil {
			m.broker.SetEnabled(false)
		}
		slog.Error("console route verification failed", "instance", m.instance, "code", "route_conflict")
		return fmt.Errorf("route_conflict")
	}
	if m.broker != nil {
		m.broker.SetEnabled(true)
	}
	return nil
}

type portalRouteStatus struct {
	fault        string
	registration string
	generation   uint64
	routes       map[string]string
}

// routeStatus captures every registration field under the same lock.
func (m *portalMount) routeStatus() portalRouteStatus {
	m.checkMu.Lock()
	defer m.checkMu.Unlock()
	checks := map[string]string{}
	fault := ""
	switch m.verdictLocked() {
	case routesPending:
		fault = "route_check_pending"
	case routesRejected:
		fault = "route_conflict"
	}
	for k, v := range m.checks {
		checks[k] = v
	}
	registration := "unconfirmed"
	if m.confirmed {
		registration = "host_confirmed"
	} else if m.checked && fault == "" {
		registration = "self_checked"
	}
	return portalRouteStatus{fault: fault, registration: registration, generation: m.generation, routes: checks}
}
