package guard

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"time"
)

// Stock CPA cannot acknowledge route registration. The first verified
// management request supplies a key transiently for a bounded self-probe.
// It is never stored on the mount, persisted, logged or forwarded off-origin.
// Probes bypass operations, so POST/DELETE checks have no side effects.
func (m *portalMount) checkRoutes(parent context.Context, authorization string) error {
	m.checkMu.Lock()
	defer m.checkMu.Unlock()
	if m.checked {
		for _, v := range m.checks {
			if v != "accepted" {
				return fmt.Errorf("route_conflict")
			}
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	failed := false
	for _, route := range m.management {
		key := route.Method + " " + route.Path
		req, err := http.NewRequestWithContext(ctx, route.Method, m.checkOrigin+route.Path, nil)
		if err != nil {
			m.checks[key] = "invalid_origin"
			failed = true
			continue
		}
		req.Header.Set("Authorization", authorization)
		req.Header.Set("X-LLMGuard-Route-Probe", m.probe)
		resp, err := client.Do(req)
		if err != nil {
			m.checks[key] = "unreachable"
			failed = true
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != 204 || resp.Header.Get("X-LLMGuard-Route-Probe") != m.probe {
			m.checks[key] = "route_conflict"
			failed = true
		} else {
			m.checks[key] = "accepted"
		}
	}
	_, resources := m.registration()
	for _, route := range resources {
		key := "GET " + route.Path
		req, err := http.NewRequestWithContext(ctx, "GET", m.checkOrigin+route.Path, nil)
		if err != nil {
			m.checks[key] = "invalid_origin"
			failed = true
			continue
		}
		req.Header.Set("X-LLMGuard-Route-Probe", m.probe)
		resp, err := client.Do(req)
		if err != nil {
			m.checks[key] = "unreachable"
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
		if err != nil || resp.StatusCode != 200 || !bytes.Equal(body, expected.Body.Bytes()) {
			m.checks[key] = "route_conflict"
			failed = true
		} else {
			m.checks[key] = "accepted"
		}
	}
	m.checked = true
	if failed {
		if m.broker != nil {
			m.broker.SetEnabled(false)
		}
		slog.Error("console route verification failed", "instance", m.instance, "code", "route_conflict")
		return fmt.Errorf("route_conflict")
	}
	return nil
}

func (m *portalMount) routeStatus() (string, map[string]string) {
	m.checkMu.Lock()
	defer m.checkMu.Unlock()
	checks := map[string]string{}
	fault := ""
	if !m.checked {
		fault = "route_check_pending"
	}
	for k, v := range m.checks {
		checks[k] = v
		if v != "accepted" {
			fault = "route_conflict"
		}
	}
	return fault, checks
}
