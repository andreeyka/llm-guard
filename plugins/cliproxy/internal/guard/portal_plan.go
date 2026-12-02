package guard

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net/url"
	"os"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/portal"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/keyfile"
)

// portalPlan captures configuration and environment before any candidate
// runtime effects. Activation never reopens files or rereads credentials.
type portalPlan struct {
	cfg                  PortalConfig
	key, certPEM, keyPEM []byte
	tls                  *tls.Config
	material             [32]byte
}

// planPortal returns only fixed diagnostic text: file and parser errors may
// contain private paths or configuration values and must not reach logs.
func planPortal(cfg Config) (*portalPlan, error) {
	c := cfg.Portal
	if !c.Enabled {
		return nil, nil
	}
	if cfg.ID != "llm-guard" || c.InstanceID == "" || c.ManagementOrigin == "" {
		return nil, fmt.Errorf("portal requires llm-guard id, instance_id and management_origin")
	}
	if err := safeProbeOrigin(c.ManagementOrigin); err != nil {
		return nil, fmt.Errorf("invalid management_origin")
	}
	if cfg.Journal.Store == journalOff {
		return nil, fmt.Errorf("portal requires a journal store")
	}
	if c.Listen != "" && c.ListenerURL == "" {
		return nil, fmt.Errorf("listener_url is required with listen")
	}
	if c.Scoped && c.Listen == "" {
		return nil, fmt.Errorf("scoped portal requires a listener")
	}
	if c.ListenerURL == "" {
		c.ListenerURL = c.ManagementOrigin + "/console/"
	}
	c.Scopes = append([]console.Scope(nil), c.Scopes...)
	c.MCOrigins = append([]string(nil), c.MCOrigins...)
	if len(c.Scopes) == 0 {
		c.Scopes = []console.Scope{console.ScopeRead}
	}
	plan := &portalPlan{cfg: c}
	if c.Listen != "" {
		plan.key = []byte(os.Getenv(c.KeyEnv))
		if c.KeyEnv == "" || len(plan.key) < 32 {
			return nil, fmt.Errorf("portal key_env must name a dedicated key of at least 32 bytes")
		}
	}
	if c.TLSCert != "" || c.TLSKey != "" {
		var err error
		plan.certPEM, err = keyfile.ReadFile(c.TLSCert, keyfile.Policy{MaxBytes: 1 << 20, AllowSymlink: true})
		if err != nil {
			return nil, fmt.Errorf("portal TLS certificate file is unreadable or invalid")
		}
		plan.keyPEM, err = keyfile.ReadFile(c.TLSKey, keyfile.Policy{MaxBytes: 1 << 20, AllowSymlink: true, ForbidPerm: 0o027})
		if err != nil {
			return nil, fmt.Errorf("portal TLS key file is unreadable or has forbidden permissions")
		}
		cert, err := tls.X509KeyPair(plan.certPEM, plan.keyPEM)
		if err != nil {
			return nil, fmt.Errorf("portal TLS certificate and key do not form a valid pair")
		}
		plan.tls = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	material := sha256.New()
	material.Write(plan.key)
	material.Write(plan.certPEM)
	material.Write(plan.keyPEM)
	copy(plan.material[:], material.Sum(nil))
	pc := portalConfig(plan, noopTransport{}, nil)
	var err error
	pc.Broker, err = portalBroker(plan, nil)
	if err != nil {
		return nil, fmt.Errorf("portal scoped broker configuration is invalid")
	}
	if _, err = portal.New(pc); err != nil {
		return nil, fmt.Errorf("portal management configuration is invalid")
	}
	if c.Listen != "" {
		u, _ := url.Parse(c.ListenerURL) // portal.New has validated the URL.
		if (u.Scheme == "https") != (plan.tls != nil) {
			return nil, fmt.Errorf("listener_url TLS mismatch")
		}
		lp, err := portal.New(localPortalConfig(plan, pc, []console.Scope{console.ScopeRead}))
		if err != nil {
			return nil, fmt.Errorf("portal local configuration is invalid")
		}
		// Validate the address and loopback/TLS policy without binding a socket.
		if _, err = portal.NewListener(portal.ListenerConfig{Address: c.Listen, Handler: lp, TLS: plan.tls, Broker: pc.Broker}); err != nil {
			return nil, fmt.Errorf("portal listener address or TLS policy is invalid")
		}
	}
	return plan, nil
}

func portalConfig(plan *portalPlan, service console.UITransport, ops []console.Operation) portal.Config {
	c := plan.cfg
	return portal.Config{Transport: console.UITransportConfig{Meta: console.Meta{Schema: 1, InstanceID: c.InstanceID}, BasePath: console.DefaultManagementBasePath, AssetBasePath: "/v0/resource/plugins/llm-guard/console/", Model: console.ModelM, Updates: console.UpdatePoll, PollIntervalMS: 5000, RememberLogin: c.RememberLogin}, Service: service, ListenerURL: c.ListenerURL, MCOrigins: c.MCOrigins, ManagementOrigin: c.ManagementOrigin, Operations: ops}
}

func localPortalConfig(plan *portalPlan, pc portal.Config, grants []console.Scope) portal.Config {
	pc.Local = console.LocalIdentity{Credential: portalKey(sha256.Sum256(plan.key)), Subject: "console-key", InstanceID: plan.cfg.InstanceID, Grants: grants}
	pc.Transport.BasePath = "/api/v1/"
	pc.Transport.AssetBasePath = "/console/"
	pc.Transport.Model = console.ModelL
	if plan.cfg.Scoped {
		pc.Transport.Model = console.ModelS
		pc.Transport.RememberLogin = false
	}
	return pc
}

func portalBroker(plan *portalPlan, now func() time.Time) (*portal.Broker, error) {
	if !plan.cfg.Scoped {
		return nil, nil
	}
	u, err := url.Parse(plan.cfg.ListenerURL)
	if err != nil {
		return nil, err
	}
	return portal.NewBroker(portal.BrokerConfig{InstanceID: plan.cfg.InstanceID, Origin: u.Scheme + "://" + u.Host, Grants: plan.cfg.Scopes, Now: now})
}

type noopTransport struct{}

func (noopTransport) Call(context.Context, console.OperationRequest) (console.OperationResponse, error) {
	return console.OperationResponse{}, console.ErrUnavailable
}
