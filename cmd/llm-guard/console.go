package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/alerts"
	"github.com/andreeyka/llm-guard/console/inspector"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/portal"
	"llm-guard/internal/access"
	"llm-guard/internal/config"
	"llm-guard/internal/securefs"
)

// consoleParts are what the proxy hands to the console: the journal and its
// writer, the policy control plane and the alert detector.
type consoleParts struct {
	store    *journal.Store
	writer   *journal.Writer
	policy   *policyctl.Controller
	detector *alerts.Detector
}

// consoleInstance is the instance ID of the proxy's L console.
const consoleInstance = "local"

// consoleKey is the credential of the L console. Model L requires it in every
// mode, loopback included: LLM_GUARD_ADMIN_KEY when set (public mode requires
// it), otherwise a key derived from the project key, so it is stable across
// restarts, or a persisted random key without a project key. Only creation
// prints the key; operators can explicitly read keyPath (mode 0600).
func consoleKey(admin *access.Key, project []byte, keyPath string, stderr io.Writer) (access.Key, error) {
	if admin != nil {
		return *admin, nil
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
	if err := securefs.WriteFile(keyPath, []byte(encoded+"\n")); err != nil {
		return access.Key{}, err
	}
	fmt.Fprintf(stderr, "console key (LLM_GUARD_ADMIN_KEY overrides): %s\n", hex.EncodeToString(raw))
	return access.KeyFromBytes(raw), nil
}

// consolePortal assembles the L portal of the proxy on admin.listen: the
// same console/portal and services the CLIProxyAPI plugin serves (Portal
// API v2 under /api/, the viewer under /), always behind the console key.
func consolePortal(cfg config.Config, pub *public, key access.Key, c consoleParts) (http.Handler, error) {
	var reader inspector.Reader = c.store
	if !cfg.Journal.StoreOriginals {
		reader = inspector.PrivateView{Reader: reader}
	}
	if !cfg.Journal.StoreBodies {
		reader = inspector.MetadataView{Reader: reader}
	}
	status := func() inspector.Status {
		s := inspector.Status{StoreOriginals: cfg.Journal.StoreOriginals, StoreBodies: cfg.Journal.StoreBodies,
			RetentionSeconds: int64(time.Duration(cfg.Journal.TTL).Seconds()), BodyLimitBytes: journal.BodyLimit,
			Dropped: c.writer.Dropped(), DiskBytes: c.store.DiskBytes(), JournalMaintenanceError: c.store.MaintenanceError(), ConsoleAuth: true}
		if pub != nil && pub.acme != nil {
			s.TLS = pub.acme.Status()
		}
		return s
	}
	transport := console.UITransportConfig{Meta: console.Meta{Schema: console.SchemaV1, InstanceID: consoleInstance}, BasePath: "/api/", AssetBasePath: "/",
		Model: console.ModelL, Updates: console.UpdatePoll, PollIntervalMS: 5000}
	svc := inspector.NewServices(consoleInstance, policyctl.HostMITMProxy, reader, status, inspector.WithAlerts(c.detector.Snapshot),
		inspector.WithAnalytics(c.store, cfg.Journal.StoreOriginals, cfg.Journal.StoreBodies), inspector.WithPolicy(c.policy), inspector.WithTransport(transport))
	scheme := "http"
	if pub != nil {
		scheme = "https"
	}
	// The console key is one shared administrator credential: it vouches
	// for "the holder of the console key", with every scope of the L console.
	p, err := portal.New(portal.Config{Transport: transport, Service: svc, ListenerURL: scheme + "://" + cfg.Admin.Listen + "/",
		Local: console.LocalIdentity{Credential: key, Subject: inspector.KeySubject, InstanceID: consoleInstance,
			Grants: []console.Scope{console.ScopeRead, console.ScopeReveal, console.ScopeEdit, console.ScopePromote}}})
	if err != nil {
		return nil, err
	}
	if pub == nil {
		return p, nil
	}
	hsts := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		p.ServeHTTP(w, r)
	})
	return withCADownload(hsts, filepath.Join(cfg.CADir, "mitmproxy-ca-cert.pem")), nil
}
