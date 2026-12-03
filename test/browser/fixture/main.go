// This host-only Playwright fixture opens a disposable, synthetic SQLite journal
// and serves it through the Portal API v2 console of the proxy.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/inspector"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"github.com/andreeyka/llm-guard/console/portal"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"llm-guard/internal/access"
)

// fixtureInstance is the instance ID of both fixture consoles.
const fixtureInstance = "fixture"

// fixtureConsoleKey is the synthetic console key of both fixture consoles
// (http://127.0.0.1:19081 and https://127.0.0.1:19443).
const fixtureConsoleKey = "5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed"

// selfSigned issues a throwaway certificate for the keyed console.
func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func run() error {
	dir, err := os.MkdirTemp("", "llm-guard-browser-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	now := time.Now()
	dbDir := filepath.Join(dir, "db")
	db, err := journal.Open(dbDir, time.Hour, time.Now)
	if err != nil {
		return err
	}
	defer db.Close()
	const original = `{"other":"leo@other.test","first":"ёж ada@lab.test","second":"🙂 ada@lab.test повтор ada@lab.test <img src=x>"}`
	const ada = "[dlp:login:7P-l_po_]@[dlp:domain:O88xZYid]"
	const leo = "[dlp:login:abc12345]@[dlp:domain:abc12345]"
	masked := strings.NewReplacer("ada@lab.test", ada, "leo@other.test", leo).Replace(original)
	old := journal.Record{ID: "synthetic", Endpoint: "synthetic.test", Format: "openai-responses", Method: "POST", Path: "/v1/responses", Status: "masked", Revision: "v1", Started: now, Finished: now, Partial: true, OriginalRequest: journal.Body{Text: original, Available: true}, SentRequest: journal.Body{Text: masked, Available: true}, RuleYAML: map[string]string{"email": "id: email\n# synthetic-before-reload"}}
	old.RequestBodyBytes = new(int64(len(original)))
	old.RequestProcessingNS = new(int64(2500 * time.Microsecond))
	old.Started = now.Add(-325 * time.Millisecond)
	for _, entry := range []struct {
		id, path, address, token string
		start, out               int
	}{
		{"other", "/other", "leo@other.test", leo, strings.Index(original, "leo@other.test"), strings.Index(masked, leo)},
		{"first", "/first", "ada@lab.test", ada, strings.Index(original, "ada@lab.test"), strings.Index(masked, ada)},
		{"repeat", "/second", "ada@lab.test", ada, strings.Index(original, "🙂 ") + len("🙂 "), strings.Index(masked, "🙂 ") + len("🙂 ")},
		{"second", "/second", "ada@lab.test", ada, strings.LastIndex(original, "ada@lab.test"), strings.LastIndex(masked, ada)},
	} {
		login, domain, _ := strings.Cut(entry.address, "@")
		loginToken, domainToken, _ := strings.Cut(entry.token, "@")
		for _, part := range []struct {
			id, kind, clear, token string
			start, out             int
		}{
			{"login", "email_local_part", login, loginToken, entry.start, entry.out},
			{"domain", "domain_name", domain, domainToken, entry.start + len(login) + 1, entry.out + len(loginToken) + 1},
		} {
			old.Hits = append(old.Hits, journal.Hit{ID: entry.id + "-" + part.id, FlowID: old.ID, Path: entry.path, RuleID: "email", Revision: "v1", Direction: "request", Type: part.kind, Original: part.clear, Replacement: part.token, Start: part.start, End: part.start + len(part.clear), OutputStart: part.out, OutputEnd: part.out + len(part.token)})
		}
	}
	old.RequestFindings = new(int64(len(old.Hits)))
	if err := db.Put(context.Background(), old); err != nil {
		return err
	}
	current := journal.Record{ID: "current", Status: "blocked", Reason: "unsupported_operation", Revision: "v2", Finished: now.Add(time.Second), Started: now, RuleYAML: map[string]string{"email": "id: email\n# synthetic-after-reload"}}
	current.Endpoint, current.Method, current.Path = "synthetic.test", "POST", "/unsupported"
	if err := db.Put(context.Background(), current); err != nil {
		return err
	}
	for _, sample := range []struct {
		id   string
		size int64
	}{{"large", 32 << 20}, {"empty", 0}} {
		record := journal.Record{ID: sample.id, Endpoint: "synthetic.test", Method: "POST", Path: "/" + sample.id, Status: "passed", Started: now, Finished: now, RequestBodyBytes: &sample.size}
		record.RequestProcessingNS = new(int64(0))
		if sample.id == "large" {
			record.Status = "clean"
			record.Started = now.Add(-180 * time.Millisecond)
			record.RequestProcessingNS = new(int64(20 * time.Millisecond))
			record.RequestFindings = new(int64(0))
		}
		if err := db.Put(context.Background(), record); err != nil {
			return err
		}
	}
	expired := journal.Record{ID: "expired", Finished: now.Add(-2 * time.Hour), Started: now.Add(-2 * time.Hour)}
	if err := db.Put(context.Background(), expired); err != nil {
		return err
	}
	safe := old
	safe.ID = "masked"
	safe.Partial = false
	hit := old.Hits[2]
	hit.FlowID, hit.ID, hit.RuleID = safe.ID, "masked-hit", "private-email"
	safe.Hits = []journal.Hit{hit}
	writer := journal.NewWriter(db, false, true)
	if !writer.TryRecord(safe) {
		return fmt.Errorf("fixture queue full")
	}
	if err := writer.Close(); err != nil {
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	reopened, err := journal.Open(dbDir, time.Hour, time.Now)
	if err != nil {
		return err
	}
	defer reopened.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := putDialog(reopened, now); err != nil {
		return err
	}
	// The fixture's policy is the built-in catalog behind the policy control
	// plane, exactly as the proxy serves it (cmd/llm-guard/console.go).
	subs, err := policyctltest.WriteBuiltin(filepath.Join(dir, "rulesets-src"))
	if err != nil {
		return err
	}
	// A grouped rule-set: its group mixes actions (one rule observes) and
	// mask capabilities (two rules have an alias source, one does not).
	people, err := policyctltest.ArtifactFromYAML("people", "People", "1.0.0", []byte(peopleRules))
	if err != nil {
		return err
	}
	people.Groups = []ruleset.GroupMeta{{ID: "people", Title: "People & Logins", Category: ruleset.CategoryPII}}
	more, err := policyctltest.WriteRuleSets(filepath.Join(dir, "rulesets-src"), people)
	if err != nil {
		return err
	}
	subs = append(subs, more...)
	ctl, err := policyctl.Open(ctx, policyctl.Config{DataDir: filepath.Join(dir, "policy"), Bootstrap: policyctl.Bootstrap{RuleSets: subs},
		Host: policyctl.HostCapabilities{HostKind: policyctl.HostMITMProxy, SupportsOnUnsupported: true, SupportsFileOperations: true, SupportsTelemetryPolicy: true, SupportsHostRoutes: true}})
	if err != nil {
		return err
	}
	defer ctl.Close()
	key, err := access.ParseKey("fixture console key", fixtureConsoleKey)
	if err != nil {
		return err
	}
	// Model L always requires the console key. Over plain HTTP the viewer
	// signs in with a bearer key; over HTTPS it trades the key for a cookie.
	consolePortal := func(listen, scheme string) (http.Handler, error) {
		status := func() inspector.Status {
			return inspector.Status{StoreOriginals: true, StoreBodies: true, RetentionSeconds: 3600, BodyLimitBytes: journal.BodyLimit, Dropped: 3,
				DiskBytes: reopened.DiskBytes(), ConsoleAuth: true}
		}
		transport := console.UITransportConfig{Meta: console.Meta{Schema: console.SchemaV1, InstanceID: fixtureInstance}, BasePath: "/api/", AssetBasePath: "/",
			Model: console.ModelL, Updates: console.UpdatePoll, PollIntervalMS: 5000}
		svc := inspector.NewServices(fixtureInstance, policyctl.HostMITMProxy, reopened, status,
			inspector.WithAnalytics(reopened, true, true), inspector.WithPolicy(ctl), inspector.WithTransport(transport))
		return portal.New(portal.Config{Transport: transport, Service: svc, ListenerURL: scheme + "://" + listen + "/",
			Local: console.LocalIdentity{Credential: key, Subject: inspector.KeySubject, InstanceID: fixtureInstance,
				Grants: []console.Scope{console.ScopeRead, console.ScopeReveal, console.ScopeEdit, console.ScopePromote}}})
	}
	plain, err := consolePortal("127.0.0.1:19081", "http")
	if err != nil {
		return err
	}
	srv := http.Server{Addr: "127.0.0.1:19081", Handler: plain}
	go func() { <-ctx.Done(); srv.Close() }()
	cert, err := selfSigned()
	if err != nil {
		return err
	}
	keyed, err := consolePortal("127.0.0.1:19443", "https")
	if err != nil {
		return err
	}
	secure := http.Server{Addr: "127.0.0.1:19443", Handler: keyed, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	go func() { <-ctx.Done(); secure.Close() }()
	go func() {
		if err := secure.ListenAndServeTLS("", ""); err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, "keyed console:", err)
			stop()
		}
	}()
	err = srv.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// peopleRules is the fixture's grouped rule-set.
const peopleRules = `version: 4
rules:
  - id: person_login
    group: people
    title: Person login
    category: PII
    action: enforce
    tags: [username, shell]
    mask: {generator: username}
    pattern: 'login=(?P<v>[a-z]{4,20})'
    layout: {value: v, parts: [{hide: {capture: $value, type: username}}]}
    examples: {match: ['login=adalovelace'], skip: ['login=ab']}
  - id: person_mail
    group: people
    title: Person mail
    category: PII
    action: enforce
    mask: {types: {email_local_part: {generator: username}, domain_name: {generator: domain}}}
    pattern: '(?P<local>[a-z]{3,20})@(?P<domain>people\.test)'
    layout:
      value: $match
      parts:
        - hide: {capture: local, type: email_local_part}
        - literal: '@'
        - hide: {capture: domain, type: domain_name}
  - id: person_badge
    group: people
    title: Person badge
    category: PII
    action: observe
    pattern: 'BADGE-[0-9]{6}'
    layout: {value: $match, parts: [{hide: {capture: $value, type: national_id}}]}
`

// putDialog stores a long masked conversation and older filler exchanges that
// exercise message batches and keyset paging of the exchange list.
func putDialog(db *journal.Store, now time.Time) error {
	const ada = "[dlp:login:7P-l_po_]@[dlp:domain:O88xZYid]"
	var msgs []string
	for i := range 60 {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		msgs = append(msgs, fmt.Sprintf(`{"role":%q,"content":"реплика %d от ada@lab.test"}`, role, i+1))
	}
	msgs = append(msgs, `{"role":"assistant","content":null,"tool_calls":[{"id":"c1","function":{"name":"grep","arguments":"{\"q\":\"ada\"}"}}]}`)
	original := `{"model":"fixture","messages":[{"role":"system","content":"` + strings.Repeat("Длинная инструкция. ", 120) + `"},` + strings.Join(msgs, ",") + `]}`
	sent := strings.ReplaceAll(original, "ada@lab.test", ada)
	dialog := journal.Record{ID: "dialog", Endpoint: "openai-chat", Format: "openai-chat", Method: "POST", Path: "/v1/chat/completions", Status: "masked", Revision: "v2",
		Started: now.Add(500 * time.Millisecond), Finished: now.Add(1500 * time.Millisecond),
		OriginalRequest: journal.Body{Text: original, Available: true}, SentRequest: journal.Body{Text: sent, Available: true},
		ClientResponse: journal.Body{Text: `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`, Available: true}}
	if err := db.Put(context.Background(), dialog); err != nil {
		return err
	}
	for i := range 45 {
		at := now.Add(-time.Duration(10+i) * time.Second)
		r := journal.Record{ID: fmt.Sprintf("bulk-%02d", i), Endpoint: "bulk.test", Format: "openai-responses", Method: "POST", Path: fmt.Sprintf("/bulk/%02d", i), Status: "clean", Started: at, Finished: at}
		if err := db.Put(context.Background(), r); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
