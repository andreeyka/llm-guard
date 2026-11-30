package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/inspector"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/portal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"syscall"
	"time"
)

type key string

func (k key) Match(s string) bool    { return s == string(k) }
func (k key) Derive(s string) []byte { h := sha256.Sum256([]byte(string(k) + s)); return h[:] }
func main() {
	dir := os.Getenv("PORTAL_BROWSER_DIR")
	if dir == "" {
		panic("PORTAL_BROWSER_DIR is required")
	}
	os.MkdirAll(dir, 0700)
	store, e := journal.Open(dir+"/journal", time.Hour, time.Now)
	must(e)
	m, e := rulesmgr.New(dir+"/rules", true)
	must(e)
	spec := m.Snapshot().Spec()
	spec.Budget = engine.DefaultBudget()
	spec.Mode = engine.ObserveMode
	policy, e := engine.Compile(context.Background(), spec)
	must(e)
	eng, e := engine.New(policy, engine.Options{}, engine.Dependencies{})
	must(e)
	eval := evaluation.New(eng, engine.Compile)
	now := time.Now()
	must(store.Put(context.Background(), journal.Record{ID: "fixture", Status: "masked", Endpoint: "openai", Format: "openai-chat", Method: "POST", Started: now, Finished: now, Revision: m.Snapshot().Revision, RequestFindings: new(int64(1)), OriginalRequest: journal.Body{Available: true, Text: `{"messages":[{"role":"user","content":"ada@lab.test"}]}`}, Hits: []journal.Hit{{ID: "hit", RuleID: "email", Original: "ada@lab.test", Direction: "request"}}}))
	status := func() inspector.Status {
		return inspector.Status{StoreOriginals: true, StoreBodies: true, RetentionSeconds: 3600, ConsoleAuth: true}
	}
	opts := []inspector.Option{inspector.WithRuleControl(m), inspector.WithSnapshots(m.Snapshot), inspector.WithRuleStatus(m.Status), inspector.WithEvaluation(eval), inspector.WithAnalytics(store, true, true)}
	h := inspector.NewHandler(inspector.WithCatalog(store, m), status, opts...)
	local := httptest.NewTLSServer(inspector.RequireKey(h, key("fixture-console-key"), time.Now, console.SessionPolicy{}))
	defer local.Close()
	defer store.Close()
	defer eng.Close(context.Background())
	mc := httptest.NewUnstartedServer(nil)
	s := httptest.NewUnstartedServer(nil)
	origin := "https://" + s.Listener.Addr().String()
	mcOrigin := "https://" + mc.Listener.Addr().String()
	b, e := portal.NewBroker(portal.BrokerConfig{InstanceID: "fixture", Origin: origin, Grants: []console.Scope{console.ScopeRead, console.ScopeReveal}})
	must(e)
	svc := inspector.NewServices("fixture", "cpa", inspector.WithCatalog(store, m), status, opts...)
	pc := portal.Config{Transport: console.UITransportConfig{Meta: console.Meta{Schema: 1, InstanceID: "fixture"}, Model: console.ModelS, BasePath: "/api/v1/", AssetBasePath: "/console/"}, Service: svc, Broker: b, ListenerURL: origin + "/console/", MCOrigins: []string{mcOrigin}, ManagementOrigin: mcOrigin}
	sp, e := portal.New(pc)
	must(e)
	s.Config.Handler = sp
	s.StartTLS()
	pc.Transport.Model = console.ModelM
	pc.Transport.BasePath = console.DefaultManagementBasePath
	pc.Transport.AssetBasePath = "/portal/"
	mp, e := portal.New(pc)
	must(e)
	a, e := mp.CPA(6)
	must(e)
	principal := console.Principal{Subject: "fixture-admin", Model: console.ModelM, InstanceID: "fixture", Scopes: []console.Scope{console.ScopeRead, console.ScopeReveal}}
	mc.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<!doctype html><title>MC fixture</title><h1>MC bridge fixture</h1><iframe id="portal" src="%s/console/" sandbox="allow-scripts allow-same-origin allow-forms" referrerpolicy="no-referrer" style="display:none;width:100%%;height:800px"></iframe><pre id="status"></pre><script>const frame=document.getElementById('portal');let lastTicket;addEventListener('message',async e=>{if(e.source!==frame.contentWindow||e.origin!==%q)return;if(e.data.type==='llmguard.console.ready'){const binding={audience:'llm-guard-console',instance_id:'fixture',origin:%q,nonce:e.data.nonce};const response=await fetch('/v0/management/llm-guard/ticket',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer fixture-management-key'},body:JSON.stringify({schema:1,instance_id:'fixture',binding,scopes:['read','reveal']})});lastTicket=await response.json();frame.contentWindow.postMessage({type:'llmguard.console.ticket',...lastTicket},%q)}if(e.data.type==='llmguard.console.status'){document.getElementById('status').textContent=e.data.status;if(e.data.status==='ready')frame.style.display='block'}});</script>`, origin, origin, origin, origin)
			return
		}
		if len(r.URL.Path) >= 8 && r.URL.Path[:8] == "/portal/" {
			a.Resource(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer fixture-management-key" {
			http.Error(w, "unauthorized", 401)
			return
		}
		a.Management(w, r, principal)
	})
	mc.StartTLS()
	out, _ := json.Marshal(map[string]string{"l": local.URL + "/", "s": s.URL + "/console/", "mc": mc.URL + "/", "m": mc.URL + "/portal/index.html"})
	os.WriteFile(dir+"/urls.json", out, 0600)
	fmt.Println(string(out))
	defer mc.Close()
	defer s.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
}
func must(e error) {
	if e != nil {
		panic(e)
	}
}
