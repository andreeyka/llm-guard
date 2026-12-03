package inspector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/andreeyka/llm-guard/console"
)

// maxContractBody is the contract's limit on a request JSON document.
const maxContractBody = 2 << 20

type operation struct {
	route console.Route
	call  func(ctx context.Context, decode func(any) error) (any, error)
}

func bind[Req, Resp any](f func(context.Context, Req) (Resp, error)) func(context.Context, func(any) error) (any, error) {
	return func(ctx context.Context, decode func(any) error) (any, error) {
		var req Req
		if err := decode(&req); err != nil {
			return nil, err
		}
		return f(ctx, req)
	}
}

// operations binds every service operation of the manifest. Session and
// ticket operations belong to identity adapters, not to these services.
func (s *Services) operations() map[console.Operation]operation {
	calls := map[console.Operation]func(context.Context, func(any) error) (any, error){
		console.OpHealthStatus: bind(s.Status), console.OpAlertsList: bind(s.Alerts), console.OpCapabilitiesGet: bind(s.Capabilities),
		console.OpJournalStats: bind(s.RequestSizeStats), console.OpJournalFacets: bind(s.Facets), console.OpJournalFlows: bind(s.Flows),
		console.OpJournalFlow: bind(s.Flow), console.OpJournalBody: bind(s.Body), console.OpJournalConversation: bind(s.Conversation),
		console.OpJournalHits: bind(s.Hits), console.OpJournalRuleVersion: bind(s.RuleVersion), console.OpJournalSnippet: bind(s.HitSnippet),
		console.OpAnalyticsRule: bind(s.RuleAnalytics), console.OpAnalyticsReport: bind(s.Report), console.OpAnalyticsCosts: bind(s.Costs),
		console.OpVerdictsSet: bind(s.SetVerdict), console.OpVerdictsList: bind(s.MarkedValues),

		console.OpPolicyGet: bind(s.Policy), console.OpPolicyModeSet: bind(s.SetMode), console.OpPolicySecuritySet: bind(s.SetSecurity),
		console.OpPolicyProfileActivate: bind(s.ActivateProfile), console.OpPolicyProfileSave: bind(s.SaveProfile),
		console.OpPolicyProfileDelete: bind(s.DeleteProfile), console.OpPolicyRoutesSet: bind(s.SetRoutes),
		console.OpPolicyRevisions: bind(s.Revisions), console.OpPolicyRevisionDiff: bind(s.RevisionDiff), console.OpPolicyRollback: bind(s.Rollback),
		console.OpPolicyExport: bind(s.Export), console.OpPolicyImport: bind(s.Import),
		console.OpRuleSetsList: bind(s.RuleSets), console.OpRuleSetsUpsert: bind(s.UpsertRuleSet), console.OpRuleSetsDelete: bind(s.DeleteRuleSet),
		console.OpRuleSetsCheck: bind(s.CheckRuleSets), console.OpRuleSetsPreview: bind(s.PreviewRuleSet), console.OpRuleSetsApply: bind(s.ApplyRuleSet),
		console.OpRuleSetsRollback: bind(s.RollbackRuleSet), console.OpRuleSetsManifest: bind(s.RuleSetManifest),
		console.OpRulesCatalog: bind(s.Catalog), console.OpRulesGroupAction: bind(s.SetGroupAction), console.OpRulesAction: bind(s.SetRuleAction),
		console.OpRulesHealth: bind(s.RulesHealth), console.OpRulesGroupMask: bind(s.SetGroupMask), console.OpRulesMask: bind(s.SetRuleMask),
		console.OpRulesDetail: bind(s.RuleDetail), console.OpRulesPlayground: bind(s.Playground),
		console.OpBuilderMeta: bind(s.BuilderMeta), console.OpBuilderList: bind(s.CustomRules), console.OpBuilderGet: bind(s.CustomRule),
		console.OpBuilderPreview: bind(s.PreviewCustomRule), console.OpBuilderBacktest: bind(s.BacktestCustomRule),
		console.OpBuilderSave: bind(s.SaveCustomRule), console.OpBuilderDelete: bind(s.DeleteCustomRule),
		console.OpExceptionsList: bind(s.Exceptions), console.OpExceptionsSave: bind(s.SaveException), console.OpExceptionsDelete: bind(s.DeleteException),
	}
	out := map[console.Operation]operation{}
	for _, r := range console.Routes {
		if c, ok := calls[r.Operation]; ok {
			out[r.Operation] = operation{route: r, call: c}
		}
	}
	return out
}

// Call runs one operation in-process: query fields and the JSON body decode
// into the operation's typed request; the response is its typed DTO. Service
// errors become a Problem; the error result is for a broken envelope only.
func (s *Services) Call(ctx context.Context, req console.OperationRequest) (console.OperationResponse, error) {
	op, ok := s.ops[req.Operation]
	if !ok {
		p, _ := console.ProblemFor(console.Fail(console.ErrNotFound, "unknown operation"))
		return console.OperationResponse{Meta: s.meta(), Problem: &p}, nil
	}
	out, err := op.call(ctx, func(into any) error { return decodeOperation(op.route, req.Query, req.Body, into) })
	if err != nil {
		p, _ := console.ProblemFor(err)
		return console.OperationResponse{Meta: s.meta(), Problem: &p}, nil
	}
	body, err := json.Marshal(out)
	if err != nil {
		return console.OperationResponse{}, err
	}
	return console.OperationResponse{Meta: s.meta(), Body: body}, nil
}

var _ console.UITransport = (*Services)(nil)

// decodeOperation fills a request DTO: GET from the manifest's query fields
// only; other methods from a strict JSON body plus their path identifiers in
// the query. An identifier given twice with different values is refused.
func decodeOperation(r console.Route, query map[string][]string, body json.RawMessage, into any) error {
	allowed := map[string]bool{}
	for _, q := range r.Query {
		allowed[q] = true
	}
	for k := range query {
		if !allowed[k] {
			return &console.ServiceError{Kind: console.ErrInvalid, Field: k, Message: "unknown query parameter"}
		}
	}
	if r.Method == http.MethodGet {
		if len(bytes.TrimSpace(body)) > 0 {
			return console.Fail(console.ErrInvalid, "GET has no body")
		}
	} else {
		if len(body) > maxContractBody {
			return console.Fail(console.ErrInvalid, "request body too large")
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(into); err != nil {
			return console.Fail(console.ErrInvalid, "invalid JSON body")
		}
		var extra json.RawMessage
		if err := dec.Decode(&extra); err != io.EOF {
			return console.Fail(console.ErrInvalid, "one JSON document expected")
		}
	}
	v := reflect.ValueOf(into).Elem()
	for name, values := range query {
		if adapt, ok := pathAdapters[r.Operation]; ok && name == adapt.param {
			if len(values) != 1 || values[0] == "" {
				return &console.ServiceError{Kind: console.ErrInvalid, Field: name, Message: "one nonempty value expected"}
			}
			if err := adapt.set(into, values[0]); err != nil {
				return &console.ServiceError{Kind: console.ErrInvalid, Field: name, Message: err.Error()}
			}
			continue
		}
		f, ok := fieldByJSON(v, name)
		if !ok {
			return &console.ServiceError{Kind: console.ErrInvalid, Field: name, Message: "unknown query parameter"}
		}
		if err := setQuery(f, values, r.Method != http.MethodGet); err != nil {
			return &console.ServiceError{Kind: console.ErrInvalid, Field: name, Message: err.Error()}
		}
	}
	return nil
}

// pathAdapter maps a query identifier whose DTO field is not a top-level
// field of the same name: a verdict names its rule inside the verdict. A body value that differs from
// the query is a conflict, never silently overridden.
type pathAdapter struct {
	param string
	set   func(into any, value string) error
}

var errConflict = errors.New("given in query and body with different values")

var pathAdapters = map[console.Operation]pathAdapter{
	console.OpVerdictsSet: {param: "rule", set: func(into any, rule string) error {
		req := into.(*console.VerdictRequest)
		if req.Verdict.Rule != "" && req.Verdict.Rule != rule {
			return errConflict
		}
		req.Verdict.Rule = rule
		return nil
	}},
}

func fieldByJSON(v reflect.Value, name string) (reflect.Value, bool) {
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Anonymous {
			if found, ok := fieldByJSON(v.Field(i), name); ok {
				return found, true
			}
			continue
		}
		if tag, _, _ := strings.Cut(f.Tag.Get("json"), ","); tag == name {
			return v.Field(i), true
		}
	}
	return reflect.Value{}, false
}

func setQuery(f reflect.Value, values []string, merge bool) error {
	if f.Kind() == reflect.Slice {
		if merge && f.Len() > 0 {
			return errors.New("given twice")
		}
		f.Set(reflect.ValueOf(append([]string(nil), values...)).Convert(f.Type()))
		return nil
	}
	if len(values) != 1 {
		return errors.New("repeated parameter")
	}
	raw := values[0]
	if merge && !f.IsZero() {
		if f.Kind() == reflect.String && f.String() == raw {
			return nil
		}
		return errConflict
	}
	switch f.Kind() {
	case reflect.String:
		f.SetString(raw)
	case reflect.Bool:
		switch raw {
		case "true", "1":
			f.SetBool(true)
		case "false", "0":
		default:
			return errors.New("expected true or false")
		}
	case reflect.Int, reflect.Int64:
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return errors.New("expected an integer")
		}
		f.SetInt(n)
	case reflect.Uint32:
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return errors.New("expected an unsigned integer")
		}
		f.SetUint(n)
	case reflect.Pointer:
		if f.Type().Elem().Kind() != reflect.Int {
			return errors.New("unsupported parameter")
		}
		n, err := strconv.Atoi(raw)
		if err != nil {
			return errors.New("expected an integer")
		}
		f.Set(reflect.ValueOf(&n))
	default:
		return errors.New("unsupported parameter")
	}
	return nil
}

// Authenticator turns request credentials into a verified principal. For
// model L it wraps console.LocalIdentity; M and S adapters bring their own.
type Authenticator func(*http.Request) (console.Principal, error)

// BearerL authenticates "Authorization: Bearer <console key>" against the
// local identity, loopback included.
func BearerL(id console.LocalIdentity) Authenticator {
	return func(r *http.Request) (console.Principal, error) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
			return console.Principal{}, console.ErrUnauthenticated
		}
		return id.Authenticate(r.Context(), console.Credentials{Model: console.ModelL, Credential: strings.TrimSpace(token), InstanceID: id.InstanceID})
	}
}

// ContractHandler serves the contract wire (S3 manifest routes, typed DTOs,
// ErrorResponse) for the listener surface under base, which must be a valid
// mount path. Only session-authenticated operations the services provide are
// registered; session and ticket endpoints belong to identity adapters.
func (s *Services) ContractHandler(base string, authenticate Authenticator) (http.Handler, error) {
	cfg := s.h.transport
	cfg.BasePath = base
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	for _, op := range s.ops {
		if op.route.Authentication != console.AuthSession || !hasSurface(op.route, console.SurfaceListener) || !s.installed(op.route.Operation) {
			continue
		}
		mux.HandleFunc(op.route.Method+" "+base+op.route.Path, s.serveOperation(op, authenticate))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	}), nil
}

func (s *Services) serveOperation(op operation, authenticate Authenticator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fail := func(err error) {
			p, status := console.ProblemFor(err)
			if status == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", `Bearer realm="llm-guard"`)
			}
			writeJSON(w, status, console.ErrorResponse{Meta: s.meta(), Error: p})
		}
		principal, err := authenticate(r)
		if err != nil {
			fail(console.ErrUnauthenticated)
			return
		}
		ctx, err := console.WithPrincipal(r.Context(), principal)
		if err != nil {
			fail(err)
			return
		}
		ctx = console.WithRemoteAddress(ctx, r.RemoteAddr)
		var body []byte
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !sameOrigin(r) {
				fail(console.Fail(console.ErrForbidden, "cross-site request"))
				return
			}
			media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || media != "application/json" {
				fail(&console.ServiceError{Kind: console.ErrInvalid, Field: "content_type", Message: "application/json is required"})
				return
			}
			body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxContractBody))
			if err != nil {
				fail(console.Fail(console.ErrInvalid, "request body too large"))
				return
			}
		}
		out, err := op.call(ctx, func(into any) error { return decodeOperation(op.route, r.URL.Query(), body, into) })
		if err != nil {
			if _, status := console.ProblemFor(err); status >= 500 && !errors.Is(err, console.ErrNotImplemented) {
				slog.Warn("console operation failed", "operation", op.route.Operation, "error", err)
			}
			fail(err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
