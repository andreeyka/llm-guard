package inspector

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"github.com/andreeyka/llm-guard/console/journal"
	"strings"

	"github.com/andreeyka/llm-guard/console"
)

// Services implements the transport-neutral console contract (S3) over the
// same wiring as the L HTTP transport: one set of Options configures both, so
// the services and the legacy /api/v1 handlers share journal views, privacy
// filtering, rule control and evaluation.
//
// Every call checks the request schema and instance, then the scopes of its
// operation from console.Routes against the principal installed in the
// context by trusted authentication middleware (console.WithPrincipal).
// Reveal requests additionally need the reveal scope; without it results are
// privacy-filtered. Mutations are compare-and-set on the catalog revision.
type Services struct {
	h        handlers
	instance string
	host     string
	scopes   map[console.Operation][]console.Scope
	ops      map[console.Operation]operation
}

var (
	_ console.JournalReader    = (*Services)(nil)
	_ console.RulesService     = (*Services)(nil)
	_ console.Analytics        = (*Services)(nil)
	_ console.Verdicts         = (*Services)(nil)
	_ console.Health           = (*Services)(nil)
	_ console.MaskStyleControl = (*Services)(nil)
	_ console.Capabilities     = (*Services)(nil)
	_ console.Alerts           = (*Services)(nil)
)

// NewServices builds the services of one console instance. host names the
// host kind reported by Health ("proxy" or "cpa").
func NewServices(instance, host string, reader Reader, status func() Status, opts ...Option) *Services {
	h := handlers{reader: reader, info: status, promote: true, eval: nil, transport: DefaultTransport(), replaySlots: make(chan struct{}, maxReplays)}
	h.transport.InstanceID = instance
	for _, o := range opts {
		o(&h)
	}
	if h.eval == nil {
		h.eval = newUnavailableEvaluation()
	}
	s := &Services{h: h, instance: instance, host: host, scopes: map[console.Operation][]console.Scope{}}
	for _, r := range console.Routes {
		s.scopes[r.Operation] = r.RequiredScopes
	}
	s.ops = s.operations()
	return s
}

// authorize checks meta and the operation's scopes, plus extra scopes such as
// reveal, and returns the principal.
func (s *Services) authorize(ctx context.Context, meta console.Meta, op console.Operation, extra ...console.Scope) (console.Principal, error) {
	if err := console.CheckMeta(meta, s.instance); err != nil {
		return console.Principal{}, err
	}
	p, err := console.PrincipalFromContext(ctx)
	if err != nil {
		return p, err
	}
	if p.InstanceID != s.instance {
		return p, console.Fail(console.ErrForbidden, "principal of another console instance")
	}
	return p, p.Allows(append(append([]console.Scope(nil), s.scopes[op]...), extra...)...)
}

func (s *Services) meta() console.Meta {
	return console.Meta{Schema: console.SchemaV1, InstanceID: s.instance}
}

func has(p console.Principal, scope console.Scope) bool { return p.Allows(scope) == nil }

func revealScope(reveal bool) []console.Scope {
	if reveal {
		return []console.Scope{console.ScopeReveal}
	}
	return nil
}

// Page sizes follow the contract: default 50, at most 500. A store may return
// a shorter page and a cursor to continue.
const (
	defaultPage = 50
	maxPage     = 500
)

func pageLimit(q console.PageQuery, store int) (int, error) {
	switch {
	case q.Limit < 0 || q.Limit > maxPage:
		return 0, console.Fail(console.ErrInvalid, "limit must be between 1 and 500")
	case q.Limit == 0:
		return min(defaultPage, store), nil
	}
	return min(q.Limit, store), nil
}

// Cursors are opaque and bound to the instance and the query that made them:
// a cursor of another instance, filter or listing is invalid.
func (s *Services) cursor(scope, inner string) string {
	if inner == "" {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(s.cursorKey(scope) + "\x00" + inner))
}

// cursorKey binds a cursor to the instance and the query that made it.
func (s *Services) cursorKey(scope string) string {
	sum := sha256.Sum256([]byte(s.instance + "\x00" + scope))
	return hex.EncodeToString(sum[:12])
}

func (s *Services) uncursor(scope, cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	key, inner, ok := strings.Cut(string(raw), "\x00")
	if err != nil || !ok || key != s.cursorKey(scope) || inner == "" {
		return "", console.Fail(console.ErrInvalid, "invalid cursor")
	}
	return inner, nil
}

// auditID names one audited change for correlation in logs and responses.
func auditID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// mapped turns errors of the moved packages into contract errors. Anything
// unknown stays unavailable without leaking its text.
func mapped(err error) error {
	if err == nil {
		return nil
	}
	var se *console.ServiceError
	if errors.As(err, &se) {
		return err
	}
	for _, known := range []error{console.ErrInvalid, console.ErrUnauthenticated, console.ErrForbidden, console.ErrNotFound,
		console.ErrConflict, console.ErrUnavailable, console.ErrBudget, console.ErrUnsupportedSchema, console.ErrNotImplemented} {
		if errors.Is(err, known) {
			return err
		}
	}
	if errors.Is(err, journal.ErrKeyUnavailable) {
		return console.Fail(console.ErrUnavailable, "journal encryption key unavailable")
	}
	if errors.Is(err, journal.ErrCorrupt) {
		return console.Fail(console.ErrUnavailable, "journal encrypted data authentication failed")
	}
	if journalMissing(err) {
		return console.Fail(console.ErrNotFound, "record missing")
	}
	if p, ok := ruleError(err); ok {
		return p
	}
	if evaluationError(err) != nil {
		return evaluationError(err)
	}
	return console.Fail(console.ErrUnavailable, "service unavailable")
}
