// Package endpoints matches registered AI operations without changing the forwarded URL.
package endpoints

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"gopkg.in/yaml.v3"
)

//go:embed builtin.yaml
var Builtin embed.FS

// CompatibleID identifies accepted requests without a catalog endpoint.
const CompatibleID = "compatible"

// Entry is a registered operation of a provider. Its host becomes a
// provider host: there, a request with a body or a WebSocket upgrade to an
// operation the registry does not list is refused (unregistered_operation)
// unless uninspected_operations names it.
type Entry struct {
	ID     string        `yaml:"id"`
	URL    string        `yaml:"url"`
	Format engine.Format `yaml:"format,omitempty"`
	// Stream marks operations whose responses stream even without a body flag.
	Stream bool `yaml:"stream,omitempty"`
	// Operation is what the request asks of the provider (engine.Operation):
	// generate (default) is masked and its response restored; count_tokens,
	// complete, embed and store are masked and their responses delivered as
	// sent.
	Operation engine.Operation `yaml:"operation,omitempty"`
	// Support is supported (default), unsupported (refused under
	// on_unsupported) or files: an upload or batch whose file content the
	// proxy cannot read, refused unless the file_operations policy allows it.
	Support string `yaml:"support,omitempty"`
	// WebSocket names the protocol of the registry's websocket section that
	// a WebSocket session to this operation speaks. Without it an upgrade is
	// refused (websocket_unsupported) under on_unsupported.
	WebSocket string `yaml:"websocket,omitempty"`
	// Telemetry marks provider telemetry/analytics endpoints governed by the
	// runtime telemetry policy (mask, drop, block). Functional store operations
	// (conversations, cloud tasks, onboarding, feature flags) leave this false.
	Telemetry bool `yaml:"telemetry,omitempty"`
}

// Compatible is a path that AI gateways serve on any host, such as an
// OpenAI-compatible /v1/chat/completions. A POST to it is protected like a
// registered endpoint: it is masked, or refused under on_unsupported.
type Compatible struct {
	ID        string           `yaml:"id"`
	Path      string           `yaml:"path"`
	Format    engine.Format    `yaml:"format"`
	Operation engine.Operation `yaml:"operation,omitempty"`
	WebSocket string           `yaml:"websocket,omitempty"`
	Stream    bool             `yaml:"stream,omitempty"`
}

// Uninspected is an operation on a provider host that carries no user data,
// such as listing models: it passes uninspected with one of its methods,
// with or without a body, instead of being refused as unregistered.
type Uninspected struct {
	ID      string   `yaml:"id"`
	URL     string   `yaml:"url"`
	Methods []string `yaml:"methods"`
}

// UnregisteredID is the journal endpoint of a refused operation on a provider
// host that the registry does not list.
const UnregisteredID = "unregistered"

// Values of Entry.Support.
const (
	SupportSupported   = "supported"
	SupportUnsupported = "unsupported"
	SupportFiles       = "files"
)

// WebSocket describes a message protocol carried by WebSocket sessions to
// registered operations: which client messages are masked, which pass and
// which server events end the answer to a masked message. A message whose
// type the protocol does not name is refused.
type WebSocket struct {
	ID     string        `yaml:"id"`
	Format engine.Format `yaml:"format"`
	// TypeField is the top-level JSON member that names the type of every
	// message, in both directions.
	TypeField string `yaml:"type_field"`
	// Client maps a client message type to what the relay does with it.
	Client map[string]ClientMessage `yaml:"client"`
	// End lists the server event types that end the answer to a masked message.
	End []string `yaml:"end"`
	// TurnWait bounds how long a masked message that arrives while the
	// answer before it is still streaming waits for that answer to end
	// (a create right after an interrupt); zero refuses it at once.
	TurnWait time.Duration `yaml:"turn_wait,omitempty"`
	// RetainsResponses states that the provider keeps every response of the
	// session for a continuation, whatever the request's store member says.
	RetainsResponses bool `yaml:"retains_responses,omitempty"`
}

// ClientMessage is the action for one client message type: WebSocketMask
// (the message is one request of the protocol's format, masked as a
// streaming generation), WebSocketContinue (masked the same way, and when it
// names no parent it continues the last response of the session) or
// WebSocketForward (it carries no model text and passes as is, but only when
// every member besides the type is one Members admits, of its kind).
type ClientMessage struct {
	Action  string            `yaml:"action"`
	Members map[string]string `yaml:"members,omitempty"`
}

// Client message actions of a WebSocket protocol.
const (
	WebSocketMask     = "mask"
	WebSocketContinue = "continue"
	WebSocketForward  = "forward"
)

// Kinds of a member a forwarded message may carry. None holds free text:
// an id is a short token of letters, digits and . _ : -.
const (
	MemberID      = "id"
	MemberBoolean = "boolean"
	MemberNumber  = "number"
)

// Forwardable reports whether a forwarded message of type typ consists only
// of the type member and members its allowlist admits, each once and of its
// kind. The message is one JSON object, as the relay read it.
func (w WebSocket) Forwardable(typ string, data []byte) bool {
	m, ok := w.Client[typ]
	if !ok || m.Action != WebSocketForward {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		key, _ := t.(string)
		if err != nil || seen[strings.ToLower(key)] {
			return false
		}
		seen[strings.ToLower(key)] = true
		v, err := d.Token()
		if err != nil {
			return false
		}
		kind := m.Members[key]
		if key == w.TypeField {
			kind = MemberID
		}
		if !memberOfKind(kind, v) {
			return false
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

// memberOfKind reports whether a scalar JSON token is of a member kind; an
// object or array is of none.
func memberOfKind(kind string, v json.Token) bool {
	switch kind {
	case MemberID:
		s, ok := v.(string)
		return ok && len(s) > 0 && len(s) <= 128 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-") == ""
	case MemberBoolean:
		_, ok := v.(bool)
		return ok
	case MemberNumber:
		_, ok := v.(json.Number)
		return ok
	}
	return false
}

// Ends reports whether a server event type ends the answer to a masked message.
func (w WebSocket) Ends(typ string) bool { return slices.Contains(w.End, typ) }

// Catalog is the endpoint registry loaded from YAML layers: registered
// provider operations, compatible paths, uninspected operations and the
// path, method, credential and WebSocket policies. It is read-only after
// [Load].
type Catalog struct {
	routes     []route
	compatible []route
	// normalize is the path_normalize policy: the steps a request path goes
	// through before it is compared with any route of the registry.
	normalize []string
	// uninspected is the uninspected_methods policy: methods that leave a
	// protected operation uninspected when the request has no body.
	uninspected []string
	// credentials is the credentials policy: where a client may present
	// the credential its provider receives.
	credentials CredentialPolicy
	// websockets are the WebSocket protocols by ID.
	websockets map[string]WebSocket
	// operations are the uninspected_operations of provider hosts.
	operations []route
}

// WebSocket returns the protocol an entry's WebSocket sessions speak.
func (c *Catalog) WebSocket(e Entry) (WebSocket, bool) {
	w, ok := c.websockets[e.WebSocket]
	return w, ok && e.WebSocket != ""
}

// Entries returns a copy of the registered endpoints in match order: fewer
// wildcards first, then by ID. Compatible paths are not included.
func (c *Catalog) Entries() []Entry {
	entries := make([]Entry, len(c.routes))
	for i, r := range c.routes {
		entries[i] = r.entry
	}
	return entries
}

// Load builds a catalog from the *.yaml files (excluding *.example.yaml) at
// the root of builtin and then extra; either may be nil. Endpoint IDs must be
// unique across layers, and a later layer replaces a whole policy rather than
// merging into it. It returns an error naming the file or entry for unknown
// fields, invalid entries and overlapping routes.
func Load(builtin, extra fs.FS) (*Catalog, error) {
	c := &Catalog{websockets: make(map[string]WebSocket)}
	ids := make(map[string]bool)
	for _, layer := range []fs.FS{builtin, extra} {
		if layer == nil {
			continue
		}
		files, err := fs.ReadDir(layer, ".")
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			if file.IsDir() || !strings.HasSuffix(file.Name(), ".yaml") || strings.HasSuffix(file.Name(), ".example.yaml") {
				continue
			}
			raw, err := fs.ReadFile(layer, file.Name())
			if err != nil {
				return nil, err
			}
			var doc struct {
				Endpoints  []Entry       `yaml:"endpoints"`
				Operations []Uninspected `yaml:"uninspected_operations"`
				Compatible []Compatible  `yaml:"compatible"`
				Normalize  []string      `yaml:"path_normalize"`
				Methods    []string      `yaml:"uninspected_methods"`
				WebSocket  []WebSocket   `yaml:"websocket"`
				// Credentials names the sources of the provider credential.
				Credentials *CredentialPolicy `yaml:"credentials"`
			}
			d := yaml.NewDecoder(bytes.NewReader(raw))
			d.KnownFields(true)
			if err = d.Decode(&doc); err != nil {
				return nil, fmt.Errorf("%s: %w", file.Name(), err)
			}
			if !errors.Is(d.Decode(new(any)), io.EOF) || doc.Endpoints == nil && doc.Compatible == nil && doc.Normalize == nil && doc.Methods == nil && doc.WebSocket == nil && doc.Credentials == nil && doc.Operations == nil {
				return nil, fmt.Errorf("%s: expected one endpoints document", file.Name())
			}
			if doc.Normalize != nil {
				for _, step := range doc.Normalize {
					if _, ok := pathSteps[step]; !ok {
						return nil, fmt.Errorf("%s: unknown path_normalize step %q", file.Name(), step)
					}
				}
				// A later layer states the whole policy, never a part of it.
				c.normalize = doc.Normalize
			}
			if doc.Methods != nil {
				for _, m := range doc.Methods {
					if m == "" || strings.ContainsFunc(m, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
						return nil, fmt.Errorf("%s: invalid uninspected method %q", file.Name(), m)
					}
				}
				c.uninspected = doc.Methods
			}
			if doc.Credentials != nil {
				if err := doc.Credentials.validate(); err != nil {
					return nil, fmt.Errorf("%s: %w", file.Name(), err)
				}
				c.credentials = *doc.Credentials
			}
			for _, w := range doc.WebSocket {
				if err := w.validate(); err != nil {
					return nil, fmt.Errorf("%s: websocket %q: %w", file.Name(), w.ID, err)
				}
				if _, dup := c.websockets[w.ID]; dup {
					return nil, fmt.Errorf("%s: duplicate websocket protocol %q", file.Name(), w.ID)
				}
				c.websockets[w.ID] = w
			}
			for _, p := range doc.Compatible {
				if p.ID == "" || ids[p.ID] {
					return nil, fmt.Errorf("missing or duplicate endpoint id %q", p.ID)
				}
				ids[p.ID] = true
				switch p.Format {
				case engine.OpenAIChat, engine.OpenAIResponses, engine.Claude, engine.Gemini:
				default:
					return nil, fmt.Errorf("%s: compatible paths need a known format, not %q", p.ID, p.Format)
				}
				if !strings.HasPrefix(p.Path, "/") || strings.ContainsAny(p.Path, "?#") {
					return nil, fmt.Errorf("%s: expected an absolute path without query or fragment", p.ID)
				}
				if p.Operation == "" {
					p.Operation = engine.Generate
				}
				if !p.Operation.Valid() {
					return nil, fmt.Errorf("%s: unknown operation %q", p.ID, p.Operation)
				}
				r, err := compile(Entry{ID: p.ID, URL: "http://compatible.invalid" + p.Path, Format: p.Format, Operation: p.Operation, Support: SupportSupported, WebSocket: p.WebSocket, Stream: p.Stream})
				if err != nil {
					return nil, fmt.Errorf("%s: %w", p.ID, err)
				}
				for _, old := range c.compatible {
					if old.overlaps(r) {
						return nil, fmt.Errorf("overlapping compatible paths %s and %s", old.entry.ID, r.entry.ID)
					}
				}
				c.compatible = append(c.compatible, r)
			}
			for _, o := range doc.Operations {
				if o.ID == "" || ids[o.ID] {
					return nil, fmt.Errorf("missing or duplicate endpoint id %q", o.ID)
				}
				ids[o.ID] = true
				if len(o.Methods) == 0 {
					return nil, fmt.Errorf("%s: an uninspected operation names its methods", o.ID)
				}
				for _, m := range o.Methods {
					if m == "" || strings.ContainsFunc(m, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
						return nil, fmt.Errorf("%s: invalid method %q", o.ID, m)
					}
				}
				r, err := compile(Entry{ID: o.ID, URL: o.URL})
				if err != nil {
					return nil, fmt.Errorf("%s: %w", o.ID, err)
				}
				r.methods = o.Methods
				c.operations = append(c.operations, r)
			}
			for _, e := range doc.Endpoints {
				if e.ID == "" || ids[e.ID] {
					return nil, fmt.Errorf("missing or duplicate endpoint id %q", e.ID)
				}
				ids[e.ID] = true
				if e.Format == "" {
					e.Format = "auto"
				}
				if e.Support == "" {
					e.Support = SupportSupported
				}
				if e.Operation == "" {
					e.Operation = engine.Generate
				}
				if !e.Operation.Valid() {
					return nil, fmt.Errorf("%s: unknown operation %q", e.ID, e.Operation)
				}
				switch e.Format {
				case "auto", engine.OpenAIChat, engine.OpenAIResponses, engine.Claude, engine.Gemini, engine.JSON,
					engine.OTLPLogs, engine.OTLPMetrics, engine.OTLPTraces:
				default:
					return nil, fmt.Errorf("%s: unknown endpoint format %q", e.ID, e.Format)
				}
				if (e.Format == engine.JSON || e.Format == engine.OTLPLogs || e.Format == engine.OTLPMetrics || e.Format == engine.OTLPTraces) && (e.Operation == engine.Generate || e.Operation == engine.Complete) {
					return nil, fmt.Errorf("%s: a json or otlp document has no answer to restore: name its operation (count_tokens, embed, store)", e.ID)
				}
				if e.Support != SupportSupported && e.Support != SupportUnsupported && e.Support != SupportFiles {
					return nil, fmt.Errorf("%s: invalid operation support", e.ID)
				}
				if e.Telemetry {
					if e.Support == SupportFiles {
						return nil, fmt.Errorf("%s: a files endpoint cannot be marked telemetry", e.ID)
					}
					if e.WebSocket != "" {
						return nil, fmt.Errorf("%s: a websocket endpoint cannot be marked telemetry", e.ID)
					}
					if e.Support == SupportSupported && (e.Operation == engine.Generate || e.Operation == engine.Complete) {
						return nil, fmt.Errorf("%s: a telemetry endpoint cannot be a restored operation (%s)", e.ID, e.Operation)
					}
				}
				r, err := compile(e)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", e.ID, err)
				}
				for _, old := range c.routes {
					if old.wildcards == r.wildcards && old.overlaps(r) {
						return nil, fmt.Errorf("overlapping endpoints %s and %s", old.entry.ID, r.entry.ID)
					}
				}
				c.routes = append(c.routes, r)
			}
		}
	}
	// A protocol may come from a later layer than the entries naming it.
	for _, r := range slices.Concat(c.routes, c.compatible) {
		if r.entry.WebSocket == "" {
			continue
		}
		w, ok := c.websockets[r.entry.WebSocket]
		if !ok {
			return nil, fmt.Errorf("%s: unknown websocket protocol %q", r.entry.ID, r.entry.WebSocket)
		}
		if r.entry.Format != "auto" && r.entry.Format != w.Format {
			return nil, fmt.Errorf("%s: websocket protocol %q speaks %s, not %s", r.entry.ID, w.ID, w.Format, r.entry.Format)
		}
	}
	slices.SortFunc(c.routes, func(a, b route) int {
		if a.wildcards != b.wildcards {
			return a.wildcards - b.wildcards
		}
		return strings.Compare(a.entry.ID, b.entry.ID)
	})
	return c, nil
}

func (w WebSocket) validate() error {
	switch {
	case w.ID == "":
		return errors.New("missing id")
	case w.TypeField == "":
		return errors.New("missing type_field")
	case len(w.Client) == 0:
		return errors.New("no client messages")
	case w.TurnWait < 0:
		return errors.New("negative turn_wait")
	}
	switch w.Format {
	case engine.OpenAIChat, engine.OpenAIResponses, engine.Claude, engine.Gemini:
	default:
		return fmt.Errorf("unknown format %q", w.Format)
	}
	masks := false
	for typ, m := range w.Client {
		switch {
		case typ == "":
			return errors.New("empty client message type")
		case m.Action == WebSocketMask || m.Action == WebSocketContinue:
			masks = true
			if m.Members != nil {
				return fmt.Errorf("client message %q: members apply only to forward", typ)
			}
		case m.Action != WebSocketForward:
			return fmt.Errorf("client message %q: unknown action %q", typ, m.Action)
		}
		for name, kind := range m.Members {
			if name == "" || strings.EqualFold(name, w.TypeField) {
				return fmt.Errorf("client message %q: invalid member %q", typ, name)
			}
			if kind != MemberID && kind != MemberBoolean && kind != MemberNumber {
				return fmt.Errorf("client message %q: member %q: unknown kind %q", typ, name, kind)
			}
		}
	}
	if masks && len(w.End) == 0 {
		return errors.New("masked messages need end events")
	}
	for _, typ := range w.End {
		if typ == "" {
			return errors.New("empty end event type")
		}
	}
	return nil
}
