// Package endpoints matches registered AI operations without changing the forwarded URL.
package endpoints

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/andreeyka/llm-guard/engine/domain"
	"gopkg.in/yaml.v3"
)

//go:embed builtin.yaml
var Builtin embed.FS

// CompatibleID identifies accepted requests without a catalog endpoint.
const CompatibleID = "compatible"

type Entry struct {
	ID      string            `yaml:"id"`
	URL     string            `yaml:"url"`
	Format  domain.WireFormat `yaml:"format,omitempty"`
	Support string            `yaml:"support,omitempty"`
	// WebSocket names the protocol of the registry's websocket section that
	// a WebSocket session to this operation speaks. Without it an upgrade is
	// refused (websocket_unsupported) under on_unsupported.
	WebSocket string `yaml:"websocket,omitempty"`
}

// Compatible is a path that AI gateways serve on any host, such as an
// OpenAI-compatible /v1/chat/completions. A POST to it is protected like a
// registered endpoint: it is masked, or refused under on_unsupported.
type Compatible struct {
	ID        string            `yaml:"id"`
	Path      string            `yaml:"path"`
	Format    domain.WireFormat `yaml:"format"`
	WebSocket string            `yaml:"websocket,omitempty"`
}

// WebSocket describes a message protocol carried by WebSocket sessions to
// registered operations: which client messages are masked, which pass and
// which server events end the answer to a masked message. A message whose
// type the protocol does not name is refused.
type WebSocket struct {
	ID     string            `yaml:"id"`
	Format domain.WireFormat `yaml:"format"`
	// TypeField is the top-level JSON member that names the type of every
	// message, in both directions.
	TypeField string `yaml:"type_field"`
	// Client maps a client message type to its action: WebSocketMask (the
	// message is one request of Format, masked as a streaming generation),
	// WebSocketContinue (masked the same way, and when it names no parent it
	// continues the last response of the session) or WebSocketForward (it
	// carries no model text and passes as is).
	Client map[string]string `yaml:"client"`
	// End lists the server event types that end the answer to a masked message.
	End []string `yaml:"end"`
	// RetainsResponses states that the provider keeps every response of the
	// session for a continuation, whatever the request's store member says.
	RetainsResponses bool `yaml:"retains_responses,omitempty"`
}

// Client message actions of a WebSocket protocol.
const (
	WebSocketMask     = "mask"
	WebSocketContinue = "continue"
	WebSocketForward  = "forward"
)

// Ends reports whether a server event type ends the answer to a masked message.
func (w WebSocket) Ends(typ string) bool { return slices.Contains(w.End, typ) }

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
}

// WebSocket returns the protocol an entry's WebSocket sessions speak.
func (c *Catalog) WebSocket(e Entry) (WebSocket, bool) {
	w, ok := c.websockets[e.WebSocket]
	return w, ok && e.WebSocket != ""
}

func (c *Catalog) Entries() []Entry {
	entries := make([]Entry, len(c.routes))
	for i, r := range c.routes {
		entries[i] = r.entry
	}
	return entries
}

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
			if file.IsDir() || !strings.HasSuffix(file.Name(), ".yaml") {
				continue
			}
			raw, err := fs.ReadFile(layer, file.Name())
			if err != nil {
				return nil, err
			}
			var doc struct {
				Endpoints  []Entry      `yaml:"endpoints"`
				Compatible []Compatible `yaml:"compatible"`
				Normalize  []string     `yaml:"path_normalize"`
				Methods    []string     `yaml:"uninspected_methods"`
				WebSocket  []WebSocket  `yaml:"websocket"`
				// Credentials names the sources of the provider credential.
				Credentials *CredentialPolicy `yaml:"credentials"`
			}
			d := yaml.NewDecoder(bytes.NewReader(raw))
			d.KnownFields(true)
			if err = d.Decode(&doc); err != nil {
				return nil, fmt.Errorf("%s: %w", file.Name(), err)
			}
			if !errors.Is(d.Decode(new(any)), io.EOF) || doc.Endpoints == nil && doc.Compatible == nil && doc.Normalize == nil && doc.Methods == nil && doc.WebSocket == nil && doc.Credentials == nil {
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
				case domain.WireFormatOpenAIChat, domain.WireFormatOpenAIResponses, domain.WireFormatClaude, domain.WireFormatGemini:
				default:
					return nil, fmt.Errorf("%s: compatible paths need a known format, not %q", p.ID, p.Format)
				}
				if !strings.HasPrefix(p.Path, "/") || strings.ContainsAny(p.Path, "?#") {
					return nil, fmt.Errorf("%s: expected an absolute path without query or fragment", p.ID)
				}
				r, err := compile(Entry{ID: p.ID, URL: "http://compatible.invalid" + p.Path, Format: p.Format, Support: "supported", WebSocket: p.WebSocket})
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
			for _, e := range doc.Endpoints {
				if e.ID == "" || ids[e.ID] {
					return nil, fmt.Errorf("missing or duplicate endpoint id %q", e.ID)
				}
				ids[e.ID] = true
				if e.Format == "" {
					e.Format = "auto"
				}
				if e.Support == "" {
					e.Support = "supported"
				}
				switch e.Format {
				case "auto", domain.WireFormatOpenAIChat, domain.WireFormatOpenAIResponses, domain.WireFormatClaude, domain.WireFormatGemini:
				default:
					return nil, fmt.Errorf("%s: unknown endpoint format %q", e.ID, e.Format)
				}
				if e.Support != "supported" && e.Support != "unsupported" {
					return nil, fmt.Errorf("%s: invalid operation support", e.ID)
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
	}
	switch w.Format {
	case domain.WireFormatOpenAIChat, domain.WireFormatOpenAIResponses, domain.WireFormatClaude, domain.WireFormatGemini:
	default:
		return fmt.Errorf("unknown format %q", w.Format)
	}
	masks := false
	for typ, action := range w.Client {
		switch {
		case typ == "":
			return errors.New("empty client message type")
		case action == WebSocketMask || action == WebSocketContinue:
			masks = true
		case action != WebSocketForward:
			return fmt.Errorf("client message %q: unknown action %q", typ, action)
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
