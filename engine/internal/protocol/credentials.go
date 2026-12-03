package protocol

import (
	"encoding/json"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// providerCredentials is the registry of the provider_credential role: a
// value a request addresses to the provider itself, which the provider uses
// to call a service on the client's behalf, like the API key in the
// Authorization header it is sent with. Such a value reaches the provider as
// is and is never read by the rules (masking it would only break the call),
// but it never reaches a journal either: every captured body carries a mark
// in its place (RedactProviderCredentials), and a policy may refuse requests
// that carry one.
//
//   - Claude: the token of a remote MCP server Anthropic connects to
//     (mcp_servers[].authorization_token);
//   - OpenAI Responses: the OAuth token and the headers of a remote MCP tool
//     or connector the provider calls (tools[type=mcp].authorization,
//     .headers.*);
//   - Gemini (Vertex AI): the API key of an external search backend for
//     grounding (tools[].retrieval.externalApi.apiAuth.apiKeyConfig.apiKeyString).
//
// OpenAI Chat Completions hands the provider no such credential.
var providerCredentials = map[domain.WireFormat][]credentialPath{
	domain.WireFormatClaude: {{member: "mcp_servers", path: []string{"authorization_token"}}},
	domain.WireFormatOpenAIResponses: {
		{member: "tools", when: [2]string{"type", "mcp"}, path: []string{"authorization"}},
		{member: "tools", when: [2]string{"type", "mcp"}, path: []string{"headers", "*"}},
	},
	domain.WireFormatGemini: {{member: "tools", path: []string{"retrieval", "externalApi|external_api", "apiAuth|api_auth", "apiKeyConfig|api_key_config", "apiKeyString|api_key_string"}}},
}

// nestedRequests declares request envelopes once for both traversal and
// credential discovery. True denotes a list of requests.
var nestedRequests = map[domain.WireFormat]map[string]bool{
	domain.WireFormatGemini: {"generateContentRequest|generate_content_request": false, "request": false, "requests": true},
}

func nestedMember(format domain.WireFormat, key string) (bool, bool) {
	for f, members := range nestedRequests {
		if format != "" && f != format {
			continue
		}
		for names, list := range members {
			if segmentNames(names, key) {
				return list, true
			}
		}
	}
	return false, false
}

// credentialPath locates credentials in the elements of a top-level member
// that holds a list of objects: path from each element whose member when[0]
// is the string when[1] (every element when unset). A segment lists its
// spellings separated by |; * stands for every member of an object.
type credentialPath struct {
	member string
	when   [2]string
	path   []string
}

// CredentialMark replaces a provider credential in every captured body.
const CredentialMark = `"[provider_credential]"`

// credentialPaths are the paths of a format; an unknown format (a request
// refused before its format was known) gets those of every format.
func credentialPaths(format domain.WireFormat) []credentialPath {
	if paths, ok := providerCredentials[format]; ok || format != "" {
		return paths
	}
	var all []credentialPath
	for _, paths := range providerCredentials {
		all = append(all, paths...)
	}
	return all
}

// credentialNodes returns the credential strings in the value of a
// top-level member. A credential that is not a string is returned as every
// string inside it, so nothing of it escapes the mark.
func credentialNodes(format domain.WireFormat, paths []credentialPath, member string, value any) []*jsonString {
	var nodes []*jsonString
	if list, nested := nestedMember(format, member); nested {
		var values []any
		if list {
			values, _ = jsonArrayItems(value)
		} else {
			values = []any{value}
		}
		for _, v := range values {
			if o, ok := v.(*jsonObject); ok {
				for _, key := range o.keys {
					nodes = append(nodes, credentialNodes(format, paths, key, o.fields[key])...)
				}
			}
		}
		return nodes
	}
	for _, p := range paths {
		if p.member != member {
			continue
		}
		items, _ := jsonArrayItems(value)
		for _, item := range items {
			element, ok := item.(*jsonObject)
			if !ok || p.when[0] != "" && str(element.field(p.when[0])) != p.when[1] {
				continue
			}
			for _, v := range follow(element, p.path) {
				_ = visitStrings(v, func(n *jsonString) error { nodes = append(nodes, n); return nil })
			}
		}
	}
	return nodes
}

// follow returns the values at path below an object.
func follow(v any, path []string) []any {
	if len(path) == 0 {
		return []any{v}
	}
	o, ok := v.(*jsonObject)
	if !ok {
		return nil
	}
	var out []any
	for _, key := range o.keys {
		if path[0] == "*" || segmentNames(path[0], key) {
			out = append(out, follow(o.fields[key], path[1:])...)
		}
	}
	return out
}

func segmentNames(segment, key string) bool {
	for name := range strings.SplitSeq(segment, "|") {
		if name == key {
			return true
		}
	}
	return false
}

// CredentialSpan is the byte range of one credential string literal,
// quotes included.
type CredentialSpan struct{ Start, End int }

// ProviderCredentials locates the provider credentials of a request body.
// Only the top-level members that may hold one are parsed; the others are
// skipped by a linear scan. ok is false when the body is not a JSON object
// whose credentials can be located.
func ProviderCredentials(format domain.WireFormat, body []byte) (spans []CredentialSpan, ok bool) {
	paths := credentialPaths(format)
	if len(paths) == 0 {
		return nil, true
	}
	if !validJSONWire(body) {
		// Nothing can be located in a body that is not JSON: it is kept only
		// when it names no credential at all, escaped names included.
		return nil, !mentionsCredential(paths, body)
	}
	p := spanParser{data: body}
	p.skipSpace()
	if p.pos >= len(body) || body[p.pos] != '{' {
		return nil, true
	}
	p.pos++
	p.skipSpace()
	for p.pos < len(body) && body[p.pos] != '}' {
		start := p.pos
		p.pos = fragmentStringEnd(body, p.pos)
		var key string
		if json.Unmarshal(body[start:p.pos], &key) != nil {
			return nil, false
		}
		p.skipSpace()
		p.pos++ // colon
		p.skipSpace()
		valueStart := p.pos
		p.pos = fragmentValueEnd(body, valueStart)
		if credentialMember(format, paths, key) {
			value, err := parseJSONSpansAtDepth(body[valueStart:p.pos], 1)
			if err != nil {
				return nil, false
			}
			for _, n := range credentialNodes(format, paths, key, value) {
				spans = append(spans, CredentialSpan{valueStart + n.start, valueStart + n.end})
			}
		}
		p.skipSpace()
		if p.pos < len(body) && body[p.pos] == ',' {
			p.pos++
			p.skipSpace()
		}
	}
	return spans, true
}

func mentionsCredential(paths []credentialPath, body []byte) bool {
	text := string(body)
	if strings.Contains(text, `\u`) {
		return true
	}
	for _, p := range paths {
		last := p.path[len(p.path)-1]
		if last == "*" && len(p.path) > 1 {
			last = p.path[len(p.path)-2]
		}
		for name := range strings.SplitSeq(last, "|") {
			if strings.Contains(text, `"`+name+`"`) {
				return true
			}
		}
	}
	return false
}

func credentialMember(format domain.WireFormat, paths []credentialPath, key string) bool {
	if _, ok := nestedMember(format, key); ok {
		return true
	}
	for _, p := range paths {
		if p.member == key {
			return true
		}
	}
	return false
}

// RedactProviderCredentials returns body with each credential replaced by
// CredentialMark, and how many it replaced. ok is false when the body's
// credentials cannot be located: such a body must not be kept.
func RedactProviderCredentials(format domain.WireFormat, body []byte) (out []byte, n int, ok bool) {
	spans, ok := ProviderCredentials(format, body)
	if !ok || len(spans) == 0 {
		return body, 0, ok
	}
	edits := make([]domain.BodyEdit, len(spans))
	for i, s := range spans {
		edits[i] = domain.BodyEdit{Start: s.Start, End: s.End, Replacement: CredentialMark}
	}
	out, err := ApplyBodyEdits(body, edits)
	if err != nil {
		return nil, 0, false
	}
	return out, len(spans), true
}
