package engine

// EndpointID names the provider endpoint a request goes to. It is the same
// namespace YAML rules select with scope.endpoints: the engine passes it to
// scoped rules as the field context and uses it to isolate cache records. It
// never routes, never infers Format or Operation from it, and never reads it
// from the payload. Hosts with their own routing table (the proxy's
// endpoints.d) use that table's IDs; hosts without one use the registry
// below, so rules written for the proxy select the same traffic everywhere.
//
// IDs are 1–128 bytes of printable ASCII without spaces and without '*', the
// glob character of scope.endpoints. Begin and Evaluate refuse anything
// else, including an empty ID.

// CompatibleEndpoint is the ID of a request to a provider-compatible endpoint
// the host has no specific name for.
const CompatibleEndpoint = "compatible"

// Endpoint is one registered endpoint ID with the format it carries.
type Endpoint struct {
	ID        string
	Format    Format
	Operation Operation
	Streaming bool
}

// endpointRegistry is the default endpoint registry. It mirrors the IDs of
// the proxy's built-in endpoint table for the canonical provider APIs.
var endpointRegistry = []Endpoint{
	{ID: "openai-chat", Format: OpenAIChat, Operation: Generate},
	{ID: "openai-chat", Format: OpenAIChat, Operation: Generate, Streaming: true},
	{ID: "openai-responses", Format: OpenAIResponses, Operation: Generate},
	{ID: "openai-responses", Format: OpenAIResponses, Operation: Generate, Streaming: true},
	{ID: "anthropic-messages", Format: Claude, Operation: Generate},
	{ID: "anthropic-messages", Format: Claude, Operation: Generate, Streaming: true},
	{ID: "gemini-generate", Format: Gemini, Operation: Generate},
	{ID: "gemini-stream", Format: Gemini, Operation: Generate, Streaming: true},
}

// Endpoints returns the default registry.
func Endpoints() []Endpoint { return append([]Endpoint(nil), endpointRegistry...) }

// DefaultEndpoint returns the registry ID for a format and operation, or
// CompatibleEndpoint when the registry has none (count_tokens, for example).
func DefaultEndpoint(f Format, op Operation, streaming bool) string {
	for _, e := range endpointRegistry {
		if e.Format == f && e.Operation == op && e.Streaming == streaming {
			return e.ID
		}
	}
	return CompatibleEndpoint
}

func validEndpointID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c <= ' ' || c > '~' || c == '*' {
			return false
		}
	}
	return true
}
