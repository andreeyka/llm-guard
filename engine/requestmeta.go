package engine

import (
	"encoding/json"
	"errors"
)

// requestMeta is what the engine reads from a request besides its fields:
// the streaming flag and the conversation continuity members.
type requestMeta struct {
	stream   bool
	parent   string // previous_response_id or thread.previous_message_id
	keep     bool   // the provider stores this response for a continuation
	explicit bool   // the request names its continuity (store or thread)
}

var errMeta = errors.New("invalid request members")

// readMeta scans only the top-level members it needs and skips everything
// else without decoding it, so a multi-megabyte history costs one byte loop.
// The masking walker still parses and validates the whole document; this
// scan only rejects what it cannot read unambiguously, duplicates included.
func readMeta(format Format, body []byte) (requestMeta, error) {
	if format == JSON {
		i := space(body, 0)
		if i >= len(body) || (body[i] != '{' && body[i] != '[') || !json.Valid(body) {
			return requestMeta{}, errMeta
		}
		return requestMeta{}, nil
	}
	if format.isOTLP() {
		i := space(body, 0)
		if i >= len(body) || body[i] != '{' || !json.Valid(body) {
			return requestMeta{}, errMeta
		}
		return requestMeta{}, nil
	}
	members, err := topLevel(body, "stream", "previous_response_id", "store", "thread")
	if err != nil {
		return requestMeta{}, err
	}
	var m requestMeta
	if raw := members["stream"]; raw != nil && json.Unmarshal(raw, &m.stream) != nil {
		return requestMeta{}, errMeta
	}
	switch format {
	case OpenAIResponses:
		store := true
		if raw := members["store"]; raw != nil && json.Unmarshal(raw, &store) != nil {
			return requestMeta{}, errMeta
		}
		if raw := members["previous_response_id"]; raw != nil && json.Unmarshal(raw, &m.parent) != nil {
			return requestMeta{}, errMeta
		}
		m.keep = store
	case Claude:
		if raw := members["thread"]; raw != nil {
			var thread struct {
				Type     string `json:"type"`
				Previous string `json:"previous_message_id"`
			}
			if json.Unmarshal(raw, &thread) != nil {
				return requestMeta{}, errMeta
			}
			m.keep = thread.Type == "create" || thread.Type == "continue"
			if thread.Type == "continue" {
				m.parent = thread.Previous
			}
		}
	}
	return m, nil
}

// topLevel returns the raw values of the named members of a JSON object.
func topLevel(b []byte, names ...string) (map[string][]byte, error) {
	out := make(map[string][]byte, len(names))
	i := space(b, 0)
	if i >= len(b) || b[i] != '{' {
		return nil, errMeta
	}
	i = space(b, i+1)
	if i < len(b) && b[i] == '}' {
		return out, nil
	}
	for {
		if i >= len(b) || b[i] != '"' {
			return nil, errMeta
		}
		end, err := skip(b, i)
		if err != nil {
			return nil, err
		}
		var key string
		if json.Unmarshal(b[i:end], &key) != nil {
			return nil, errMeta
		}
		i = space(b, end)
		if i >= len(b) || b[i] != ':' {
			return nil, errMeta
		}
		start := space(b, i+1)
		end, err = skip(b, start)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			if n == key {
				if _, dup := out[key]; dup {
					return nil, errMeta
				}
				out[key] = b[start:end]
			}
		}
		i = space(b, end)
		if i >= len(b) {
			return nil, errMeta
		}
		if b[i] == '}' {
			return out, nil
		}
		if b[i] != ',' {
			return nil, errMeta
		}
		i = space(b, i+1)
	}
}

func space(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// skip returns the end of the JSON value starting at i, checking bounds and
// nesting but not the grammar of scalars, which the document parse checks.
func skip(b []byte, i int) (int, error) {
	if i >= len(b) {
		return 0, errMeta
	}
	depth := 0
	for ; i < len(b); i++ {
		switch c := b[i]; c {
		case '"':
			for i++; ; i++ {
				if i >= len(b) {
					return 0, errMeta
				}
				if b[i] == '\\' {
					i++
				} else if b[i] == '"' {
					break
				}
			}
			if depth == 0 {
				return i + 1, nil
			}
		case '{', '[':
			depth++
		case '}', ']':
			if depth == 0 {
				return i, nil
			}
			if depth--; depth == 0 {
				return i + 1, nil
			}
		case ',', ' ', '\t', '\n', '\r', ':':
			if depth == 0 {
				return i, nil
			}
		}
	}
	if depth != 0 {
		return 0, errMeta
	}
	return i, nil
}
