package detect

import (
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"testing"
)

func TestOpaqueCaptureCannotSwallowReadableToken(t *testing.T) {
	rules, err := catalog.Decode("fixture", []byte(`version: 4
rules:
- id: unsafe_email
  action: enforce
  category: PII
  pattern: '(?P<value>(?P<user>[^@\s<>~]+)@(?P<host>[a-z]+\.test))'
  layout:
    value: value
    opaque_tokens: true
    parts:
    - hide: {capture: user, type: email_local_part}
    - literal: '@'
    - hide: {capture: host, type: domain_name}
`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = New(catalog.Catalog{Rules: rules}); err == nil {
		t.Fatal("accepted capture that swallows readable token delimiters")
	}
}
