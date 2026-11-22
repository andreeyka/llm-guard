package guard

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/domain"
	"llm-guard/internal/state"
	"strings"
)

func (a *Addon) scope(f *proxy.Flow, format domain.WireFormat) state.Scope {
	k := a.key.Reveal()
	h := hmac.New(sha256.New, k[:])
	h.Write([]byte("llm-guard/project"))
	project := hex.EncodeToString(h.Sum(nil))
	h.Reset()
	// Length-prefixed fields keep principals distinct even for unusual credentials.
	add := func(s string) { h.Write([]byte(s)); h.Write([]byte{0}) }
	add(string(format))
	add(strings.ToLower(f.Request.URL.Scheme + "://" + f.Request.URL.Host))
	for _, key := range []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "OpenAI-Organization", "OpenAI-Project"} {
		for _, v := range f.Request.Header.Values(key) {
			add(v)
		}
		add(key)
	}
	add(f.Request.URL.Query().Get("key"))
	return state.Scope{Project: project, Upstream: hex.EncodeToString(h.Sum(nil)), Client: a.cfg.TrustedClient}
}
