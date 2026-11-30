package guard

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/state"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"strings"
)

func (a *Addon) scope(f *proxy.Flow, format domain.WireFormat) state.Scope {
	k := a.key.Reveal()
	h := hmac.New(sha256.New, k[:])
	h.Write([]byte("llm-guard/project"))
	project := hex.EncodeToString(h.Sum(nil))
	h.Reset()
	// Length-prefixed fields keep principals distinct even for unusual credentials.
	writeSize := func(n int) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		h.Write(b[:])
	}
	add := func(s string) { writeSize(len(s)); h.Write([]byte(s)) }
	add(string(format))
	add(strings.ToLower(f.Request.URL.Scheme + "://" + f.Request.URL.Host))
	for _, key := range []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "OpenAI-Organization", "OpenAI-Project"} {
		values := f.Request.Header.Values(key)
		add(key)
		writeSize(len(values))
		for _, v := range values {
			add(v)
		}
	}
	add(f.Request.URL.Query().Get("key"))
	return state.Scope{Project: project, Upstream: hex.EncodeToString(h.Sum(nil)), Client: a.cfg.TrustedClient}
}
