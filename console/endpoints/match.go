package endpoints

import (
	"errors"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
)

type route struct {
	entry        Entry
	scheme, port string
	host, path   []string
	wildcards    int
	methods      []string // of an uninspected operation
}

// requestScheme is the HTTP scheme of a request URL: a WebSocket URL
// names the same origin as its HTTP scheme.
func requestScheme(u *url.URL) string {
	switch u.Scheme {
	case "ws":
		return "http"
	case "wss":
		return "https"
	default:
		return u.Scheme
	}
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return strconv.Itoa(n)
		}
		return p
	}
	if requestScheme(u) == "https" {
		return "443"
	}
	return "80"
}
func splitURL(u *url.URL) (host, path []string) {
	name, _ := canonicalHost(u.Hostname())
	host = strings.Split(name, ".")
	path = strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	for i, s := range path {
		path[i], _ = url.PathUnescape(s)
	}
	return
}

// canonicalHost normalizes literal addresses in registry match keys and
// requests. The fork rejects noncanonical IP spellings at entry; accepting
// equivalent literals here is defense in depth. Numeric resolver aliases
// are invalid configuration rather than DNS names.
func canonicalHost(host string) (string, bool) {
	for _, c := range host {
		if c > 127 {
			return "", false
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String(), true
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.Contains(host, ":") || numericHost(host) {
		return "", false
	}
	return host, true
}

func numericHost(host string) bool {
	for _, part := range strings.Split(host, ".") {
		digits := "0123456789"
		if strings.HasPrefix(part, "0x") {
			part, digits = part[2:], "0123456789abcdef"
		}
		if part == "" || strings.Trim(part, digits) != "" {
			return false
		}
	}
	return true
}

// A single star matches one or more bytes inside a DNS label or path segment.
// Prefix/suffix literals allow regional hostnames and model:operation paths.
func compile(e Entry) (route, error) {
	u, err := url.Parse(e.URL)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(e.URL, "#") {
		return route{}, errors.New("expected an HTTP(S) route without credentials, query or fragment")
	}
	if _, ok := canonicalHost(u.Hostname()); !ok {
		return route{}, errors.New("invalid endpoint host: use a canonical IP address or ASCII DNS name (punycode for international names)")
	}
	p, err := strconv.Atoi(effectivePort(u))
	if err != nil || p < 1 || p > 65535 || strings.HasSuffix(u.Host, ":") {
		return route{}, errors.New("invalid endpoint port")
	}
	r := route{entry: e, port: effectivePort(u), scheme: u.Scheme}
	r.host, r.path = splitURL(u)
	for _, label := range r.host {
		if label == "" {
			return route{}, errors.New("empty DNS label")
		}
	}
	for _, parts := range [][]string{r.host, r.path} {
		for _, s := range parts {
			n := strings.Count(s, "*")
			if n > 1 {
				return route{}, errors.New("at most one wildcard per label or segment")
			}
			r.wildcards += n
		}
	}
	return r, nil
}
func matchPart(pattern, value string) bool {
	prefix, suffix, star := strings.Cut(pattern, "*")
	if !star {
		return pattern == value
	}
	return len(value) > len(prefix)+len(suffix) && strings.HasPrefix(value, prefix) && strings.HasSuffix(value, suffix)
}
func overlapPart(a, b string) bool {
	ap, as, aw := strings.Cut(a, "*")
	bp, bs, bw := strings.Cut(b, "*")
	if !aw {
		return matchPart(b, a)
	}
	if !bw {
		return matchPart(a, b)
	}
	return (strings.HasPrefix(ap, bp) || strings.HasPrefix(bp, ap)) && (strings.HasSuffix(as, bs) || strings.HasSuffix(bs, as))
}
func compareParts(a, b []string, cmp func(string, string) bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !cmp(a[i], b[i]) {
			return false
		}
	}
	return true
}
func (r route) overlaps(o route) bool {
	return r.scheme == o.scheme && r.port == o.port && compareParts(r.host, o.host, overlapPart) && compareParts(r.path, o.path, overlapPart)
}

// Match returns the registered endpoint for u: the first entry, in
// [Catalog.Entries] order, whose scheme, effective port, host and normalized
// path match. It reports false for a nil URL or one without a host.
func (c *Catalog) Match(u *url.URL) (Entry, bool) {
	if u == nil || u.Host == "" {
		return Entry{}, false
	}
	host, _ := splitURL(u)
	segments, match := c.requestPath(u)
	for _, r := range c.routes {
		if requestScheme(u) == r.scheme && effectivePort(u) == r.port && compareParts(r.host, host, matchPart) && compareParts(r.path, segments, match) {
			return r.entry, true
		}
	}
	return Entry{}, false
}

// Unregistered reports whether a request goes to an operation the registry
// does not list on a provider host: the scheme, port and host of an
// endpoints entry. Such a request is refused (unregistered_operation) when
// it has a body or upgrades to WebSocket, unless uninspected_operations names
// its path and method. Compatible paths make no host a provider host.
func (c *Catalog) Unregistered(u *url.URL, method string) bool {
	if u == nil || u.Host == "" {
		return false
	}
	host, _ := splitURL(u)
	port := effectivePort(u)
	provider := false
	for _, r := range c.routes {
		if requestScheme(u) == r.scheme && port == r.port && compareParts(r.host, host, matchPart) {
			provider = true
			break
		}
	}
	if !provider {
		return false
	}
	segments, match := c.requestPath(u)
	for _, r := range c.operations {
		if requestScheme(u) == r.scheme && port == r.port && compareParts(r.host, host, matchPart) && compareParts(r.path, segments, match) &&
			slices.ContainsFunc(r.methods, func(m string) bool { return strings.EqualFold(m, method) }) {
			return false
		}
	}
	return true
}

// Inspects reports whether a request to a protected operation is inspected.
// Every request with a body is. A request without one is not when the
// uninspected_methods policy lists its method, compared without case.
func (c *Catalog) Inspects(method string, hasBody bool) bool {
	if hasBody {
		return true
	}
	for _, m := range c.uninspected {
		if strings.EqualFold(m, method) {
			return false
		}
	}
	return true
}

// requestPath normalizes the path of a request by the path_normalize policy
// and returns its segments with the comparison that policy implies.
func (c *Catalog) requestPath(u *url.URL) ([]string, func(pattern, value string) bool) {
	p, fold, decoded := u.EscapedPath(), false, false
	for _, step := range c.normalize {
		p = pathSteps[step](p)
		fold = fold || step == "fold_case"
		decoded = decoded || step == "decode_percent"
	}
	segments := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if !decoded {
		for i, s := range segments {
			segments[i], _ = url.PathUnescape(s)
		}
	}
	if fold {
		return segments, func(pattern, value string) bool { return matchPart(strings.ToLower(pattern), value) }
	}
	return segments, matchPart
}

// pathSteps are the named normalizations a path_normalize policy may
// list. Each brings a path closer to what a lenient gateway would route, so
// a spelling variant of a protected path stays protected.
var pathSteps = map[string]func(string) string{
	// decode_percent decodes %XX once, as a server does before routing;
	// a decoded slash separates segments.
	"decode_percent": func(p string) string {
		if d, err := url.PathUnescape(p); err == nil {
			return d
		}
		return p
	},
	// resolve_dots removes "." and resolves ".." segments.
	"resolve_dots": func(p string) string {
		trailing := strings.HasSuffix(p, "/")
		p = path.Clean("/" + p)
		if trailing && p != "/" {
			p += "/"
		}
		return p
	},
	// collapse_slashes turns runs of slashes into one.
	"collapse_slashes": func(p string) string {
		for strings.Contains(p, "//") {
			p = strings.ReplaceAll(p, "//", "/")
		}
		return p
	},
	// trim_trailing_slash drops a final slash after a segment.
	"trim_trailing_slash": func(p string) string {
		if len(p) > 1 {
			return strings.TrimRight(p, "/")
		}
		return p
	},
	// fold_case compares paths without regard to letter case.
	"fold_case": strings.ToLower,
}

// Compatible matches the path of a request to a host outside the catalog,
// after the path_normalize steps. The entry carries the format of the path
// and no ID: the request is journaled under CompatibleID.
func (c *Catalog) Compatible(u *url.URL) (Entry, bool) {
	if u == nil || u.Host == "" {
		return Entry{}, false
	}
	segments, match := c.requestPath(u)
	for _, r := range c.compatible {
		if compareParts(r.path, segments, match) {
			return Entry{Format: r.entry.Format, Operation: r.entry.Operation, Support: r.entry.Support, WebSocket: r.entry.WebSocket, Stream: r.entry.Stream}, true
		}
	}
	return Entry{}, false
}
