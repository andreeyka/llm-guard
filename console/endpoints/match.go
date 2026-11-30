package endpoints

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

type route struct {
	entry        Entry
	scheme, port string
	host, path   []string
	wildcards    int
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}
func splitURL(u *url.URL) (host, path []string) {
	host = strings.Split(strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), ".")
	path = strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	for i, s := range path {
		path[i], _ = url.PathUnescape(s)
	}
	return
}

// A single star matches one or more bytes inside a DNS label or path segment.
// Prefix/suffix literals allow regional hostnames and model:operation paths.
func compile(e Entry) (route, error) {
	u, err := url.Parse(e.URL)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(e.URL, "#") {
		return route{}, errors.New("expected an HTTP(S) route without credentials, query or fragment")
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
func (c *Catalog) Match(u *url.URL) (Entry, bool) {
	if u == nil || u.Host == "" {
		return Entry{}, false
	}
	host, path := splitURL(u)
	for _, r := range c.routes {
		if u.Scheme == r.scheme && effectivePort(u) == r.port && compareParts(r.host, host, matchPart) && compareParts(r.path, path, matchPart) {
			return r.entry, true
		}
	}
	return Entry{}, false
}

// Compatible matches the path of a request to a host outside the catalog.
// The entry carries the format of the path and no ID: the request is
// journaled under CompatibleID.
func (c *Catalog) Compatible(u *url.URL) (Entry, bool) {
	if u == nil || u.Host == "" {
		return Entry{}, false
	}
	_, path := splitURL(u)
	for _, r := range c.compatible {
		if compareParts(r.path, path, matchPart) {
			return Entry{Format: r.entry.Format, Support: r.entry.Support}, true
		}
	}
	return Entry{}, false
}
