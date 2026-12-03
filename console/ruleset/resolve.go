package ruleset

import (
	"context"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// ResolvedSubscription holds the source document used to determine its ID.
type ResolvedSubscription struct {
	loaded LoadedRuleSet
	data   []byte
	etag   string
}

// Subscription returns the subscription with the resolved ID.
func (r ResolvedSubscription) Subscription() Subscription { return r.loaded.Subscription }

// ResolveSubscription reads and validates a source without writing to the
// cache. The ID declared by the set takes precedence over the source name.
func (m *Manager) ResolveSubscription(ctx context.Context, sub Subscription) (ResolvedSubscription, error) {
	sub.ID = "ruleset" // Validate the source before deriving its final ID.
	if err := sub.Validate(); err != nil {
		return ResolvedSubscription{}, err
	}
	sub.ID = sourceID(sub)

	var (
		a    Artifact
		data []byte
		etag string
		err  error
	)
	if sub.Type == SourceLocal {
		a, data, err = LoadPath(sub.ID, sub.Path)
	} else {
		data, etag, _, err = m.fetchArtifact(ctx, sub, "")
		if err == nil {
			a, err = DecodeDocument(sub.ID, data)
		}
	}
	if err != nil {
		return ResolvedSubscription{}, err
	}
	sub.ID = a.ID
	loaded, err := m.bindLoaded(sub, a, data)
	if err != nil {
		return ResolvedSubscription{}, err
	}
	return ResolvedSubscription{loaded: loaded, data: data, etag: etag}, nil
}

var invalidSourceIDChars = regexp.MustCompile(`[^a-z0-9_-]+`)

func sourceID(sub Subscription) string {
	source, name := sub.Path, filepath.Base(sub.Path)
	if sub.Type == SourceRemote {
		source = sub.URL
		u, _ := url.Parse(source) // validated by Subscription.Validate
		name = path.Base(u.Path)
	}
	name = strings.ToLower(name)
	name = strings.TrimSuffix(strings.TrimSuffix(name, ".yaml"), ".yml")
	name = strings.Trim(invalidSourceIDChars.ReplaceAllString(name, "-"), "-_")
	if name == "" {
		name = "ruleset"
	}
	suffix := Digest([]byte(string(sub.Type) + "\x00" + source))[:12]
	return name[:min(len(name), 63-len(suffix))] + "-" + suffix
}

func (m *Manager) loadResolved(resolved *ResolvedSubscription) (LoadedRuleSet, error) {
	l := resolved.loaded
	sub := l.Subscription
	unlock := m.lock(sub.ID)
	defer unlock()
	if _, err := m.cache.put(sub.ID, resolved.data); err != nil {
		return LoadedRuleSet{}, err
	}
	idx := Index{CurrentDigest: l.Digest, Version: l.Artifact.Version}
	if sub.Type == SourceRemote {
		idx.ETag, idx.LastCheckAt = resolved.etag, m.opts.Now().UTC()
	}
	return l, m.cache.writeIndex(sub.ID, idx)
}
