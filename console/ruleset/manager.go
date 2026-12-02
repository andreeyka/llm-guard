package ruleset

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Manager errors.
var (
	ErrNoUpdate               = errors.New("no rule-set update is available")
	ErrNoPrevious             = errors.New("no previous rule-set version to roll back to")
	ErrDigestMismatch         = errors.New("available rule-set digest does not match the expected digest")
	ErrUnknownSubscription    = errors.New("unknown rule-set subscription")
	ErrSubscriptionDisabled   = errors.New("rule-set subscription is disabled")
	ErrInsecureTransport      = errors.New("plain http rule-set sources are not allowed")
	errArtifactIDDoesNotMatch = errors.New("artifact id does not match the subscription id")
)

// Options configures a Manager.
type Options struct {
	// CacheDir holds <id>/<sha256>.lgr, <id>/<sha256>.sig and <id>/index.json.
	CacheDir string
	// HTTPClient fetches remote artifacts; nil uses a client with a 60s timeout.
	HTTPClient *http.Client
	// AllowPlainHTTP permits http:// sources (for loopback and tests).
	AllowPlainHTTP bool
	// Now returns the current time; nil uses time.Now.
	Now func() time.Time
	// SchedulerTick is how often RunScheduler looks for due subscriptions
	// (default 30s).
	SchedulerTick time.Duration
	// MinUpdateInterval is the floor applied to Subscription.UpdateInterval
	// by RunScheduler (default 1 minute).
	MinUpdateInterval time.Duration
	// UserAgent is sent with every request (default "llm-guard-ruleset/1").
	UserAgent string
}

// LoadedRuleSet is a verified artifact ready to be compiled by the engine.
type LoadedRuleSet struct {
	Subscription Subscription
	Artifact     Artifact
	Digest       string
	// LayerName and LayerYAML form engine.Layer{Name: LayerName, YAML: LayerYAML}.
	LayerName string
	LayerYAML []byte
}

// CheckResult reports one update check.
type CheckResult struct {
	ID          string `json:"id"`
	NotModified bool   `json:"not_modified,omitempty"` // the source answered 304
	UpToDate    bool   `json:"up_to_date,omitempty"`   // the source serves the current digest
	Available   bool   `json:"available,omitempty"`    // a new digest is staged as available
	Applied     bool   `json:"applied,omitempty"`      // AutoApply promoted it to current
	Downgrade   bool   `json:"downgrade,omitempty"`    // the available version is older; never auto-applied
	Digest      string `json:"digest,omitempty"`
	Version     string `json:"version,omitempty"`
}

// Manager loads, caches, checks and promotes rule-set subscriptions.
type Manager struct {
	opts  Options
	cache cache

	locks sync.Map // id -> *sync.Mutex, serializes index updates per subscription

	mu     sync.RWMutex
	subs   map[string]Subscription
	loaded map[string]LoadedRuleSet
	order  []string
}

// NewManager creates a manager whose cache lives in opts.CacheDir.
func NewManager(opts Options) (*Manager, error) {
	if strings.TrimSpace(opts.CacheDir) == "" {
		return nil, errors.New("ruleset: cache directory is required")
	}
	if err := os.MkdirAll(opts.CacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("ruleset: cache directory: %w", err)
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.SchedulerTick <= 0 {
		opts.SchedulerTick = 30 * time.Second
	}
	if opts.MinUpdateInterval <= 0 {
		opts.MinUpdateInterval = time.Minute
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "llm-guard-ruleset/1"
	}
	return &Manager{
		opts:   opts,
		cache:  cache{dir: opts.CacheDir},
		subs:   map[string]Subscription{},
		loaded: map[string]LoadedRuleSet{},
	}, nil
}

func (m *Manager) lock(id string) func() {
	v, _ := m.locks.LoadOrStore(id, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// Load verifies and loads every enabled subscription, in order. It is
// strictly fail-closed: the first subscription that cannot produce a
// verified artifact makes Load return an error and leaves the previously
// loaded set untouched. A remote subscription is served from its verified
// cache when one exists (restarts work offline) and is fetched synchronously
// only on a cold start.
func (m *Manager) Load(ctx context.Context, subs []Subscription) ([]LoadedRuleSet, error) {
	if err := ValidateSubscriptions(subs); err != nil {
		return nil, err
	}
	out := make([]LoadedRuleSet, 0, len(subs))
	for _, sub := range subs {
		if !sub.Enabled {
			continue
		}
		if err := m.checkTransport(sub); err != nil {
			return nil, fmt.Errorf("rule-set %q: %w", sub.ID, err)
		}
		var (
			loaded LoadedRuleSet
			err    error
		)
		if sub.Type == SourceLocal {
			loaded, err = m.loadLocal(sub)
		} else {
			loaded, err = m.loadRemote(ctx, sub)
		}
		if err != nil {
			return nil, fmt.Errorf("rule-set %q: %w", sub.ID, err)
		}
		out = append(out, loaded)
	}
	m.mu.Lock()
	m.subs = make(map[string]Subscription, len(subs))
	for _, sub := range subs {
		m.subs[sub.ID] = sub
	}
	m.loaded = make(map[string]LoadedRuleSet, len(out))
	m.order = m.order[:0]
	for _, l := range out {
		m.loaded[l.Subscription.ID] = l
		m.order = append(m.order, l.Subscription.ID)
	}
	m.mu.Unlock()
	return out, nil
}

// Current returns the loaded rule-sets in subscription order, including
// updates applied and rollbacks made since Load.
func (m *Manager) Current() []LoadedRuleSet {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]LoadedRuleSet, 0, len(m.order))
	for _, id := range m.order {
		out = append(out, m.loaded[id])
	}
	return out
}

// Status returns the cache index of a subscription.
func (m *Manager) Status(id string) (Index, error) {
	if !idPattern.MatchString(id) {
		return Index{}, fmt.Errorf("%w: %q", ErrUnknownSubscription, id)
	}
	unlock := m.lock(id)
	defer unlock()
	return m.cache.readIndex(id)
}

func (m *Manager) checkTransport(sub Subscription) error {
	if sub.Type != SourceRemote || m.opts.AllowPlainHTTP {
		return nil
	}
	for _, raw := range []string{sub.URL, sub.signatureURL()} {
		if u, err := url.Parse(raw); err == nil && u.Scheme == "http" {
			return ErrInsecureTransport
		}
	}
	return nil
}

// verify checks the signature (unless the subscription is explicitly
// unsigned), decodes the artifact and binds it to the subscription ID.
func (m *Manager) verify(sub Subscription, data, sig []byte) (LoadedRuleSet, error) {
	if !sub.InsecureUnsigned {
		if len(sig) == 0 {
			return LoadedRuleSet{}, fmt.Errorf("%w: signature is missing", ErrSignature)
		}
		if err := Verify(sub.PublicKey, data, sig); err != nil {
			return LoadedRuleSet{}, err
		}
	}
	a, err := Decode(data)
	if err != nil {
		return LoadedRuleSet{}, err
	}
	if a.ID != sub.ID {
		return LoadedRuleSet{}, fmt.Errorf("%w: artifact %q, subscription %q", errArtifactIDDoesNotMatch, a.ID, sub.ID)
	}
	layer, err := ToEngineLayerYAML(a)
	if err != nil {
		return LoadedRuleSet{}, err
	}
	return LoadedRuleSet{Subscription: sub, Artifact: a, Digest: Digest(data), LayerName: LayerName(a), LayerYAML: layer}, nil
}

// readLocal reads a local artifact and, unless unsigned, its ".sig" file.
func readLocal(sub Subscription) (data, sig []byte, err error) {
	data, err = readLimited(sub.Path, MaxArtifactBytes)
	if err != nil {
		return nil, nil, err
	}
	if sub.InsecureUnsigned {
		return data, nil, nil
	}
	sig, err = readLimited(sub.Path+".sig", MaxSignatureBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return data, sig, nil
}

func (m *Manager) loadLocal(sub Subscription) (LoadedRuleSet, error) {
	data, sig, err := readLocal(sub)
	if err != nil {
		return LoadedRuleSet{}, err
	}
	loaded, err := m.verify(sub, data, sig)
	if err != nil {
		return LoadedRuleSet{}, err
	}
	unlock := m.lock(sub.ID)
	defer unlock()
	idx, err := m.cache.readIndex(sub.ID)
	if err != nil {
		idx = Index{}
	}
	if _, err := m.cache.put(sub.ID, data, sig); err != nil {
		return LoadedRuleSet{}, err
	}
	if idx.CurrentDigest != loaded.Digest {
		promote(&idx, loaded.Digest, loaded.Artifact.Version)
	}
	if idx.AvailableDigest == idx.CurrentDigest {
		idx.AvailableDigest, idx.AvailableVersion = "", ""
	}
	idx.LastError = ""
	return loaded, m.cache.writeIndex(sub.ID, idx)
}

func (m *Manager) loadRemote(ctx context.Context, sub Subscription) (LoadedRuleSet, error) {
	unlock := m.lock(sub.ID)
	defer unlock()
	idx, idxErr := m.cache.readIndex(sub.ID)
	var cacheErr error
	if idxErr != nil {
		cacheErr, idx = idxErr, Index{}
	} else if idx.CurrentDigest != "" {
		data, sig, err := m.cache.get(sub.ID, idx.CurrentDigest)
		if err == nil {
			loaded, verr := m.verify(sub, data, sig)
			if verr == nil {
				return loaded, nil
			}
			err = verr
		}
		cacheErr = fmt.Errorf("cached artifact rejected: %w", err)
	}
	// Cold start (or unusable cache): fetch synchronously, fail closed.
	data, sig, etag, _, err := m.fetchArtifact(ctx, sub, "")
	if err == nil {
		var loaded LoadedRuleSet
		if loaded, err = m.verify(sub, data, sig); err == nil {
			if _, err = m.cache.put(sub.ID, data, sig); err == nil {
				if cacheErr != nil {
					idx.CurrentDigest, idx.Version = "", "" // the broken entry is not a rollback target
				}
				promote(&idx, loaded.Digest, loaded.Artifact.Version)
				idx.ETag, idx.LastCheckAt, idx.LastError = etag, m.opts.Now().UTC(), ""
				if idx.AvailableDigest == idx.CurrentDigest {
					idx.AvailableDigest, idx.AvailableVersion = "", ""
				}
				if err = m.cache.writeIndex(sub.ID, idx); err == nil {
					return loaded, nil
				}
			}
		}
	}
	if cacheErr != nil {
		err = fmt.Errorf("%w; %v", err, cacheErr)
	}
	m.recordError(sub.ID, err)
	return LoadedRuleSet{}, fmt.Errorf("no verified rule-set available (fail-closed): %w", err)
}

// recordError best-effort stores err as the subscription's LastError.
// The caller holds the subscription lock.
func (m *Manager) recordError(id string, err error) {
	idx, rerr := m.cache.readIndex(id)
	if rerr != nil {
		return
	}
	idx.LastError = err.Error()
	idx.LastCheckAt = m.opts.Now().UTC()
	if os.MkdirAll(m.cache.subDir(id), 0o700) == nil {
		_ = m.cache.writeIndex(id, idx)
	}
}

// promote makes digest current, keeping the old current as previous.
func promote(idx *Index, digest, version string) {
	if idx.CurrentDigest != "" && idx.CurrentDigest != digest {
		idx.PreviousDigest, idx.PreviousVersion = idx.CurrentDigest, idx.Version
	}
	idx.CurrentDigest, idx.Version = digest, version
	if idx.AvailableDigest == digest {
		idx.AvailableDigest, idx.AvailableVersion = "", ""
	}
}

// fetchArtifact GETs the artifact (conditionally when etag is set) and,
// unless the subscription is unsigned, its signature.
func (m *Manager) fetchArtifact(ctx context.Context, sub Subscription, etag string) (data, sig []byte, newETag string, notModified bool, err error) {
	if err := m.checkTransport(sub); err != nil {
		return nil, nil, "", false, err
	}
	token, err := bearerToken(sub.TokenEnv)
	if err != nil {
		return nil, nil, "", false, err
	}
	data, newETag, notModified, err = m.getAuth(ctx, sub.URL, etag, MaxArtifactBytes, token)
	if err != nil || notModified {
		return nil, nil, newETag, notModified, err
	}
	if !sub.InsecureUnsigned {
		sig, _, _, err = m.getAuth(ctx, sub.signatureURL(), "", MaxSignatureBytes, token)
		if err != nil {
			return nil, nil, "", false, fmt.Errorf("%w: %v", ErrSignature, err)
		}
	}
	return data, sig, newETag, false, nil
}

// get performs one GET with a body limit and optional If-None-Match.
func (m *Manager) get(ctx context.Context, rawURL, etag string, limit int64) (body []byte, newETag string, notModified bool, err error) {
	return m.getAuth(ctx, rawURL, etag, limit, "")
}

// getAuth is get with an optional bearer token.
func (m *Manager) getAuth(ctx context.Context, rawURL, etag string, limit int64, token string) (body []byte, newETag string, notModified bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", false, err
	}
	req.Header.Set("User-Agent", m.opts.UserAgent)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := m.opts.HTTPClient.Do(req)
	if err != nil {
		return nil, "", false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && etag != "":
		return nil, etag, true, nil
	case resp.StatusCode != http.StatusOK:
		return nil, "", false, fmt.Errorf("GET %s: unexpected status %s", redactURL(rawURL), resp.Status)
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", false, err
	}
	if int64(len(body)) > limit {
		return nil, "", false, fmt.Errorf("GET %s: response exceeds %d bytes", redactURL(rawURL), limit)
	}
	return body, resp.Header.Get("ETag"), false, nil
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid url>"
	}
	u.RawQuery, u.Fragment, u.User = "", "", nil
	return u.String()
}

// CheckUpdate looks for a new artifact of one subscription. A remote source
// is asked with If-None-Match; a new verified artifact is stored as
// available, or promoted to current when AutoApply is set and it is not a
// downgrade. The subscription becomes known to the manager for
// PreviewUpdate, ApplyUpdate and Rollback.
func (m *Manager) CheckUpdate(ctx context.Context, sub Subscription) (CheckResult, error) {
	if err := sub.Validate(); err != nil {
		return CheckResult{}, err
	}
	if !sub.Enabled {
		return CheckResult{}, fmt.Errorf("%w: %q", ErrSubscriptionDisabled, sub.ID)
	}
	m.mu.Lock()
	m.subs[sub.ID] = sub
	m.mu.Unlock()

	unlock := m.lock(sub.ID)
	res, applied, err := m.checkLocked(ctx, sub)
	unlock()
	if err != nil {
		return CheckResult{}, fmt.Errorf("rule-set %q: %w", sub.ID, err)
	}
	if applied != nil {
		m.setLoaded(*applied)
	}
	return res, nil
}

func (m *Manager) checkLocked(ctx context.Context, sub Subscription) (CheckResult, *LoadedRuleSet, error) {
	res := CheckResult{ID: sub.ID}
	idx, err := m.cache.readIndex(sub.ID)
	if err != nil {
		idx = Index{}
	}
	fail := func(err error) (CheckResult, *LoadedRuleSet, error) {
		idx.LastError, idx.LastCheckAt = err.Error(), m.opts.Now().UTC()
		if os.MkdirAll(m.cache.subDir(sub.ID), 0o700) == nil {
			_ = m.cache.writeIndex(sub.ID, idx)
		}
		return CheckResult{}, nil, err
	}
	var (
		data, sig []byte
		etag      string
	)
	if sub.Type == SourceLocal {
		if data, sig, err = readLocal(sub); err != nil {
			return fail(err)
		}
	} else {
		conditional := ""
		if idx.CurrentDigest != "" || idx.AvailableDigest != "" {
			conditional = idx.ETag
		}
		var notModified bool
		data, sig, etag, notModified, err = m.fetchArtifact(ctx, sub, conditional)
		if err != nil {
			return fail(err)
		}
		if notModified {
			idx.LastCheckAt, idx.LastError = m.opts.Now().UTC(), ""
			if err := m.cache.writeIndex(sub.ID, idx); err != nil {
				return CheckResult{}, nil, err
			}
			res.NotModified = true
			res.Digest, res.Version = idx.CurrentDigest, idx.Version
			if idx.AvailableDigest != "" {
				res.Available, res.Digest, res.Version = true, idx.AvailableDigest, idx.AvailableVersion
			}
			return res, nil, nil
		}
	}
	loaded, err := m.verify(sub, data, sig)
	if err != nil {
		return fail(err)
	}
	if _, err := m.cache.put(sub.ID, data, sig); err != nil {
		return fail(err)
	}
	if sub.Type == SourceRemote {
		idx.ETag = etag
	}
	idx.LastCheckAt, idx.LastError = m.opts.Now().UTC(), ""
	res.Digest, res.Version = loaded.Digest, loaded.Artifact.Version
	var applied *LoadedRuleSet
	switch {
	case loaded.Digest == idx.CurrentDigest:
		res.UpToDate = true
		idx.AvailableDigest, idx.AvailableVersion = "", ""
	case idx.CurrentDigest == "":
		// Nothing loaded yet: the first verified artifact becomes current.
		promote(&idx, loaded.Digest, loaded.Artifact.Version)
		res.Applied, applied = true, &loaded
	default:
		idx.AvailableDigest, idx.AvailableVersion = loaded.Digest, loaded.Artifact.Version
		res.Available = true
		res.Downgrade = CompareVersions(loaded.Artifact.Version, idx.Version) < 0
		if sub.AutoApply && !res.Downgrade {
			promote(&idx, loaded.Digest, loaded.Artifact.Version)
			res.Available, res.Applied, applied = false, true, &loaded
		}
	}
	if err := m.cache.writeIndex(sub.ID, idx); err != nil {
		return CheckResult{}, nil, err
	}
	return res, applied, nil
}

func (m *Manager) setLoaded(l LoadedRuleSet) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.loaded[l.Subscription.ID]; !ok {
		m.order = append(m.order, l.Subscription.ID)
	}
	m.loaded[l.Subscription.ID] = l
}

// CheckAll checks every enabled subscription and joins the errors; one
// failing source does not stop the others.
func (m *Manager) CheckAll(ctx context.Context, subs []Subscription) ([]CheckResult, error) {
	var (
		out  []CheckResult
		errs []error
	)
	for _, sub := range subs {
		if !sub.Enabled {
			continue
		}
		res, err := m.CheckUpdate(ctx, sub)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, res)
	}
	return out, errors.Join(errs...)
}

func (m *Manager) subscription(id string) (Subscription, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sub, ok := m.subs[id]
	if !ok {
		return Subscription{}, fmt.Errorf("%w: %q", ErrUnknownSubscription, id)
	}
	return sub, nil
}

// cached reads and re-verifies one cached digest of a known subscription.
func (m *Manager) cached(sub Subscription, digest string) (LoadedRuleSet, error) {
	data, sig, err := m.cache.get(sub.ID, digest)
	if err != nil {
		return LoadedRuleSet{}, err
	}
	return m.verify(sub, data, sig)
}

// Cached reads and re-verifies one cached digest (current, previous or
// available) of a known subscription without changing its index.
func (m *Manager) Cached(id, digest string) (LoadedRuleSet, error) {
	sub, err := m.subscription(id)
	if err != nil {
		return LoadedRuleSet{}, err
	}
	unlock := m.lock(id)
	defer unlock()
	return m.cached(sub, digest)
}

// PreviewUpdate compares the available artifact with the current one.
func (m *Manager) PreviewUpdate(id string) (UpdateDiff, error) {
	sub, err := m.subscription(id)
	if err != nil {
		return UpdateDiff{}, err
	}
	unlock := m.lock(id)
	defer unlock()
	idx, err := m.cache.readIndex(id)
	if err != nil {
		return UpdateDiff{}, err
	}
	if idx.AvailableDigest == "" {
		return UpdateDiff{}, fmt.Errorf("%w: %q", ErrNoUpdate, id)
	}
	next, err := m.cached(sub, idx.AvailableDigest)
	if err != nil {
		return UpdateDiff{}, err
	}
	var from Artifact
	if idx.CurrentDigest != "" {
		cur, err := m.cached(sub, idx.CurrentDigest)
		if err != nil {
			return UpdateDiff{}, err
		}
		from = cur.Artifact
	}
	d := DiffArtifacts(from, next.Artifact)
	d.CurrentDigest, d.AvailableDigest = idx.CurrentDigest, idx.AvailableDigest
	return d, nil
}

// ApplyUpdate promotes the available artifact to current when its digest is
// still expectedDigest (the digest the operator previewed).
func (m *Manager) ApplyUpdate(id, expectedDigest string) (LoadedRuleSet, error) {
	sub, err := m.subscription(id)
	if err != nil {
		return LoadedRuleSet{}, err
	}
	unlock := m.lock(id)
	idx, err := m.cache.readIndex(id)
	if err != nil {
		unlock()
		return LoadedRuleSet{}, err
	}
	if idx.AvailableDigest == "" {
		unlock()
		return LoadedRuleSet{}, fmt.Errorf("%w: %q", ErrNoUpdate, id)
	}
	if expectedDigest != idx.AvailableDigest {
		unlock()
		return LoadedRuleSet{}, fmt.Errorf("%w: expected %q, available %q", ErrDigestMismatch, expectedDigest, idx.AvailableDigest)
	}
	loaded, err := m.cached(sub, idx.AvailableDigest)
	if err == nil {
		promote(&idx, loaded.Digest, loaded.Artifact.Version)
		err = m.cache.writeIndex(id, idx)
	}
	unlock()
	if err != nil {
		return LoadedRuleSet{}, err
	}
	m.setLoaded(loaded)
	return loaded, nil
}

// Rollback swaps the current artifact with the previous one.
func (m *Manager) Rollback(id string) (LoadedRuleSet, error) {
	sub, err := m.subscription(id)
	if err != nil {
		return LoadedRuleSet{}, err
	}
	unlock := m.lock(id)
	idx, err := m.cache.readIndex(id)
	if err != nil {
		unlock()
		return LoadedRuleSet{}, err
	}
	if idx.PreviousDigest == "" {
		unlock()
		return LoadedRuleSet{}, fmt.Errorf("%w: %q", ErrNoPrevious, id)
	}
	loaded, err := m.cached(sub, idx.PreviousDigest)
	if err == nil {
		idx.CurrentDigest, idx.PreviousDigest = idx.PreviousDigest, idx.CurrentDigest
		idx.Version, idx.PreviousVersion = idx.PreviousVersion, idx.Version
		err = m.cache.writeIndex(id, idx)
	}
	unlock()
	if err != nil {
		return LoadedRuleSet{}, err
	}
	m.setLoaded(loaded)
	return loaded, nil
}

// RunScheduler checks every enabled subscription whose UpdateInterval is
// positive once that interval (floored at Options.MinUpdateInterval) has
// passed since its last check, calling onUpdated for each check that staged
// or applied a new artifact. Subscriptions with UpdateInterval 0 are manual
// only. It returns ctx.Err() when ctx ends.
func (m *Manager) RunScheduler(ctx context.Context, getSubs func() []Subscription, onUpdated func(CheckResult)) error {
	ticker := time.NewTicker(m.opts.SchedulerTick)
	defer ticker.Stop()
	for {
		m.runDue(ctx, getSubs(), onUpdated)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (m *Manager) runDue(ctx context.Context, subs []Subscription, onUpdated func(CheckResult)) {
	now := m.opts.Now()
	for _, sub := range subs {
		if ctx.Err() != nil {
			return
		}
		if !sub.Enabled || sub.UpdateInterval <= 0 {
			continue
		}
		interval := max(sub.UpdateInterval, m.opts.MinUpdateInterval)
		idx, err := m.Status(sub.ID)
		if err == nil && !idx.LastCheckAt.IsZero() && now.Sub(idx.LastCheckAt) < interval {
			continue
		}
		res, err := m.CheckUpdate(ctx, sub)
		if err == nil && (res.Available || res.Applied) && onUpdated != nil && !res.NotModified {
			onUpdated(res)
		}
	}
}

// CompareVersions compares dotted versions ("1.10.0" > "1.9.2"), numerically
// where both components are numbers and lexically otherwise; a leading "v"
// is ignored.
func CompareVersions(a, b string) int {
	split := func(v string) []string {
		return strings.FieldsFunc(strings.TrimPrefix(v, "v"), func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	}
	pa, pb := split(a), split(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
		case pa[i] != pb[i]:
			return strings.Compare(pa[i], pb[i])
		}
	}
	return 0
}
