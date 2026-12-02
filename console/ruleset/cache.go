package ruleset

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Index is the persisted cache state of one subscription
// (<cacheDir>/<id>/index.json).
type Index struct {
	CurrentDigest    string    `json:"current_digest,omitempty"`
	PreviousDigest   string    `json:"previous_digest,omitempty"`
	AvailableDigest  string    `json:"available_digest,omitempty"`
	ETag             string    `json:"etag,omitempty"`
	LastCheckAt      time.Time `json:"last_check_at,omitzero"`
	LastError        string    `json:"last_error,omitempty"`
	Version          string    `json:"version,omitempty"`
	PreviousVersion  string    `json:"previous_version,omitempty"`
	AvailableVersion string    `json:"available_version,omitempty"`
}

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// cache stores artifacts by content address with atomic writes.
type cache struct{ dir string }

func (c cache) subDir(id string) string { return filepath.Join(c.dir, id) }

func (c cache) artifactPath(id, digest string) string {
	return filepath.Join(c.subDir(id), digest+".lgr")
}

func (c cache) sigPath(id, digest string) string {
	return filepath.Join(c.subDir(id), digest+".sig")
}

func (c cache) indexPath(id string) string { return filepath.Join(c.subDir(id), "index.json") }

// readIndex returns the index of id, or a zero index when none exists yet.
func (c cache) readIndex(id string) (Index, error) {
	data, err := os.ReadFile(c.indexPath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return Index{}, nil
	}
	if err != nil {
		return Index{}, err
	}
	var idx Index
	if err := json.Unmarshal(data, &idx); err != nil {
		return Index{}, fmt.Errorf("rule-set cache index %s: %v", id, err)
	}
	for _, d := range []string{idx.CurrentDigest, idx.PreviousDigest, idx.AvailableDigest} {
		if d != "" && !digestPattern.MatchString(d) {
			return Index{}, fmt.Errorf("rule-set cache index %s: invalid digest %q", id, d)
		}
	}
	return idx, nil
}

func (c cache) writeIndex(id string, idx Index) error {
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(c.indexPath(id), append(data, '\n')); err != nil {
		return err
	}
	c.prune(id, idx)
	return nil
}

// put stores an artifact (and its signature, when present) under its digest.
func (c cache) put(id string, data, sig []byte) (string, error) {
	digest := Digest(data)
	if err := os.MkdirAll(c.subDir(id), 0o700); err != nil {
		return "", err
	}
	if existing, err := os.ReadFile(c.artifactPath(id, digest)); err != nil || Digest(existing) != digest {
		if err := writeAtomic(c.artifactPath(id, digest), data); err != nil {
			return "", err
		}
	}
	if len(sig) > 0 {
		if err := writeAtomic(c.sigPath(id, digest), sig); err != nil {
			return "", err
		}
	}
	return digest, nil
}

// get reads a cached artifact, verifying its content against the digest,
// and its signature file when one exists (nil otherwise).
func (c cache) get(id, digest string) (data, sig []byte, err error) {
	if !digestPattern.MatchString(digest) {
		return nil, nil, fmt.Errorf("invalid digest %q", digest)
	}
	data, err = readLimited(c.artifactPath(id, digest), MaxArtifactBytes)
	if err != nil {
		return nil, nil, err
	}
	if got := Digest(data); got != digest {
		return nil, nil, fmt.Errorf("cached artifact %s/%s is corrupt (sha256 %s)", id, digest, got)
	}
	sig, err = readLimited(c.sigPath(id, digest), MaxSignatureBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return data, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return data, sig, nil
}

// prune removes cached files no index slot references.
func (c cache) prune(id string, idx Index) {
	keep := map[string]bool{idx.CurrentDigest: true, idx.PreviousDigest: true, idx.AvailableDigest: true}
	entries, err := os.ReadDir(c.subDir(id))
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		ext := filepath.Ext(name)
		if ext != ".lgr" && ext != ".sig" {
			continue
		}
		if digest := strings.TrimSuffix(name, ext); digestPattern.MatchString(digest) && !keep[digest] {
			_ = os.Remove(filepath.Join(c.subDir(id), name))
		}
	}
}

// readLimited reads a file, failing when it is larger than limit bytes.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	data := make([]byte, info.Size())
	if _, err := f.ReadAt(data, 0); err != nil && info.Size() > 0 {
		return nil, err
	}
	return data, nil
}

// writeAtomic writes data to path through a synced temporary file in the
// same directory, renames it into place and syncs the directory.
func writeAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
