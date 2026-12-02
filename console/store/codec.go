package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"sort"

	"github.com/andreeyka/llm-guard/engine"
)

const snapshotVersion = 3

// sealBudget counts committed snapshot encryptions per immutable epoch ID.
// Tests may lower it before opening stores; production never changes it.
var sealBudget int64 = 1 << 30

// StorageKey is a data-encryption key, never an engine marker/HMAC key.
// IDs are immutable epochs; Bytes must be 32 bytes and must not be logged.
type StorageKey struct {
	ID    string
	Bytes []byte `json:"-"`
}

// StorageKeyProvider is supplied by the host and must be concurrency-safe.
// Keep retired epochs available while any live chain references them. Returned
// bytes must remain immutable while the caller copies them. Errors are redacted.
type StorageKeyProvider interface {
	Current(context.Context, engine.Scope) (StorageKey, error)
	Lookup(context.Context, engine.Scope, string) (StorageKey, error)
}

func putString(b *bytes.Buffer, v string) {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(v)))
	b.Write(size[:])
	b.WriteString(v)
}
func fields(p engine.ReplacementPair) []string {
	return []string{p.Marker, p.Original, p.AliasType, p.Group, p.Source.Origin.ExchangeID, p.Source.Origin.OccurrenceID, p.Source.Origin.RuleVersion, p.Source.RuleID, p.Source.EntityType}
}

// Explicit binary encoding preserves arbitrary string bytes, including invalid
// UTF-8, and deliberately includes Original (generic JSON does not).
func (s *Store) snapshotSize(p engine.StateSnapshot) (int, error) {
	if len(p.Pairs) > s.opts.MaxPairs {
		return 0, ErrLimit
	}
	if len(p.ChainID) > 1024 {
		return 0, ErrInvalid
	}
	size := 12 + len(p.ChainID)
	if size > s.opts.MaxSnapshotBytes {
		return 0, ErrLimit
	}
	seen := make(map[string]struct{}, len(p.Pairs))
	for _, v := range p.Pairs {
		if v.Marker == "" || v.Original == "" {
			return 0, ErrInvalid
		}
		if _, ok := seen[v.Marker]; ok {
			return 0, ErrInvalid
		}
		seen[v.Marker] = struct{}{}
		for _, f := range fields(v) {
			if len(f) > s.opts.MaxSnapshotBytes-size-4 {
				return 0, ErrLimit
			}
			size += 4 + len(f)
		}
	}
	return size, nil
}

func (s *Store) encode(p engine.StateSnapshot) ([]byte, error) {
	size, err := s.snapshotSize(p)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, size)
	b = binary.BigEndian.AppendUint32(b, snapshotVersion)
	b = binary.BigEndian.AppendUint32(b, uint32(len(p.Pairs)))
	b = binary.BigEndian.AppendUint32(b, uint32(len(p.ChainID)))
	b = append(b, p.ChainID...)
	for _, v := range p.Pairs {
		for _, f := range fields(v) {
			b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
			b = append(b, f...)
		}
	}
	return b, nil
}

func (s *Store) decode(data []byte) (engine.StateSnapshot, error) {
	return s.decodeVersion(data, snapshotVersion, 0)
}

func (s *Store) decodeVersion(data []byte, expected, extra int) (engine.StateSnapshot, error) {
	if len(data) > s.opts.MaxSnapshotBytes || len(data) < 12 {
		return engine.StateSnapshot{}, ErrCorrupt
	}
	version, n := binary.BigEndian.Uint32(data[:4]), binary.BigEndian.Uint32(data[4:8])
	chainSize := binary.BigEndian.Uint32(data[8:12])
	if chainSize == 0 || chainSize > 1024 || uint64(chainSize) > uint64(len(data)-12) {
		return engine.StateSnapshot{}, ErrCorrupt
	}
	if version != uint32(expected) || extra > s.opts.MaxPairs || uint64(n) > uint64(s.opts.MaxPairs-extra) || uint64(n)*36 > uint64(len(data)-12-int(chainSize)) {
		return engine.StateSnapshot{}, ErrCorrupt
	}
	p := engine.StateSnapshot{ChainID: string(data[12 : 12+int(chainSize)]), Pairs: make([]engine.ReplacementPair, int(n), int(n)+extra)}
	offset := 12 + int(chainSize)
	for i := range p.Pairs {
		v := &p.Pairs[i]
		dest := []*string{&v.Marker, &v.Original, &v.AliasType, &v.Group, &v.Source.Origin.ExchangeID, &v.Source.Origin.OccurrenceID, &v.Source.Origin.RuleVersion, &v.Source.RuleID, &v.Source.EntityType}
		for _, d := range dest {
			if len(data)-offset < 4 {
				return engine.StateSnapshot{}, ErrCorrupt
			}
			size := binary.BigEndian.Uint32(data[offset : offset+4])
			offset += 4
			if uint64(size) > uint64(len(data)-offset) {
				return engine.StateSnapshot{}, ErrCorrupt
			}
			*d = string(data[offset : offset+int(size)])
			offset += int(size)
		}
	}
	if offset != len(data) {
		return engine.StateSnapshot{}, ErrCorrupt
	}
	// Validate without exposing any malformed field in the error.
	_, err := s.snapshotSize(p)
	if err != nil {
		return engine.StateSnapshot{}, ErrCorrupt
	}
	return p, nil
}

func associated(scope string, chain, id, epoch string) []byte {
	var b bytes.Buffer
	b.WriteString("llm-guard/state/snapshot\x00")
	binary.Write(&b, binary.BigEndian, uint32(2))
	for _, v := range []string{scope, chain, id, epoch} {
		putString(&b, v)
	}
	return b.Bytes()
}

func aead(key StorageKey) (cipher.AEAD, error) {
	if key.ID == "" || len(key.ID) > 1024 || len(key.Bytes) != 32 {
		return nil, ErrKeyUnavailable
	}
	copied := bytes.Clone(key.Bytes)
	defer clear(copied)
	block, err := aes.NewCipher(copied)
	if err != nil {
		return nil, ErrKeyUnavailable
	}
	return cipher.NewGCM(block)
}

func (s *Store) seal(ctx context.Context, tx *sql.Tx, scope engine.Scope, id string, p engine.StateSnapshot, base string, depth int) (string, []byte, error) {
	data, err := s.encode(p)
	if err != nil {
		return "", nil, err
	}
	defer clear(data)
	key, err := s.opts.Keys.Current(ctx, scope)
	if err != nil {
		return "", nil, ErrKeyUnavailable
	}
	a, err := aead(key)
	if err != nil {
		return "", nil, err
	}
	// Usage and ciphertext commit together. Rolled-back ciphertext is never
	// returned to callers; this counts persisted encryptions, not Seal calls.
	var used int64
	err = tx.QueryRowContext(ctx, `INSERT INTO state_epoch_usage VALUES(?,1)
ON CONFLICT(epoch) DO UPDATE SET seals=seals+1 RETURNING seals`, key.ID).Scan(&used)
	if err != nil {
		return "", nil, databaseError(ctx, err)
	}
	if used > sealBudget {
		return "", nil, ErrRotationRequired
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", nil, ErrStorage
	}
	return key.ID, a.Seal(nonce, nonce, data, nodeAssociated(s.scopeKey(scope), s.chainKey(scope, p.ChainID), id, key.ID, base, uint32(depth))), nil
}

func nodeAssociated(scope, chain, id, epoch, base string, depth uint32) []byte {
	var b bytes.Buffer
	b.WriteString("llm-guard/state/node\x00")
	binary.Write(&b, binary.BigEndian, uint32(3))
	for _, v := range []string{scope, chain, id, epoch, base} {
		putString(&b, v)
	}
	binary.Write(&b, binary.BigEndian, depth)
	return b.Bytes()
}

func (s *Store) unsealNode(ctx context.Context, scope engine.Scope, n node, keys map[string]cipher.AEAD, extra int) (engine.StateSnapshot, error) {
	if (n.version != 2 && n.version != snapshotVersion) || n.depth < 0 || n.depth > maxNodeDepth ||
		(n.base.Valid && len(n.base.String) != 64) || (!n.base.Valid && n.depth != 0) ||
		(n.base.Valid && n.depth == 0) || (n.version == 2 && (n.base.Valid || n.depth != 0)) ||
		len(n.body) > s.opts.MaxSnapshotBytes+28 {
		return engine.StateSnapshot{}, ErrCorrupt
	}
	a, ok := keys[n.epoch]
	if !ok {
		key, err := s.opts.Keys.Lookup(ctx, scope, n.epoch)
		if err != nil || key.ID != n.epoch {
			return engine.StateSnapshot{}, ErrKeyUnavailable
		}
		a, err = aead(key)
		if err != nil {
			return engine.StateSnapshot{}, err
		}
		if keys != nil {
			keys[n.epoch] = a
		}
	}
	if len(n.body) < a.NonceSize()+a.Overhead() {
		return engine.StateSnapshot{}, ErrCorrupt
	}
	aad := nodeAssociated(s.scopeKey(scope), n.chain, n.id, n.epoch, n.base.String, uint32(n.depth))
	if n.version == 2 {
		aad = associated(s.scopeKey(scope), n.chain, n.id, n.epoch)
	}
	data, err := a.Open(nil, n.body[:a.NonceSize()], n.body[a.NonceSize():], aad)
	if err != nil {
		return engine.StateSnapshot{}, ErrCorrupt
	}
	defer clear(data)
	if len(data) < 4 || binary.BigEndian.Uint32(data[:4]) != uint32(n.version) {
		return engine.StateSnapshot{}, ErrCorrupt
	}
	p, err := s.decodeVersion(data, n.version, extra)
	if err == nil && s.chainKey(scope, p.ChainID) != n.chain {
		return engine.StateSnapshot{}, ErrCorrupt
	}
	return p, err
}

func sameMappings(a, b engine.StateSnapshot) bool {
	if len(a.Pairs) != len(b.Pairs) {
		return false
	}
	left := append([]engine.ReplacementPair(nil), a.Pairs...)
	right := append([]engine.ReplacementPair(nil), b.Pairs...)
	sort.Slice(left, func(i, j int) bool { return left[i].Marker < left[j].Marker })
	sort.Slice(right, func(i, j int) bool { return right[i].Marker < right[j].Marker })
	for i, p := range left {
		q := right[i]
		if p.Marker != q.Marker || p.Original != q.Original || p.AliasType != q.AliasType || p.Group != q.Group {
			return false
		}
	}
	return true
}
