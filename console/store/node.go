package store

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// The read limit is independent of the configurable write depth so lowering
// MaxDeltaDepth never makes existing history unreadable.
const maxNodeDepth = 1 << 16

type node struct {
	id, chain, epoch string
	version, depth   int
	base             sql.NullString
	body             []byte
}

// Bounds are applied in SQL before allocating potentially corrupted blobs.
const nodeColumns = `CASE WHEN length(response)=64 THEN response ELSE NULL END,
 CASE WHEN length(chain)=64 THEN chain ELSE NULL END,version,
 CASE WHEN length(CAST(epoch AS BLOB))<=1024 THEN epoch ELSE NULL END,
 CASE WHEN typeof(body)='blob' AND length(body)<=?3 THEN body ELSE NULL END,
 CASE WHEN base IS NULL OR length(base)=64 THEN base ELSE '' END,depth`

const materializeSQL = `WITH RECURSIVE a(n,id,link,remaining) AS (
 SELECT 0,response,base,depth FROM state_snapshots WHERE scope=?1 AND response=?2 AND base IS NOT NULL
 UNION ALL
 SELECT a.n+1,s.response,s.base,s.depth
 FROM a JOIN state_snapshots s ON s.scope=?1 AND s.response=a.link
 WHERE a.n<?4 AND s.depth=a.remaining-1),
 nodes(n,id,chain,version,epoch,body,base,depth) AS (
 SELECT -1,` + nodeColumns + ` FROM state_snapshots WHERE scope=?1 AND response=?2 AND base IS NULL
 UNION ALL
 SELECT a.n,` + nodeColumns + ` FROM a CROSS JOIN state_snapshots s ON s.scope=?1 AND s.response=a.id)
 SELECT id,chain,version,epoch,body,base,depth FROM nodes ORDER BY n`

func (s *Store) materialize(ctx context.Context, tx *sql.Tx, scope engine.Scope, id string, now time.Time, query *sql.Stmt) (head node, p engine.StateSnapshot, found bool, err error) {
	// The common standalone case avoids preparing/executing the ancestry plan.
	// A delta needs at most this lookup plus one CTE, in the same transaction.
	head, found, err = s.standalone(ctx, tx, scope, id)
	if err != nil {
		return head, p, false, err
	}
	if found {
		expires, exists, e := s.checkChain(ctx, tx, scope, head.chain, now)
		if e != nil {
			return head, p, false, e
		}
		if !exists {
			return head, p, false, ErrCorrupt
		}
		if expires <= now.UnixNano() {
			return head, p, false, nil
		}
		p, err = s.unsealNode(ctx, scope, head, nil, 0)
		return head, p, err == nil, err
	}
	// Keep ciphertext out of the recursive queue: copying large checkpoint
	// blobs into SQLite's temporary records dominates standalone reads.
	// Both ancestry edges and the final body lookup use (scope,response) PK.
	// CROSS JOIN keeps ancestry as the outer loop instead of scanning a scope.
	// Exactly one UNION ALL arm is nonempty. Standalone snapshots bypass the
	// recursive queue and sorter entirely; delta ancestry is ordered explicitly.
	bound := tx.StmtContext(ctx, query)
	defer bound.Close()
	rows, err := bound.QueryContext(ctx, s.scopeKey(scope), id, s.opts.MaxSnapshotBytes+28, maxNodeDepth)
	if err != nil {
		return head, p, false, databaseError(ctx, err)
	}
	defer rows.Close()
	keys := make(map[string]cipher.AEAD)
	seen := make(map[string]struct{})
	count, size := 0, 0
	previous := node{}
	for rows.Next() {
		if err = ctx.Err(); err != nil {
			return head, p, false, err
		}
		var n node
		if err = rows.Scan(&n.id, &n.chain, &n.version, &n.epoch, &n.body, &n.base, &n.depth); err != nil {
			return head, p, false, ErrCorrupt
		}
		if count == 0 {
			if n.id != id {
				return head, p, false, ErrCorrupt
			}
			head = n
			expires, exists, e := s.checkChain(ctx, tx, scope, n.chain, now)
			if e != nil {
				return head, p, false, e
			}
			if !exists {
				return head, p, false, ErrCorrupt
			}
			if expires <= now.UnixNano() {
				return head, p, false, nil
			}
		} else if n.chain != head.chain || !previous.base.Valid || previous.base.String != n.id || n.depth != previous.depth-1 {
			return head, p, false, ErrCorrupt
		}
		extra := 0
		if !n.base.Valid {
			extra = len(p.Pairs)
		}
		part, e := s.unsealNode(ctx, scope, n, keys, extra)
		if e != nil {
			return head, p, false, e
		}
		// A standalone node is already fully validated by decode. Avoid a second
		// marker map, pair copy and size pass on this common path.
		if count == 0 && !n.base.Valid {
			return head, part, true, nil
		}
		if count == 0 {
			p.ChainID = part.ChainID
			size = 12 + len(p.ChainID)
		}
		if len(part.Pairs) > s.opts.MaxPairs-len(p.Pairs) {
			return head, p, false, ErrCorrupt
		}
		// GCM preserves plaintext length (12-byte nonce + 16-byte tag). decode
		// has validated the complete node; count its encoded pair bytes once,
		// excluding the repeated version/count/chain header.
		pairBytes := len(n.body) - 28 - 12 - len(part.ChainID)
		if pairBytes > s.opts.MaxSnapshotBytes-size {
			return head, p, false, ErrCorrupt
		}
		size += pairBytes
		for _, pair := range part.Pairs {
			if _, ok := seen[pair.Marker]; ok {
				return head, p, false, ErrCorrupt
			}
			// The root has no successors in this traversal. Its own marker
			// uniqueness was already checked by decode.
			if n.base.Valid {
				seen[pair.Marker] = struct{}{}
			}
		}
		if !n.base.Valid {
			// The checkpoint allocation reserves room for the accumulated small
			// deltas. Copy only those deltas, not the entire checkpoint again.
			p.Pairs = append(part.Pairs, p.Pairs...)
		} else {
			p.Pairs = append(p.Pairs, part.Pairs...)
		}
		previous = n
		count++
	}
	if err = rows.Err(); err != nil {
		return head, p, false, databaseError(ctx, err)
	}
	if count == 0 {
		return head, p, false, nil
	}
	if previous.base.Valid || previous.depth != 0 || count != head.depth+1 {
		return head, p, false, ErrCorrupt
	}
	return head, p, true, nil
}

func (s *Store) standalone(ctx context.Context, tx *sql.Tx, scope engine.Scope, id string) (n node, found bool, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+nodeColumns+` FROM state_snapshots WHERE scope=?1 AND response=?2 AND base IS NULL`, s.scopeKey(scope), id, s.opts.MaxSnapshotBytes+28)
	if err != nil {
		return n, false, databaseError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return n, false, databaseError(ctx, rows.Err())
	}
	if err = rows.Scan(&n.id, &n.chain, &n.version, &n.epoch, &n.body, &n.base, &n.depth); err != nil {
		if ctx.Err() != nil {
			return n, false, ctx.Err()
		}
		return n, false, ErrCorrupt
	}
	return n, true, nil
}

// delta treats hints as untrusted candidates, never as authority to inherit
// pairs. Database/context failures remain errors, not optimization misses.
func (s *Store) delta(ctx context.Context, tx *sql.Tx, scope engine.Scope, p engine.StateSnapshot, now time.Time) (string, int, []engine.ReplacementPair, error) {
	raw, ok := p.Base(scope)
	if !ok || len(raw) > 1024 || p.ChainID == "" {
		return "", 0, p.Pairs, nil
	}
	id := s.responseKey(scope, raw)
	n, base, found, err := s.materialize(ctx, tx, scope, id, now, s.writeNodes)
	if err != nil {
		if ctx.Err() != nil {
			return "", 0, nil, ctx.Err()
		}
		if errors.Is(err, ErrCorrupt) || errors.Is(err, ErrKeyUnavailable) {
			return "", 0, p.Pairs, nil
		}
		return "", 0, nil, err
	}
	if !found || n.chain != s.chainKey(scope, p.ChainID) || n.depth >= s.opts.MaxDeltaDepth {
		return "", 0, p.Pairs, nil
	}
	// Index the caller's slice rather than copying nine-string pairs into a map.
	pairs := make(map[string]int, len(p.Pairs))
	for i, pair := range p.Pairs {
		pairs[pair.Marker] = i
	}
	for _, pair := range base.Pairs {
		if i, ok := pairs[pair.Marker]; !ok || p.Pairs[i] != pair {
			return "", 0, p.Pairs, nil
		}
		delete(pairs, pair.Marker)
	}
	added := make([]engine.ReplacementPair, 0, len(pairs))
	for _, pair := range p.Pairs {
		if _, ok := pairs[pair.Marker]; ok {
			added = append(added, pair)
		}
	}
	return id, n.depth + 1, added, nil
}

func (s *Store) readNode(ctx context.Context, tx *sql.Tx, scope engine.Scope, id string) (node, error) {
	var n node
	err := tx.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM state_snapshots WHERE scope=?1 AND response=?2`, s.scopeKey(scope), id, s.opts.MaxSnapshotBytes+28).Scan(&n.id, &n.chain, &n.version, &n.epoch, &n.body, &n.base, &n.depth)
	if errors.Is(err, sql.ErrNoRows) {
		return n, ErrCorrupt
	}
	if err != nil {
		return n, databaseError(ctx, err)
	}
	return n, nil
}
