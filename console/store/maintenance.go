package store

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// Prune performs no key lookups or authentication. Expired history can be
// discarded safely: absence never grants permission to disclose data.
func (s *Store) Prune(ctx context.Context) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM state_chains WHERE expires<=?", s.opts.Clock().UnixNano()); err != nil {
			return databaseError(ctx, err)
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM state_scopes WHERE entries=0 AND NOT EXISTS(SELECT 1 FROM state_chains WHERE state_chains.scope=state_scopes.scope)")
		return databaseError(ctx, err)
	})
}

// EpochReferences reads transactionally maintained reference counters, including
// expired rows until Prune removes them. A host may retire an epoch only after
// all writers use a newer Current and its count is zero; also consider backups.
func (s *Store) EpochReferences(ctx context.Context) (map[string]int64, error) {
	rows, err := s.readDB.QueryContext(ctx, "SELECT epoch,refs FROM state_epochs WHERE refs>0")
	if err != nil {
		return nil, databaseError(ctx, err)
	}
	defer rows.Close()
	refs := make(map[string]int64)
	for rows.Next() {
		var epoch string
		var n int64
		if err = rows.Scan(&epoch, &n); err != nil {
			return nil, databaseError(ctx, err)
		}
		refs[epoch] = n
	}
	return refs, databaseError(ctx, rows.Err())
}

func (s *Store) rewrapChain(ctx context.Context, tx *sql.Tx, scope engine.Scope, chain string) error {
	now := s.opts.Clock()
	expires, exists, err := s.checkChain(ctx, tx, scope, chain, now)
	if err != nil {
		return err
	}
	if !exists || expires <= now.UnixNano() {
		return nil
	}
	current, err := s.opts.Keys.Current(ctx, scope)
	if err != nil {
		return ErrKeyUnavailable
	}
	if _, err = aead(current); err != nil {
		return err
	}
	// Bounded by MaxEntriesPerChain; collect only IDs, not all plaintexts/blobs.
	rows, err := tx.QueryContext(ctx, "SELECT CASE WHEN length(response)=64 THEN response ELSE NULL END FROM state_snapshots WHERE scope=? AND chain=? AND epoch!=?", s.scopeKey(scope), chain, current.ID)
	if err != nil {
		return databaseError(ctx, err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		ids = append(ids, id)
		if len(ids) > s.opts.MaxEntriesPerChain {
			err = ErrLimit
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return databaseError(ctx, err)
	}

	nodeKeys := make(map[string]cipher.AEAD)
	for _, id := range ids {
		n, e := s.readNode(ctx, tx, scope, id)
		if e != nil {
			return e
		}
		if n.chain != chain {
			return ErrCorrupt
		}
		p, e := s.unsealNode(ctx, scope, n, nodeKeys, 0)
		if e != nil {
			return e
		}
		epoch, body, e := s.seal(ctx, tx, scope, id, p, n.base.String, n.depth)
		if e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE state_snapshots SET version=?,epoch=?,body=? WHERE scope=? AND response=?", snapshotVersion, epoch, body, s.scopeKey(scope), id); e != nil {
			return databaseError(ctx, e)
		}
	}

	rows, err = tx.QueryContext(ctx, "SELECT CASE WHEN length(completed)=64 THEN completed ELSE NULL END FROM state_renewals WHERE scope=? AND chain=? AND epoch!=?", s.scopeKey(scope), chain, current.ID)
	if err != nil {
		return databaseError(ctx, err)
	}
	ids = nil
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		ids = append(ids, id)
		if len(ids) > s.opts.MaxEntriesPerChain {
			err = ErrLimit
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return databaseError(ctx, err)
	}
	for _, id := range ids {
		if _, err = s.completed(ctx, tx, scope, chain, id, now); err != nil {
			return err
		}
		epoch, proof, e := s.renewalProof(ctx, scope, chain, id)
		if e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE state_renewals SET epoch=?,proof=? WHERE scope=? AND chain=? AND completed=?", epoch, proof, s.scopeKey(scope), chain, id); e != nil {
			return databaseError(ctx, e)
		}
	}
	epoch, proof, err := s.chainProof(ctx, scope, chain, expires)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE state_chains SET epoch=?,proof=? WHERE scope=? AND chain=? AND epoch!=?", epoch, proof, s.scopeKey(scope), chain, epoch)
	return databaseError(ctx, err)
}

// Rewrap rotates live chains independently. A damaged chain cannot block other
// scopes: their transactions still run, and errors are joined for the caller.
// Key providers must keep Current stable during a rotation sweep for convergence.
func (s *Store) Rewrap(ctx context.Context) error {
	// Keyset pagination bounds enumeration memory and releases reader connections
	// before acquiring the writer; no transaction spans the entire database.
	cursor := ""
	var failures []error
	recordFailure := func(err error) {
		if len(failures) < 16 {
			failures = append(failures, err)
		}
	}
	for {
		rows, err := s.readDB.QueryContext(ctx, "SELECT scope,CASE WHEN length(body)<=3112 THEN body ELSE NULL END FROM state_scopes WHERE scope>? ORDER BY scope LIMIT 64", cursor)
		if err != nil {
			return errors.Join(append(failures, databaseError(ctx, err))...)
		}
		type item struct {
			ns   string
			body []byte
		}
		var batch []item
		for rows.Next() {
			var it item
			if err = rows.Scan(&it.ns, &it.body); err != nil {
				break
			}
			batch = append(batch, it)
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			return errors.Join(append(failures, databaseError(ctx, err))...)
		}
		if len(batch) == 0 {
			break
		}
		for _, it := range batch {
			cursor = it.ns
			scope, e := s.scopeFromEnvelope(it.ns, it.body)
			if e != nil {
				recordFailure(e)
				continue
			}
			chainCursor := ""
			for {
				var chain string
				e = s.readDB.QueryRowContext(ctx, "SELECT CASE WHEN length(chain)=64 THEN chain ELSE NULL END FROM state_chains WHERE scope=? AND chain>? AND expires>? ORDER BY chain LIMIT 1", it.ns, chainCursor, s.opts.Clock().UnixNano()).Scan(&chain)
				if errors.Is(e, sql.ErrNoRows) {
					break
				}
				if e != nil {
					recordFailure(databaseError(ctx, e))
					break
				}
				chainCursor = chain
				if e = s.transaction(ctx, func(tx *sql.Tx) error { return s.rewrapChain(ctx, tx, scope, chain) }); e != nil {
					recordFailure(e)
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
		}
	}
	return errors.Join(failures...)
}

// Run retries failed maintenance on each interval, without stopping writes or
// silently swallowing errors. Hosts should supply OnMaintenanceError.
func (s *Store) Run(ctx context.Context) error {
	ticker := time.NewTicker(s.opts.CleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.done:
			return nil
		case <-ticker.C:
			err := s.Prune(ctx)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			err = errors.Join(err, s.Rewrap(ctx))
			if err != nil && s.opts.OnMaintenanceError != nil {
				s.opts.OnMaintenanceError(err)
			}
		}
	}
}
