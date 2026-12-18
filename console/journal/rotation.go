package journal

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
)

// SealBudget is 256 times below the 2^32 random-nonce invocation ceiling.
// Every attempted seal consumes a durable reservation, including failed writes,
// duplicate rule versions and Rewrap. Counts never decrease on prune/rollback.
const SealBudget int64 = 1 << 24

// ErrRotationRequired is returned when the active epoch's seal budget is
// exhausted and the key provider cannot provision a new epoch.
var ErrRotationRequired = errors.New("journal encryption epoch exhausted; key rotation required")

// RotatingKeyProvider provisions a fresh independent key without changing the
// operator's configured base epoch. FileKeys implements it; external providers
// without it fail closed at the budget until Current returns a fresh epoch.
type RotatingKeyProvider interface {
	NewEpoch(context.Context) (Key, error)
}

// NewEpoch creates and returns a key under a new random "auto-" epoch. The
// configured Epoch is left unchanged.
func (k FileKeys) NewEpoch(ctx context.Context) (Key, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return Key{}, err
	}
	k.Epoch = "auto-" + hex.EncodeToString(b)
	if err := k.Create(); err != nil {
		return Key{}, err
	}
	return k.Current(ctx)
}

const rotationSchema = `CREATE TABLE IF NOT EXISTS epoch_usage(epoch TEXT PRIMARY KEY,seals INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS epoch_heads(base TEXT PRIMARY KEY,active TEXT NOT NULL);`

func (s *Store) initRotation(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, rotationSchema); err != nil {
		return err
	}
	// Pre-budget schema-3 files have no trustworthy lifetime count. Retain their
	// keys for reads but require fresh epochs before another seal under those keys.
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO epoch_usage SELECT epoch,? FROM (SELECT epoch FROM secrets UNION SELECT epoch FROM versions)`, SealBudget)
	if err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) baseEpoch(ctx context.Context) (string, error) {
	if k, ok := s.keys.(FileKeys); ok {
		return k.Epoch, nil
	}
	k, err := s.keys.Current(ctx)
	if err != nil {
		return "", err
	}
	if _, err = aead(k); err != nil {
		return "", err
	}
	return k.ID, nil
}

// ActiveEpoch reports the automatic successor of the operator's configured key.
func (s *Store) ActiveEpoch(ctx context.Context) (string, error) {
	return s.activeEpoch(ctx, s.readDB)
}

func (s *Store) activeEpoch(ctx context.Context, q queryer) (string, error) {
	base, err := s.baseEpoch(ctx)
	if err != nil {
		return "", err
	}
	var active string
	err = q.QueryRowContext(ctx, "SELECT active FROM epoch_heads WHERE base=?", base).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return base, nil
	}
	return active, err
}
func (s *Store) reserveKey(ctx context.Context, n int64) (Key, error) {
	if n <= 0 || n > SealBudget {
		return Key{}, ErrRotationRequired
	}
	base, err := s.baseEpoch(ctx)
	if err != nil {
		return Key{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Key{}, err
	}
	defer tx.Rollback()
	// BEGIN IMMEDIATE acquires the writer lock before reading the head,
	// serializing independent processes as well as goroutines.
	if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO epoch_heads VALUES(?,?)", base, base); err != nil {
		return Key{}, err
	}
	var active string
	if err = tx.QueryRowContext(ctx, "SELECT active FROM epoch_heads WHERE base=?", base).Scan(&active); err != nil {
		return Key{}, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO epoch_usage VALUES(?,0)", active); err != nil {
		return Key{}, err
	}
	var used int64
	if err = tx.QueryRowContext(ctx, "SELECT seals FROM epoch_usage WHERE epoch=?", active).Scan(&used); err != nil {
		return Key{}, err
	}
	var key Key
	if used < 0 || used > SealBudget {
		return Key{}, ErrCorrupt
	}
	if used+n > SealBudget {
		rotator, ok := s.keys.(RotatingKeyProvider)
		if !ok {
			return Key{}, ErrRotationRequired
		}
		key, err = rotator.NewEpoch(ctx)
		if err != nil {
			return Key{}, err
		}
		if _, err = aead(key); err != nil {
			return Key{}, err
		}
		// INSERT (not upsert) rejects reused IDs, even after all records expired.
		if _, err = tx.ExecContext(ctx, "INSERT INTO epoch_usage VALUES(?,0)", key.ID); err != nil {
			return Key{}, err
		}
		active = key.ID
		if _, err = tx.ExecContext(ctx, "UPDATE epoch_heads SET active=? WHERE base=?", active, base); err != nil {
			return Key{}, err
		}
	} else {
		key, err = s.keys.Lookup(ctx, active)
		if err != nil {
			return Key{}, err
		}
		if key.ID != active {
			return Key{}, ErrKeyUnavailable
		}
		if _, err = aead(key); err != nil {
			return Key{}, err
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE epoch_usage SET seals=seals+? WHERE epoch=?", n, active); err != nil {
		return Key{}, err
	}
	// Committed before encryption: failed or interrupted data transactions still
	// consume their nonce budget. FULL synchronization is mandatory for this DB.
	if err = tx.Commit(); err != nil {
		return Key{}, err
	}
	return key, nil
}
