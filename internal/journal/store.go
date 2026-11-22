package journal

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type Store struct {
	db  *sql.DB
	ttl time.Duration
	now func() time.Time
}

// Index the numeric metrics once on write. Missing fields in historical
// summaries yield NULL and each metric has its own count of known values.
const (
	requestSizeExpr     = `CAST(json_extract(CAST(summary AS TEXT), '$.request_body_bytes') AS INTEGER)`
	processingNSExpr    = `CAST(json_extract(CAST(summary AS TEXT), '$.request_processing_ns') AS INTEGER)`
	requestFindingsExpr = `CAST(json_extract(CAST(summary AS TEXT), '$.request_findings') AS INTEGER)`
)

func Open(dir string, ttl time.Duration, now func() time.Time) (*Store, error) {
	if dir == "" || ttl <= 0 || now == nil {
		return nil, errors.New("invalid journal directory, clock or retention")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("journal directory requires owner-only permissions")
	}
	path, err := filepath.Abs(filepath.Join(dir, "journal.db"))
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = file.Close(); err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		return nil, err
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "_journal_mode=WAL&_foreign_keys=on&_busy_timeout=2500&_secure_delete=on"}
	db, err := sql.Open("sqlite3", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db, ttl, now}
	_, err = db.Exec(`
 CREATE TABLE IF NOT EXISTS flows(id TEXT PRIMARY KEY, finished INTEGER NOT NULL, revision TEXT NOT NULL, summary BLOB NOT NULL, bodies BLOB NOT NULL);
 CREATE INDEX IF NOT EXISTS flows_finished ON flows(finished DESC,id);
 CREATE INDEX IF NOT EXISTS flows_request_metrics ON flows(finished, ` + requestSizeExpr + `, ` + processingNSExpr + `, ` + requestFindingsExpr + `);
 CREATE TABLE IF NOT EXISTS hits(flow_id TEXT REFERENCES flows(id) ON DELETE CASCADE, id TEXT NOT NULL, seq INTEGER NOT NULL, rule_id TEXT NOT NULL, revision TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY(flow_id,id));
 CREATE INDEX IF NOT EXISTS hits_by_rule ON hits(rule_id, flow_id,seq);
 CREATE TABLE IF NOT EXISTS versions(rule_id TEXT NOT NULL, revision TEXT NOT NULL, yaml TEXT NOT NULL, PRIMARY KEY(rule_id,revision));`)
	if err == nil {
		err = s.Prune(context.Background())
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}
func (s *Store) Close() error  { return s.db.Close() }
func (s *Store) cutoff() int64 { return s.now().Add(-s.ttl).UnixNano() }
func (s *Store) Prune(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM flows WHERE finished<=?", s.cutoff()); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM versions WHERE NOT EXISTS (SELECT 1 FROM flows WHERE flows.revision=versions.revision) AND NOT EXISTS (SELECT 1 FROM hits WHERE hits.revision=versions.revision AND hits.rule_id=versions.rule_id)`); err != nil {
		return err
	}
	return tx.Commit()
}

// Put commits one complete exchange, its ordered occurrences and immutable rule versions.
func (s *Store) Put(ctx context.Context, r Record) error {
	if r.ID == "" {
		return errors.New("missing flow id")
	}
	if r.Finished.IsZero() {
		r.Finished = s.now()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	hits := r.Hits
	r.Hits = nil
	bodies, err := json.Marshal([4]Body{r.OriginalRequest, r.SentRequest, r.ReceivedResponse, r.ClientResponse})
	if err != nil {
		return err
	}
	r.OriginalRequest, r.SentRequest, r.ReceivedResponse, r.ClientResponse = Body{}, Body{}, Body{}, Body{}
	summary, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO flows VALUES(?,?,?,?,?)", r.ID, r.Finished.UnixNano(), r.Revision, summary, bodies)
	if err != nil {
		return err
	}
	for id, src := range r.RuleYAML {
		if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO versions VALUES(?,?,?)", id, r.Revision, src); err != nil {
			return err
		}
	}
	for i, h := range hits {
		h.FlowID = r.ID
		if h.Revision == "" {
			h.Revision = r.Revision
		}
		data, err := json.Marshal(h)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO hits VALUES(?,?,?,?,?,?)", r.ID, h.ID, i, h.RuleID, h.Revision, data); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *Store) Flow(ctx context.Context, id string) (Record, error) {
	var r Record
	var summary, bodies []byte
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return r, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, "SELECT summary,bodies FROM flows WHERE id=? AND finished>?", id, s.cutoff()).Scan(&summary, &bodies)
	if err != nil {
		return r, err
	}
	var b [4]Body
	if err = json.Unmarshal(summary, &r); err != nil {
		return r, err
	}
	if err = json.Unmarshal(bodies, &b); err != nil {
		return r, err
	}
	r.OriginalRequest, r.SentRequest, r.ReceivedResponse, r.ClientResponse = b[0], b[1], b[2], b[3]
	rows, err := tx.QueryContext(ctx, "SELECT data FROM hits WHERE flow_id=? ORDER BY seq", id)
	if err != nil {
		return r, err
	}
	r.Hits, err = decodeRows[Hit](rows)
	return r, err
}
func decodeRows[T any](rows *sql.Rows) ([]T, error) {
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var b []byte
		var t T
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
func page(n int) int {
	if n <= 0 {
		return 50
	}
	return min(n, 500)
}
func (s *Store) List(ctx context.Context, limit, offset int) ([]Record, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT summary FROM flows WHERE finished>? ORDER BY finished DESC,id DESC LIMIT ? OFFSET ?", s.cutoff(), page(limit), max(0, offset))
	if err != nil {
		return nil, err
	}
	return decodeRows[Record](rows)
}

func (s *Store) RequestSizeStats(ctx context.Context) (RequestSizeStats, error) {
	var stats RequestSizeStats
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(size), COALESCE(SUM(size), 0), MAX(size),
		COUNT(processing_ns), COALESCE(SUM(processing_ns), 0), MAX(processing_ns),
		COUNT(findings), COALESCE(SUM(findings), 0)
		FROM (SELECT `+requestSizeExpr+` AS size, `+processingNSExpr+` AS processing_ns, `+requestFindingsExpr+` AS findings
			FROM flows INDEXED BY flows_request_metrics WHERE finished>?)`, s.cutoff()).
		Scan(&stats.Requests, &stats.Measured, &stats.TotalBytes, &stats.MaxBytes,
			&stats.TimedRequests, &stats.TotalProcessingNS, &stats.MaxProcessingNS, &stats.ScannedRequests, &stats.TotalFindings)
	return stats, err
}

func (s *Store) Hits(ctx context.Context, rule string, limit, offset int) ([]Hit, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.data FROM hits h JOIN flows f ON f.id=h.flow_id WHERE h.rule_id=? AND f.finished>? ORDER BY f.finished DESC,f.id DESC,h.seq DESC LIMIT ? OFFSET ?`, rule, s.cutoff(), page(limit), max(0, offset))
	if err != nil {
		return nil, err
	}
	return decodeRows[Hit](rows)
}
func (s *Store) RuleVersion(ctx context.Context, id, rev string) (string, error) {
	var yaml string
	err := s.db.QueryRowContext(ctx, `SELECT yaml FROM versions v WHERE rule_id=? AND revision=? AND (EXISTS(SELECT 1 FROM flows WHERE revision=v.revision AND finished>?) OR EXISTS(SELECT 1 FROM hits h JOIN flows f ON f.id=h.flow_id WHERE h.rule_id=v.rule_id AND h.revision=v.revision AND f.finished>?))`, id, rev, s.cutoff(), s.cutoff()).Scan(&yaml)
	return yaml, err
}
func (s *Store) Rules(ctx context.Context) ([]Rule, error) {
	rows, err := s.db.QueryContext(ctx, `WITH live AS (SELECT id,revision,finished FROM flows WHERE finished>?),
 catalog AS (SELECT v.rule_id, v.revision,MAX(f.finished) AS t FROM versions v JOIN live f USING(revision) GROUP BY v.rule_id,v.revision),
 ids AS (SELECT rule_id FROM catalog UNION SELECT rule_id FROM hits JOIN live ON hits.flow_id=live.id),
 ranked AS (SELECT h.rule_id,h.revision,h.flow_id,h.id,COUNT(*) OVER (PARTITION BY h.rule_id) n,ROW_NUMBER() OVER(PARTITION BY h.rule_id ORDER BY f.finished DESC,f.id DESC,h.seq DESC) pos FROM hits h JOIN live f ON f.id=h.flow_id)
 SELECT ids.rule_id,COALESCE((SELECT revision FROM catalog c WHERE c.rule_id=ids.rule_id ORDER BY t DESC,revision DESC LIMIT 1),r.revision,''),COALESCE(r.n,0),COALESCE(r.flow_id,''),COALESCE(r.id,'') FROM ids LEFT JOIN ranked r ON ids.rule_id=r.rule_id AND r.pos=1 ORDER BY ids.rule_id`, s.cutoff())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Revision, &r.Count, &r.LastFlow, &r.LastHit); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
