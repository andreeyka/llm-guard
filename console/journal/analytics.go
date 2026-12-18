package journal

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Analysis metadata and verdicts are kept across journal resets and retention.
const analysisSchema = `
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS verdicts(rule_id TEXT NOT NULL, value TEXT NOT NULL, verdict TEXT NOT NULL,
  at INTEGER NOT NULL, flow_id TEXT NOT NULL, hit_id TEXT NOT NULL, PRIMARY KEY(rule_id, value));`

func fingerprintCheck(key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("llm-guard/journal/fingerprint-key-check/v1"))
	return m.Sum(nil)
}

func (s *Store) initFingerprintKey(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, analysisSchema); err != nil {
		return err
	}
	var check []byte
	err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='fingerprint_key_check'").Scan(&check)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	missing := errors.Is(err, sql.ErrNoRows)
	key, keyErr := s.keys.FingerprintKey(ctx)
	if keyErr != nil && missing {
		if k, ok := s.keys.(FileKeys); ok {
			key = make([]byte, 32)
			if _, err = rand.Read(key); err != nil {
				return err
			}
			if err = k.createFingerprintKey(key); err != nil {
				return err
			}
			key, keyErr = k.FingerprintKey(ctx)
		}
	}
	if keyErr != nil {
		return fmt.Errorf("%w: %v", ErrKeyUnavailable, keyErr)
	}
	if len(key) != 32 {
		return ErrKeyUnavailable
	}
	if !missing && !hmac.Equal(check, fingerprintCheck(key)) {
		return ErrKeyUnavailable
	}
	if missing {
		if _, err = s.db.ExecContext(ctx, "INSERT INTO meta VALUES('fingerprint_key_check',?)", fingerprintCheck(key)); err != nil {
			return err
		}
	}
	s.salt = key
	return nil
}

// migrateFingerprintKey preserves all existing fingerprints and verdicts.
func (s *Store) migrateFingerprintKey() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var salt []byte
	if err = tx.QueryRow("SELECT value FROM meta WHERE key='value_salt'").Scan(&salt); err != nil {
		return err
	}
	if len(salt) != 32 {
		return ErrKeyUnavailable
	}
	if k, ok := s.keys.(FileKeys); ok {
		if err = k.createFingerprintKey(salt); err != nil {
			return fmt.Errorf("journal fingerprint key in %s does not match journal %s: %w", k.Dir, s.path, err)
		}
	} else {
		key, e := s.keys.FingerprintKey(context.Background())
		if e != nil || !hmac.Equal(key, salt) {
			return fmt.Errorf("%w: provider must supply the existing journal value_salt for migration", ErrKeyUnavailable)
		}
	}
	if _, err = tx.Exec("DELETE FROM meta WHERE key='value_salt'"); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO meta VALUES('fingerprint_key_check',?)", fingerprintCheck(salt)); err != nil {
		return err
	}
	if _, err = tx.Exec("PRAGMA user_version=5"); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.finishFingerprintCheckpoint()
}

// finishFingerprintCheckpoint records completion only after the legacy salt is
// removed from database/WAL pages. A crash or busy reader leaves no completion
// marker, so the next Open retries even though schema 5 is already committed.
func (s *Store) finishFingerprintCheckpoint() error {
	var complete int
	if err := s.db.QueryRow("SELECT count(*) FROM meta WHERE key='fingerprint_checkpoint_done'").Scan(&complete); err != nil {
		return err
	}
	if complete != 0 {
		return nil
	}
	var busy, frames, done int
	if err := s.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &done); err != nil {
		return err
	}
	if busy != 0 {
		return fmt.Errorf("journal schema 5 committed but fingerprint checkpoint busy; cleanup pending, stop other journal readers and retry")
	}
	_, err := s.db.Exec("INSERT INTO meta VALUES('fingerprint_checkpoint_done',x'01')")
	return err
}

// Fingerprint identifies a value without revealing it: a keyed hash whose
// key is stored separately from the journal database. Equal values share a fingerprint,
// so distinct values can be counted even when originals are not kept.
func (s *Store) Fingerprint(value string) string {
	m := hmac.New(sha256.New, s.salt)
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

// Verdicts people give to a value a rule found.
const (
	VerdictFalsePositive = "false_positive"
	VerdictConfirmed     = "confirmed"
)

// Verdict is a person's judgement of a rule's value, known by its
// fingerprint. FlowID and HitID reference a retained hit with that value and
// are empty once none remains.
type Verdict struct {
	Rule    string    `json:"rule"`
	Value   string    `json:"value"`
	Verdict string    `json:"verdict"`
	At      time.Time `json:"at"`
	FlowID  string    `json:"flow_id"`
	HitID   string    `json:"hit_id"`
}

// SetVerdict records a verdict for a value of a rule; an empty verdict clears it.
func (s *Store) SetVerdict(ctx context.Context, v Verdict) error {
	if v.Rule == "" || v.Value == "" {
		return errors.New("verdict needs a rule and a value")
	}
	if v.Verdict == "" {
		_, err := s.db.ExecContext(ctx, "DELETE FROM verdicts WHERE rule_id=? AND value=?", v.Rule, v.Value)
		return err
	}
	if v.Verdict != VerdictFalsePositive && v.Verdict != VerdictConfirmed {
		return errors.New("unknown verdict")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO verdicts(rule_id, value, verdict, at, flow_id, hit_id) VALUES(?,?,?,?,?,?)
 ON CONFLICT(rule_id, value) DO UPDATE SET verdict=excluded.verdict, at=excluded.at, flow_id=excluded.flow_id, hit_id=excluded.hit_id`,
		v.Rule, v.Value, v.Verdict, s.now().UnixNano(), v.FlowID, v.HitID)
	return err
}

// Verdicts lists the verdicts of one rule, or of all rules for an empty rule.
func (s *Store) Verdicts(ctx context.Context, rule string) ([]Verdict, error) {
	rows, err := s.readDB.QueryContext(ctx, "SELECT rule_id, value, verdict, at, flow_id, hit_id FROM verdicts WHERE ?='' OR rule_id=? ORDER BY at DESC", rule, rule)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Verdict{}
	for rows.Next() {
		var v Verdict
		var at int64
		if err = rows.Scan(&v.Rule, &v.Value, &v.Verdict, &at, &v.FlowID, &v.HitID); err != nil {
			return nil, err
		}
		v.At = time.Unix(0, at).UTC()
		out = append(out, v)
	}
	return out, rows.Err()
}

// MarkedValues gives every verdict a retained representative. Prefer the hit
// that was marked if its original survives, then the newest available one.
// Expired values remain visible with empty references.
func (s *Store) MarkedValues(ctx context.Context, rule string) ([]Verdict, error) {
	rows, err := s.readDB.QueryContext(ctx, sprintf(ruleHits, "AND h.rule_id=?")+`, ranked AS (
  SELECT x.val, x.flow, x.hit, ROW_NUMBER() OVER (PARTITION BY x.val ORDER BY
    x.orig='' ASC, (x.flow=d.flow_id AND x.hit=d.hit_id) DESC, x.finished DESC, x.flow, x.hit) pos
  FROM x JOIN verdicts d ON d.value=x.val AND d.rule_id=x.rule WHERE x.dir='request')
 SELECT d.value, d.verdict, d.at, COALESCE(x.flow,''), COALESCE(x.hit,'')
 FROM verdicts d LEFT JOIN ranked x ON x.val=d.value AND x.pos=1
 WHERE d.rule_id=? ORDER BY d.at DESC, d.value`, s.cutoff(), rule, rule)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Verdict{}
	for rows.Next() {
		v := Verdict{Rule: rule}
		var at int64
		if err := rows.Scan(&v.Value, &v.Verdict, &at, &v.FlowID, &v.HitID); err != nil {
			return nil, err
		}
		v.At = time.Unix(0, at).UTC()
		out = append(out, v)
	}
	return out, rows.Err()
}

// Count is one bucket of a breakdown.
type Count struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// DayCount is the hits of a rule on one UTC day (YYYY-MM-DD): masked and
// observed request hits and restored response hits.
type DayCount struct {
	Day      string `json:"day"`
	Masked   int    `json:"masked"`
	Observed int    `json:"observed"`
	Restored int    `json:"restored"`
}

// ValueCount is one frequent value of a rule, known by its fingerprint.
type ValueCount struct {
	Value string `json:"value"`
	Count int    `json:"count"`
	Flows int    `json:"flows"`
	// Example and its reference may come from an older retained original.
	ExampleFlow string    `json:"example_flow,omitempty"`
	ExampleHit  string    `json:"example_hit,omitempty"`
	Example     string    `json:"example,omitempty"`
	LastFlow    string    `json:"last_flow"`
	LastHit     string    `json:"last_hit"`
	LastSeen    time.Time `json:"last_seen"`
	Verdict     string    `json:"verdict,omitempty"`
}

// RuleAnalytics describes what one rule found over the retention window.
type RuleAnalytics struct {
	Rule  string    `json:"rule"`
	Since time.Time `json:"since"`
	// Total counts every hit: masked and observed in requests, restored in responses.
	Total    int `json:"total"`
	Masked   int `json:"masked"`
	Observed int `json:"observed"`
	// Covered are observed values another rule masked anyway.
	Covered  int `json:"covered"`
	Restored int `json:"restored"`
	Flows    int `json:"flows"`
	// Values counts distinct fingerprinted request values; Fingerprinted the hits that have one.
	Values        int          `json:"values"`
	Fingerprinted int          `json:"fingerprinted"`
	Days          []DayCount   `json:"days"`
	Endpoints     []Count      `json:"endpoints"`
	Types         []Count      `json:"types"`
	Paths         []Count      `json:"paths"`
	Lost          int          `json:"lost"`
	LostTo        []Count      `json:"lost_to"`
	CoveredBy     []Count      `json:"covered_by"`
	Top           []ValueCount `json:"top"`
	Verdicts      struct {
		FalsePositive int `json:"false_positive"`
		Confirmed     int `json:"confirmed"`
		// FalseHits are request hits whose value is marked false positive.
		FalseHits int `json:"false_hits"`
	} `json:"verdicts"`
}

// ruleHits selects the hits of the retention window with the fields analytics reads.
const ruleHits = `WITH x AS (SELECT h.rule_id rule, h.id hit, f.id flow, f.finished finished, f.endpoint endpoint,
  json_extract(h.data,'$.direction') dir, COALESCE(json_extract(h.data,'$.observed'),0) obs,
  COALESCE(json_extract(h.data,'$.covered_by'),'') cov, COALESCE(json_extract(h.data,'$.value'),'') val,
  COALESCE(json_extract(h.data,'$.type'),'') typ,
  CASE WHEN json_extract(h.data,'$.has_original') THEN '1' ELSE '' END orig
  FROM hits h JOIN flows f ON f.id=h.flow_id WHERE f.finished>? %s)`

// Older flow summaries have no shadowed array and contribute no rows.
const shadowedEntries = `SELECT p.value->>'$.rule' rule, p.value->>'$.by' winner,
  p.value->>'$.count' n, f.finished FROM flows f, json_each(f.summary,'$.shadowed') p WHERE f.finished>?`

func (s *Store) counts(ctx context.Context, q queryer, query string, args ...any) ([]Count, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Count{}
	for rows.Next() {
		var c Count
		if err = rows.Scan(&c.Key, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

var testHookAfterTop func()

// RuleAnalytics aggregates the hits of one rule.
func (s *Store) RuleAnalytics(ctx context.Context, rule string, top int) (RuleAnalytics, error) {
	cut := s.cutoff()
	a := RuleAnalytics{Rule: rule, Since: time.Unix(0, cut).UTC(), Days: []DayCount{}, Top: []ValueCount{}}
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return a, err
	}
	defer tx.Rollback()
	cache := aeadCache{keys: s.keys}
	with := sprintf(ruleHits, "AND h.rule_id=?")
	args := []any{cut, rule}
	err = tx.QueryRowContext(ctx, with+`SELECT COUNT(*),
  COALESCE(SUM(dir='request' AND obs=0),0), COALESCE(SUM(dir='request' AND obs<>0),0), COALESCE(SUM(obs<>0 AND cov<>''),0),
  COALESCE(SUM(dir='response'),0), COUNT(DISTINCT flow),
  COUNT(DISTINCT CASE WHEN dir='request' AND val<>'' THEN val END), COALESCE(SUM(dir='request' AND val<>''),0) FROM x`, args...).
		Scan(&a.Total, &a.Masked, &a.Observed, &a.Covered, &a.Restored, &a.Flows, &a.Values, &a.Fingerprinted)
	if err != nil {
		return a, err
	}
	rows, err := tx.QueryContext(ctx, with+`SELECT date(finished/1000000000,'unixepoch') d,
  COALESCE(SUM(dir='request' AND obs=0),0), COALESCE(SUM(dir='request' AND obs<>0),0), COALESCE(SUM(dir='response'),0)
  FROM x GROUP BY d ORDER BY d`, args...)
	if err != nil {
		return a, err
	}
	for rows.Next() {
		var d DayCount
		if err = rows.Scan(&d.Day, &d.Masked, &d.Observed, &d.Restored); err != nil {
			rows.Close()
			return a, err
		}
		a.Days = append(a.Days, d)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return a, err
	}
	for _, b := range []struct {
		out   *[]Count
		query string
	}{
		{&a.Endpoints, "SELECT endpoint, COUNT(*) FROM x WHERE dir='request' GROUP BY endpoint ORDER BY 2 DESC, 1 LIMIT 15"},
		{&a.Types, "SELECT typ, COUNT(*) FROM x WHERE dir='request' GROUP BY typ ORDER BY 2 DESC, 1 LIMIT 15"},
		{&a.CoveredBy, "SELECT cov, COUNT(*) FROM x WHERE obs<>0 AND cov<>'' GROUP BY cov ORDER BY 2 DESC, 1 LIMIT 15"},
	} {
		if *b.out, err = s.counts(ctx, tx, with+b.query, args...); err != nil {
			return a, err
		}
	}
	if disclose(ctx) {
		a.Paths, err = s.pathCounts(ctx, tx, &cache, rule, cut)
		if err != nil {
			return a, err
		}
	}
	a.LostTo, err = s.counts(ctx, tx, `WITH losses AS (`+shadowedEntries+`)
 SELECT winner, SUM(n) FROM losses WHERE rule=? GROUP BY winner ORDER BY 2 DESC, winner`, cut, rule)
	if err != nil {
		return a, err
	}
	for _, c := range a.LostTo {
		a.Lost += c.Count
	}
	vals, err := tx.QueryContext(ctx, with+`, ranked AS (
  SELECT val, orig, flow, hit, finished,
    ROW_NUMBER() OVER (PARTITION BY val ORDER BY finished DESC, flow, hit) pos,
    ROW_NUMBER() OVER (PARTITION BY val ORDER BY orig='' ASC, finished DESC, flow, hit) sample
  FROM x WHERE dir='request' AND val<>''),
  counts AS (SELECT val, COUNT(*) n, COUNT(DISTINCT flow) flows FROM ranked GROUP BY val)
 SELECT x.val, c.n, c.flows, x.finished, x.flow, x.hit,
   COALESCE(s.orig,''), COALESCE(s.flow,''), COALESCE(s.hit,''), COALESCE(d.verdict,'')
 FROM ranked x JOIN counts c USING(val) LEFT JOIN ranked s ON s.val=x.val AND s.sample=1 AND s.orig<>''
 LEFT JOIN verdicts d ON d.rule_id=? AND d.value=x.val
 WHERE x.pos=1 ORDER BY c.n DESC, x.finished DESC, x.val LIMIT ?`, append(args, rule, top)...)
	if err != nil {
		return a, err
	}
	for vals.Next() {
		var v ValueCount
		var last int64
		if err = vals.Scan(&v.Value, &v.Count, &v.Flows, &last, &v.LastFlow, &v.LastHit, &v.Example, &v.ExampleFlow, &v.ExampleHit, &v.Verdict); err != nil {
			vals.Close()
			return a, err
		}
		v.LastSeen = time.Unix(0, last).UTC()
		a.Top = append(a.Top, v)
	}
	vals.Close()
	if err = vals.Err(); err != nil {
		return a, err
	}
	if testHookAfterTop != nil {
		testHookAfterTop()
	}
	for i := range a.Top {
		v := &a.Top[i]
		if v.ExampleFlow != "" {
			if v.Example, err = s.secret(ctx, tx, &cache, v.ExampleFlow, hitKind(v.ExampleHit, "original")); err != nil {
				return a, err
			}
		}
	}
	err = tx.QueryRowContext(ctx, with+`SELECT
  (SELECT COUNT(*) FROM verdicts WHERE rule_id=? AND verdict='false_positive'),
  (SELECT COUNT(*) FROM verdicts WHERE rule_id=? AND verdict='confirmed'),
  (SELECT COUNT(*) FROM x JOIN verdicts v ON v.rule_id=x.rule AND v.value=x.val WHERE x.dir='request' AND v.verdict='false_positive')`,
		append(args, rule, rule)...).Scan(&a.Verdicts.FalsePositive, &a.Verdicts.Confirmed, &a.Verdicts.FalseHits)
	return a, err
}

// RuleStats is one rule's line in the report over all rules.
type RuleStats struct {
	Rule     string    `json:"rule"`
	Total    int       `json:"total"`
	Masked   int       `json:"masked"`
	Observed int       `json:"observed"`
	Covered  int       `json:"covered"`
	Lost     int       `json:"lost"`
	TopBy    string    `json:"top_by,omitempty"`
	Restored int       `json:"restored"`
	Flows    int       `json:"flows"`
	Values   int       `json:"values"`
	TopValue int       `json:"top_value"`
	LastSeen time.Time `json:"last_seen"`
	// FalseValues are values marked false positive; FalseHits their request hits.
	FalseValues int `json:"false_values"`
	FalseHits   int `json:"false_hits"`
}

// Report sums the hits of every rule seen in the retention window, and the
// number of flows the window holds.
func (s *Store) Report(ctx context.Context) ([]RuleStats, int, error) {
	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	cut := s.cutoff()
	var flows int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM flows WHERE finished>? AND status<>'dropped'", cut).Scan(&flows); err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, sprintf(ruleHits, "")+`,
 v AS (SELECT rule, val, COUNT(*) n FROM x WHERE dir='request' AND val<>'' GROUP BY rule, val),
 t AS (SELECT rule, MAX(n) top, COUNT(*) vals FROM v GROUP BY rule),
 fp AS (SELECT x.rule, COUNT(*) hits FROM x JOIN verdicts d ON d.rule_id=x.rule AND d.value=x.val WHERE x.dir='request' AND d.verdict='false_positive' GROUP BY x.rule),
 losses AS (`+shadowedEntries+`),
 buckets AS (SELECT rule, winner, SUM(n) lost, MAX(finished) last FROM losses GROUP BY rule, winner),
 activity AS (
   SELECT rule, flow, finished, dir, obs, cov, 0 lost, '' top_by FROM x
   UNION ALL
   SELECT rule, NULL, last, 'lost', 0, '', lost,
     CASE WHEN ROW_NUMBER() OVER (PARTITION BY rule ORDER BY lost DESC, winner)=1 THEN winner ELSE '' END FROM buckets)
 SELECT a.rule, COUNT(flow), SUM(dir='request' AND obs=0), SUM(dir='request' AND obs<>0),
  SUM(obs<>0 AND cov<>''), SUM(dir='response'), COUNT(DISTINCT flow), COALESCE(t.vals,0), COALESCE(t.top,0), MAX(finished),
  (SELECT COUNT(*) FROM verdicts d WHERE d.rule_id=a.rule AND d.verdict='false_positive'), COALESCE(fp.hits,0),
  SUM(lost), MAX(top_by)
 FROM activity a LEFT JOIN t ON t.rule=a.rule LEFT JOIN fp ON fp.rule=a.rule GROUP BY a.rule ORDER BY a.rule`, cut, cut)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []RuleStats{}
	for rows.Next() {
		var r RuleStats
		var last int64
		if err = rows.Scan(&r.Rule, &r.Total, &r.Masked, &r.Observed, &r.Covered, &r.Restored, &r.Flows, &r.Values, &r.TopValue, &last, &r.FalseValues, &r.FalseHits, &r.Lost, &r.TopBy); err != nil {
			return nil, 0, err
		}
		r.LastSeen = time.Unix(0, last).UTC()
		out = append(out, r)
	}
	return out, flows, rows.Err()
}

func sprintf(format string, args ...any) string { return fmt.Sprintf(format, args...) }

// pathCounts decrypts paths only for an authorized reader. Paths may contain
// user-defined JSON keys, so they cannot be SQL grouping keys on disk.
func (s *Store) pathCounts(ctx context.Context, q queryer, cache *aeadCache, rule string, cut int64) ([]Count, error) {
	rows, err := q.QueryContext(ctx, `SELECT h.flow_id,h.id FROM hits h JOIN flows f ON f.id=h.flow_id WHERE h.rule_id=? AND f.finished>? AND json_extract(h.data,'$.direction')='request'`, rule, cut)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stmt, err := q.PrepareContext(ctx, "SELECT epoch,data FROM secrets WHERE owner=? AND kind=?")
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	counts := map[string]int{}
	for rows.Next() {
		var id, hit, epoch string
		var data []byte
		if err = rows.Scan(&id, &hit); err != nil {
			return nil, err
		}
		kind := hitKind(hit, "path")
		if err = stmt.QueryRowContext(ctx, id, kind).Scan(&epoch, &data); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("%w: missing encrypted cell", ErrCorrupt)
			}
			return nil, err
		}
		a, err := cache.get(ctx, epoch)
		if err != nil {
			return nil, err
		}
		plaintext, err := unsealWith(a, id, kind, epoch, data)
		if err != nil {
			return nil, err
		}
		if len(plaintext) > 0 {
			counts[string(plaintext)]++
		}
		clear(plaintext)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	out := []Count{}
	for p, n := range counts {
		out = append(out, Count{p, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Key < out[j].Key
		}
		return out[i].Count > out[j].Count
	})
	return out[:min(15, len(out))], nil
}
