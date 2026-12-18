package journal

import (
	"context"
	"database/sql"
	"time"
)

// AlertRule holds the request-hit counts of one rule for alert detection:
// Hour in the last hour, Previous in the retained baseline before it, Day in
// the last 24 hours and FalseHits those of Day whose value is marked a false
// positive.
type AlertRule struct {
	Rule                           string
	Hour, Previous, Day, FalseHits int
}

// AlertStats is the input of rule alerts. Flows and Skipped count the flows
// of the last hour and those whose observe-mode rules could not run.
// BaselineHours is the retained baseline length before that hour, and
// HasBaselineTraffic reports whether any flow finished within it.
type AlertStats struct {
	Flows, Skipped     int
	BaselineHours      float64
	HasBaselineTraffic bool
	Rules              []AlertRule
}

// AlertStats reads both aggregates from one snapshot. The baseline excludes
// the current hour and covers only the portion retained by the journal.
func (s *Store) AlertStats(ctx context.Context, now time.Time) (AlertStats, error) {
	hour := now.Add(-time.Hour).UnixNano()
	day := now.Add(-24 * time.Hour).UnixNano()
	cutoff := s.cutoff()
	start := max(cutoff, now.Add(-25*time.Hour).UnixNano())
	var out AlertStats

	tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	// A retained flow before the window establishes its age, but only traffic
	// inside the baseline makes a comparison meaningful.
	var oldest int64
	err = tx.QueryRowContext(ctx, `SELECT
 COALESCE((SELECT MIN(finished) FROM flows WHERE finished>? AND finished<=?), ?),
 EXISTS(SELECT 1 FROM flows WHERE finished>? AND finished<=?)`,
		cutoff, now.UnixNano(), now.UnixNano(), start, hour).Scan(&oldest, &out.HasBaselineTraffic)
	if err != nil {
		return out, err
	}
	out.BaselineHours = time.Duration(max(int64(0), hour-max(start, oldest))).Hours()
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE json_extract(summary,'$.observe_skipped')=1)
 FROM flows WHERE finished>? AND finished<=?`, max(hour, start), now.UnixNano()).Scan(&out.Flows, &out.Skipped)
	if err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT h.rule_id,COUNT(*) FILTER (WHERE f.finished>?),
 COUNT(*) FILTER (WHERE f.finished<=?), COUNT(*) FILTER (WHERE f.finished>?),
 COUNT(*) FILTER (WHERE f.finished>? AND v.verdict='false_positive')
 FROM flows f CROSS JOIN hits h ON h.flow_id=f.id
 LEFT JOIN verdicts v ON v.rule_id=h.rule_id AND v.value=json_extract(h.data,'$.value')
 WHERE f.finished>? AND f.finished<=? AND json_extract(h.data,'$.direction')='request'
 GROUP BY h.rule_id`, hour, hour, day, day, start, now.UnixNano())
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var r AlertRule
		if err := rows.Scan(&r.Rule, &r.Hour, &r.Previous, &r.Day, &r.FalseHits); err != nil {
			return out, err
		}
		out.Rules = append(out.Rules, r)
	}
	return out, rows.Err()
}
