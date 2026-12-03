package policystore

import (
	"context"
	"time"
)

// expire reverts every setting of p whose ExpiresAt is not after now and
// describes what it reverted, in a stable order.
func expire(p *RuntimePolicy, now time.Time) []string {
	var reverted []string
	g := &p.GlobalMode
	if g.ExpiresAt != nil && !now.Before(*g.ExpiresAt) {
		g.Mode = g.RestoreMode
		g.ExpiresAt, g.RestoreMode = nil, ""
		reverted = append(reverted, "global_mode")
	}
	for _, o := range []struct {
		name string
		m    map[string]ActionOverride
	}{{"group_overrides", p.GroupOverrides}, {"rule_overrides", p.RuleOverrides}} {
		for _, key := range sortedKeys(o.m) {
			ov := o.m[key]
			if ov.ExpiresAt == nil || now.Before(*ov.ExpiresAt) {
				continue
			}
			if ov.RestoreAction == "" {
				delete(o.m, key)
			} else {
				o.m[key] = ActionOverride{Action: ov.RestoreAction}
			}
			reverted = append(reverted, o.name+"."+key)
		}
	}
	for _, o := range []struct {
		name string
		m    map[string]MaskOverride
	}{{"group_masks", p.GroupMasks}, {"rule_masks", p.RuleMasks}} {
		for _, key := range sortedKeys(o.m) {
			ov := o.m[key]
			if ov.ExpiresAt == nil || now.Before(*ov.ExpiresAt) {
				continue
			}
			if ov.RestoreMaskMode == "" {
				delete(o.m, key)
			} else {
				o.m[key] = MaskOverride{MaskMode: ov.RestoreMaskMode}
			}
			reverted = append(reverted, o.name+"."+key)
		}
	}
	return reverted
}

// NextExpiry returns the earliest ExpiresAt in p, or nil when nothing in it
// is temporary.
func NextExpiry(p RuntimePolicy) *time.Time {
	var next *time.Time
	consider := func(t *time.Time) {
		if t != nil && (next == nil || t.Before(*next)) {
			v := *t
			next = &v
		}
	}
	consider(p.GlobalMode.ExpiresAt)
	for _, m := range []map[string]ActionOverride{p.GroupOverrides, p.RuleOverrides} {
		for _, ov := range m {
			consider(ov.ExpiresAt)
		}
	}
	for _, m := range []map[string]MaskOverride{p.GroupMasks, p.RuleMasks} {
		for _, ov := range m {
			consider(ov.ExpiresAt)
		}
	}
	return next
}

// RunAutoReverter calls ExpireDue every interval (default 15s) until ctx
// ends, passing each TTL revision to onRevert (which may be nil). Errors are
// passed to onError (which may be nil) and do not stop the loop.
func (s *Store) RunAutoReverter(ctx context.Context, interval time.Duration, onRevert func(RevisionRecord), onError func(error)) error {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		rec, err := s.ExpireDue(ctx, s.now())
		switch {
		case err != nil && onError != nil && ctx.Err() == nil:
			onError(err)
		case rec != nil && onRevert != nil:
			onRevert(*rec)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
