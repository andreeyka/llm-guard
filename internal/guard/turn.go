package guard

import (
	"context"
	"errors"
	"llm-guard/internal/detect"
	"llm-guard/internal/domain"
	"llm-guard/internal/placeholder"
	"llm-guard/internal/protocol"
	"llm-guard/internal/state"
	"math"
	"sort"
	"strconv"
)

type Turn struct {
	ExchangeID, RuleVersion string
	Occurrences             []domain.Occurrence
	Shadowed                []domain.Shadowed
	// Observed are matches of rules in observe mode: recorded, never applied.
	Observed    []domain.Occurrence
	Key         domain.SessionKey
	Snapshot    state.Snapshot
	budget      *domain.WorkBudget
	cache       *maskCache
	revision    string
	endpoint    string
	cacheFormat domain.WireFormat
	pending     *cacheBatch
}

func (t *Turn) Mint(ctx context.Context, v domain.Value) (domain.Placeholder, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	token, e := placeholder.ForValue(t.Key, v)
	if e != nil {
		return "", e
	}
	return token, t.Snapshot.Pairs.Remember(token, v.Original)
}
func (t *Turn) Resolve(ctx context.Context, k domain.Placeholder) (domain.SecretText, bool, error) {
	v, ok := t.Snapshot.Pairs.Lookup(k)
	return v, ok, ctx.Err()
}
func (t *Turn) Mask(ctx context.Context, engine *detect.Engine, mode domain.Mode, format domain.WireFormat, body []byte) ([]byte, error) {
	t.cacheFormat = format
	budget := t.budget
	if budget == nil {
		budget = &domain.WorkBudget{}
	}
	stage := *t
	stage.Snapshot.Pairs = t.Snapshot.Pairs.Clone()
	stage.Shadowed = nil
	var hits []domain.Occurrence
	var out []byte
	var err error
	var handled bool
	// Fragment paths are relative until replay; scoped rules need the absolute path.
	if t.cache != nil && mode == domain.Mask && !engine.HasScope() {
		out, hits, handled, err = t.maskFragments(ctx, engine, &stage, format, body, budget)
	}
	if !handled {
		out, hits, err = t.maskDocument(ctx, engine, mode, &stage, format, body, budget)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		t.discardCache()
		return nil, err
	}
	t.finishOccurrences(&stage, mode, hits)
	mergeShadowed(&t.Shadowed, stage.Shadowed)
	t.Snapshot = stage.Snapshot
	return out, nil
}

func (t *Turn) maskDocument(ctx context.Context, engine *detect.Engine, mode domain.Mode, stage *Turn, format domain.WireFormat, body []byte, budget *domain.WorkBudget) ([]byte, []domain.Occurrence, error) {
	doc, err := protocol.PrepareRequestDocument(body)
	if err != nil {
		return nil, nil, err
	}
	var hits []domain.Occurrence
	result, err := doc.RedactFields(format, func(path, text string) ([]domain.BodyEdit, error) {
		edits, found, err := t.transformField(ctx, engine, mode, stage, path, text, budget, &stage.Shadowed)
		hits = append(hits, found...)
		return edits, err
	})
	if err != nil {
		return nil, nil, err
	}
	out, err := maskedBytes(body, result.Edits, hits, 0, budget)
	return out, hits, err
}

// maskedBytes checks the size before allocating the changed wire buffer. prior
// is already processed output in other, disjoint fragments of the request.
func maskedBytes(body []byte, edits []domain.BodyEdit, hits []domain.Occurrence, prior int, budget *domain.WorkBudget) ([]byte, error) {
	if len(edits) != len(hits) {
		return nil, errors.New("mismatched masked edits and occurrences")
	}
	size := int64(len(body)) + int64(prior)
	for i, e := range edits {
		size += int64(len(e.Replacement)) - int64(e.End-e.Start)
		hits[i].Source = domain.Span{Start: domain.ByteOffset(e.Start), End: domain.ByteOffset(e.End)}
		// The encoded width can include additional escaping for nested arguments.
		hits[i].Result = domain.Span{End: domain.ByteOffset(len(e.Replacement))}
	}
	if size < 0 || size > math.MaxInt {
		return nil, outputOverflow(budget)
	}
	if err := budget.CheckOutput(int(size)); err != nil {
		return nil, err
	}
	if len(edits) == 0 {
		return body, nil
	}
	return protocol.ApplyBodyEdits(body, edits)
}

func outputOverflow(budget *domain.WorkBudget) error {
	if budget.Measured() {
		return budget.CheckOutput(math.MaxInt)
	}
	return &domain.Error{Code: domain.ErrorCodeInvalidInput}
}

func (t *Turn) finishOccurrences(stage *Turn, mode domain.Mode, hits []domain.Occurrence) {
	sort.Slice(hits, func(i, j int) bool { return hits[i].Source.Start < hits[j].Source.Start })
	var shift domain.ByteOffset
	for i := range hits {
		o := &hits[i]
		o.ID = "q" + strconv.Itoa(len(t.Occurrences)+i+1)
		o.Result.Start = o.Source.Start + shift
		o.Result.End += o.Result.Start
		shift = o.Result.End - o.Source.End
		if mode == domain.Mask {
			stage.Snapshot.Pairs.Attribute(o.Replacement, state.PairSource{Origin: domain.Origin{ExchangeID: t.ExchangeID, OccurrenceID: o.ID, RuleVersion: t.RuleVersion}, RuleID: o.RuleID, Type: o.Type})
		}
	}
	t.Occurrences = append(t.Occurrences, hits...)
}

// Observe scans a private turn. Returned matches describe the proposed mask,
// and leave the caller's pair ownership and applied occurrences untouched.
func (t *Turn) Observe(ctx context.Context, engine *detect.Engine, format domain.WireFormat, body []byte) ([]domain.Occurrence, []domain.Shadowed, error) {
	stage := *t
	stage.Occurrences, stage.Shadowed = nil, nil
	stage.cache, stage.pending = nil, nil
	_, err := stage.Mask(ctx, engine, domain.Mask, format, body)
	return stage.Occurrences, stage.Shadowed, err
}

// ObserveRules runs the rules in observe mode over the original request. It
// changes neither the request, nor the pairs, nor the applied occurrences, and
// spends its own budget: a rule on trial can never reject or delay-fail traffic.
func (t *Turn) ObserveRules(ctx context.Context, observer *detect.Engine, format domain.WireFormat, body []byte, limits domain.WorkLimits) ([]domain.Occurrence, error) {
	budget, err := domain.NewWorkBudget(limits)
	if err != nil {
		return nil, err
	}
	stage := *t
	stage.Occurrences, stage.Observed, stage.Shadowed = nil, nil, nil
	stage.cache, stage.pending = nil, nil
	stage.budget = budget
	// Redaction mints nothing, so no pair is created even in the staged copy.
	if _, err = stage.Mask(ctx, observer, domain.Redact, format, body); err != nil {
		return nil, err
	}
	hits := stage.Occurrences
	for i := range hits {
		o := &hits[i]
		o.ID = "o" + strconv.Itoa(i+1)
		o.Observed = true
		o.Replacement = ""
		o.Result = domain.Span{}
		for _, m := range t.Occurrences {
			if m.Direction == o.Direction && m.Source.Start < o.Source.End && o.Source.Start < m.Source.End {
				o.CoveredBy = m.RuleID
				break
			}
		}
	}
	return hits, nil
}

func (t *Turn) PairOrigin(k domain.Placeholder) (domain.RuleID, domain.EntityType, *domain.Origin) {
	source, ok := t.Snapshot.Pairs.Source(k)
	if !ok {
		return "", "", nil
	}
	if source.Origin.ExchangeID == "" {
		return source.RuleID, source.Type, nil
	}
	return source.RuleID, source.Type, &source.Origin
}
