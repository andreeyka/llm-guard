package maskcore

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"index/suffixarray"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/alias"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/geocoord"
	"github.com/andreeyka/llm-guard/engine/internal/payload"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
	"github.com/andreeyka/llm-guard/engine/internal/state"
)

// Turn is one request and its response. It owns the pairs that let the
// response be restored and records what the rules found.
type Turn struct {
	ExchangeID, RuleVersion string
	// Masks is how each rule replaces what it finds; nil masks with markers.
	Masks       *alias.Set
	Occurrences []domain.Occurrence
	Shadowed    []domain.Shadowed
	// Observed are matches of rules in observe mode: recorded, never applied.
	Observed []domain.Occurrence
	Key      domain.SessionKey
	Snapshot state.Snapshot
	// Endpoint is the opaque endpoint ID that scoped rules select by.
	Endpoint string
	// Budget bounds the work of Mask; nil means a zero budget, held to
	// domain.DefaultWorkLimits.
	Budget *domain.WorkBudget
	// Cache, when set, replays fields and fragments the process already
	// masked under the same Revision. The caller publishes or discards the
	// records a turn staged with PublishCache or DiscardCache.
	Cache *Cache
	// Revision identifies the compiled rules; it keys cache records.
	Revision string
	// Fields counts the request fields the rules read, fields of fragments
	// replayed from the cache included.
	Fields int
	// Protobuf selects binary OTLP protobuf parsing/rewriting instead of JSON.
	Protobuf bool

	// issued matches the aliases the conversation had issued before this
	// request. They are the proxy's own output and never count as findings.
	issued      *payload.AliasMatcher
	literals    *literalIndex
	cacheFormat domain.WireFormat
	pending     *cacheBatch
}

// errNeedsDocument stops the fragment walk at a structure: its alias must be
// checked against the text of the whole request.
var errNeedsDocument = errors.New("structure needs the whole document")

// Mint issues the replacement of a value found outside any field.
func (t *Turn) Mint(ctx context.Context, v domain.Value) (domain.Placeholder, error) {
	return t.mint(ctx, v, "")
}

func (t *Turn) AliasForms() map[domain.Placeholder]domain.EntityType {
	return t.Snapshot.Pairs.AliasForms()
}

func (t *Turn) Resolve(ctx context.Context, k domain.Placeholder) (domain.SecretText, bool, error) {
	v, ok := t.Snapshot.Pairs.Lookup(k)
	return v, ok, ctx.Err()
}

// mint issues the reversible replacement of one value. A structure always
// gets an alias of its own shape: a marker cannot stand in for a number. Text
// gets an alias when its rule masks with aliases and its source renders one.
func (t *Turn) mint(ctx context.Context, v domain.Value, before string) (domain.Placeholder, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if v.Structure != "" || t.Masks.Mode(v.Rule) == catalog.MaskAlias {
		token, ok, err := t.alias(ctx, v, before)
		if ok || err != nil {
			return token, err
		}
		if v.Structure != "" {
			return "", &domain.Error{Code: domain.ErrorCodeInvalidInput}
		}
	}
	token, err := placeholder.ForValue(t.Key, v)
	if err != nil {
		return "", err
	}
	return token, t.Snapshot.Pairs.Remember(token, v.Original)
}

// alias issues the first generated alias that is neither the value itself,
// nor a word of the request, nor a form another value already owns.
func (t *Turn) alias(ctx context.Context, v domain.Value, before string) (domain.Placeholder, bool, error) {
	for n := range alias.Attempts {
		c, ok := t.Masks.Generate(t.Key, v, before, n)
		if !ok {
			return "", false, nil
		}
		if strings.EqualFold(c.Display, v.Original.Reveal()) {
			continue
		}
		token := domain.Placeholder(c.Display)
		if _, issued := t.Snapshot.Pairs.Lookup(token); !issued {
			taken, err := t.literals.contains(ctx, c.Forms)
			if err != nil {
				return "", false, err
			}
			if taken {
				continue
			}
		}
		switch err := t.Snapshot.Pairs.RememberAlias(v.Type, c.Forms); {
		case err == nil:
			return token, true, nil
		case !errors.Is(err, state.ErrCollision):
			return "", false, err
		}
	}
	return "", false, nil
}

// Mask replaces what the rules find in a request body. Nothing reaches the
// turn unless the whole body succeeds.
func (t *Turn) Mask(ctx context.Context, engine *detect.Engine, mode domain.Mode, format domain.WireFormat, body []byte) ([]byte, error) {
	if err := mode.Validate(); err != nil {
		return nil, err
	}
	t.cacheFormat = format
	budget := cmp.Or(t.Budget, &domain.WorkBudget{})
	if t.Cache != nil {
		// Records staged by any attempt belong to the turn.
		t.batch()
	}
	t.issued = payload.NewAliasMatcher(t.AliasForms())
	out, hits, stage, err := t.maskBody(ctx, engine, mode, format, body, budget)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		t.DiscardCache()
		return nil, err
	}
	t.finishOccurrences(stage, mode, hits)
	mergeShadowed(&t.Shadowed, stage.Shadowed)
	t.Snapshot = stage.Snapshot
	t.Fields = stage.Fields
	return out, nil
}

// maskBody prefers cached fragments. Fragment paths are relative until replay,
// so scoped rules need the whole document. Fragments hold markers only, so a
// policy with a rule that aliases or redacts masks each request as one document.
func (t *Turn) maskBody(ctx context.Context, engine *detect.Engine, mode domain.Mode, format domain.WireFormat, body []byte, budget *domain.WorkBudget) ([]byte, []domain.Occurrence, *Turn, error) {
	if t.Protobuf {
		stage := t.stage()
		out, hits, err := stage.maskProtoDocument(ctx, engine, mode, format, body, budget)
		return out, hits, stage, err
	}
	if t.Cache != nil && mode == domain.Mask && !engine.HasScope() && t.Masks.TokensOnly() && t.issued == nil {
		stage := t.stage()
		out, hits, handled, err := t.maskFragments(ctx, engine, stage, format, body, budget)
		if handled && !errors.Is(err, errNeedsDocument) {
			return out, hits, stage, err
		}
	}
	stage := t.stage()
	out, hits, err := stage.maskDocument(ctx, engine, mode, format, body, budget)
	return out, hits, stage, err
}

// stage copies the turn for one attempt with its own pairs.
func (t *Turn) stage() *Turn {
	s := *t
	s.Snapshot.Pairs = t.Snapshot.Pairs.Clone()
	s.Shadowed = nil
	return &s
}

func (t *Turn) maskDocument(ctx context.Context, engine *detect.Engine, mode domain.Mode, format domain.WireFormat, body []byte, budget *domain.WorkBudget) ([]byte, []domain.Occurrence, error) {
	doc, err := protocol.PrepareRequestDocument(body)
	if err != nil {
		return nil, nil, err
	}
	t.literals = &literalIndex{fill: func(l *literalIndex) error { return l.read(ctx, doc, format, budget) }}
	p := &pass{engine: engine, mode: mode, budget: budget}
	result, err := doc.RedactFields(format, t.visitor(ctx, p))
	if err != nil {
		return nil, nil, err
	}
	mergeShadowed(&t.Shadowed, p.shadowed)
	out, err := maskedBytes(body, result.Edits, p.hits, 0, budget)
	return out, p.hits, err
}

func (t *Turn) maskProtoDocument(ctx context.Context, engine *detect.Engine, mode domain.Mode, format domain.WireFormat, body []byte, budget *domain.WorkBudget) ([]byte, []domain.Occurrence, error) {
	t.literals = &literalIndex{fill: func(l *literalIndex) error { return l.readProto(ctx, format, body, budget) }}
	p := &pass{engine: engine, mode: mode, budget: budget}
	result, err := protocol.RedactOTLPProtobuf(format, body, budget, t.visitor(ctx, p))
	if err != nil {
		return nil, nil, err
	}
	mergeShadowed(&t.Shadowed, p.shadowed)
	if len(result.Spans) != len(p.hits) {
		return nil, nil, errors.New("mismatched masked protobuf spans and occurrences")
	}
	for i, s := range result.Spans {
		p.hits[i].Source = s.Source
		p.hits[i].Result = s.Result
	}
	return result.Body, p.hits, nil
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
		return nil, budget.CheckOutput(math.MaxInt)
	}
	if err := budget.CheckOutput(int(size)); err != nil {
		return nil, err
	}
	if len(edits) == 0 {
		return body, nil
	}
	return protocol.ApplyBodyEdits(body, edits)
}

func (t *Turn) finishOccurrences(stage *Turn, mode domain.Mode, hits []domain.Occurrence) {
	sort.Slice(hits, func(i, j int) bool { return hits[i].Source.Start < hits[j].Source.Start })
	var shift domain.ByteOffset
	for i := range hits {
		o := &hits[i]
		o.ID = "q" + strconv.Itoa(len(t.Occurrences)+i+1)
		if !t.Protobuf {
			o.Result.Start = o.Source.Start + shift
			o.Result.End += o.Result.Start
			shift = o.Result.End - o.Source.End
		}
		if mode == domain.Mask {
			stage.Snapshot.Pairs.Attribute(cmp.Or(o.PairKey, o.Replacement), state.PairSource{Origin: domain.Origin{ExchangeID: t.ExchangeID, OccurrenceID: o.ID, RuleVersion: t.RuleVersion}, RuleID: o.RuleID, Type: o.Type})
		}
	}
	t.Occurrences = append(t.Occurrences, hits...)
}

// Observe scans a private turn. Returned matches describe the proposed mask,
// and leave the caller's pair ownership and applied occurrences untouched.
func (t *Turn) Observe(ctx context.Context, engine *detect.Engine, format domain.WireFormat, body []byte) ([]domain.Occurrence, []domain.Shadowed, error) {
	stage := *t
	stage.Occurrences, stage.Shadowed = nil, nil
	stage.Cache, stage.pending = nil, nil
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
	// Field scans of the observer go to the shared cache under its own key,
	// in a batch of their own: a failed pass discards only its records.
	stage.pending = nil
	stage.Budget = budget
	// Redaction mints nothing, so no pair is created even in the staged copy.
	if _, err = stage.Mask(ctx, observer, domain.Redact, format, body); err != nil {
		return nil, err
	}
	if stage.Cache != nil {
		stage.PublishCache()
	}
	hits := stage.Occurrences
	for i := range hits {
		o := &hits[i]
		o.ID = "o" + strconv.Itoa(i+1)
		o.Observed = true
		o.Replacement = ""
		o.Result = domain.Span{}
	}
	coverObserved(hits, t.Occurrences)
	return hits, nil
}

// coverObserved names, for every observed hit, the first applied occurrence
// of the same direction that overlaps it. Applied occurrences are sorted by
// source start (finishOccurrences), so visiting the hits by start lets one
// cursor per direction skip, for good, every occurrence that ends before the
// hit: it ends before every later hit too.
func coverObserved(observed, applied []domain.Occurrence) {
	order := make([]int, len(observed))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(observed[a].Source.Start, observed[b].Source.Start) })
	cursors := map[string]int{}
	for _, i := range order {
		o := &observed[i]
		j := cursors[o.Direction]
		for j < len(applied) && (applied[j].Direction != o.Direction || applied[j].Source.End <= o.Source.Start) {
			j++
		}
		cursors[o.Direction] = j
		if j < len(applied) && applied[j].Source.Start < o.Source.End {
			o.CoveredBy = applied[j].RuleID
		}
	}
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

// literalIndex holds the text of every field of the request, so an alias is
// never a word the request already contains. It reads the request on first
// use; repeated lookups are indexed after a bounded amount of linear scanning.
type literalIndex struct {
	fill     func(*literalIndex) error
	text     []byte
	scanned  int
	suffixes *suffixarray.Index
}

func (r *literalIndex) read(ctx context.Context, doc protocol.RequestDocument, format domain.WireFormat, budget *domain.WorkBudget) error {
	_, err := doc.RedactFields(format, func(f protocol.Field) ([]domain.BodyEdit, error) {
		if err := budget.ChargeVerification(len(f.Text), 1); err != nil {
			return nil, err
		}
		r.add(f.Text)
		if f.Structure != "" {
			r.add(geocoord.Canonical(f.Text))
		}
		return nil, ctx.Err()
	})
	return err
}

func (r *literalIndex) readProto(ctx context.Context, format domain.WireFormat, body []byte, budget *domain.WorkBudget) error {
	return protocol.VisitOTLPProtobuf(format, body, func(f protocol.Field) error {
		if err := budget.ChargeVerification(len(f.Text), 1); err != nil {
			return err
		}
		r.add(f.Text)
		return ctx.Err()
	})
}

func (r *literalIndex) add(text string) {
	r.text = append(r.text, 0)
	r.text = append(r.text, strings.ToLower(text)...)
}

// linearScanFactor bounds the work before repeated lookups justify an index.
const linearScanFactor = 8

func (r *literalIndex) contains(ctx context.Context, forms map[string]string) (bool, error) {
	if r == nil {
		return false, nil
	}
	if fill := r.fill; fill != nil {
		r.fill = nil
		if err := fill(r); err != nil {
			return false, err
		}
	}
	for form := range forms {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		word := []byte(strings.ToLower(form))
		if r.suffixes == nil && len(r.text) > 2048 && r.scanned >= linearScanFactor*len(r.text) {
			r.suffixes = suffixarray.New(r.text)
		}
		if r.suffixes != nil {
			if len(r.suffixes.Lookup(word, 1)) > 0 {
				return true, nil
			}
			continue
		}
		// Saturate the counter for short bodies, which never need an index.
		r.scanned = min(r.scanned+len(r.text), linearScanFactor*len(r.text))
		if bytes.Contains(r.text, word) {
			return true, nil
		}
	}
	return false, nil
}
