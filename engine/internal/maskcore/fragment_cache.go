package maskcore

import (
	"context"
	"hash"
	"math"
	"sort"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

// Entries are immutable. Positions and paths refer only to the fragment. The
// Result.End of a stored occurrence is the encoded width of its replacement.
type fragmentRecord struct {
	masked   []byte // nil means the original bytes are copied unchanged
	hits     []domain.Occurrence
	shadowed []domain.Shadowed
	cost     domain.WorkLimits
	fields   int
}

func (r *fragmentRecord) retainedBytes() int {
	// Charge the slice capacity as well as the detached variable-sized payload.
	n := int64(280) + shadowedBytes(r.shadowed) + int64(cap(r.masked)) + int64(cap(r.hits))*384
	for _, o := range r.hits {
		n += int64(len(o.Path)) + int64(len(o.Original.Reveal())) + int64(len(o.Replacement)) + int64(len(o.RuleID))
	}
	return int(min(n, int64(math.MaxInt)))
}

type fragmentPatch struct {
	start, end int
	masked     []byte
}

func (t *Turn) maskFragments(ctx context.Context, engine *detect.Engine, stage *Turn, format domain.WireFormat, body []byte, budget *domain.WorkBudget) ([]byte, []domain.Occurrence, bool, error) {
	// Each selector and fragment kind gets a separate keyed namespace so an
	// array member name (Index == -2) can never collide with an array element
	// carrying the same bytes. Reuse each hasher for the entire turn.
	type fragmentScope struct {
		field string
		isKey bool
	}
	hashers := make(map[fragmentScope]hash.Hash, 4)
	var hits []domain.Occurrence
	var patches []fragmentPatch
	var processed, source int
	handled, err := protocol.VisitRequestFragments(ctx, format, body, func(f protocol.RequestFragment) error {
		raw := body[f.Start:f.End]
		if err := budget.ChargeItemHash(len(raw)); err != nil {
			return f.FinishValidation(format, raw, err)
		}
		scope := fragmentScope{field: f.Field, isKey: f.Index == -2}
		h := hashers[scope]
		if h == nil {
			selector := f.Field
			if scope.isKey {
				selector += "/~key"
			}
			h = t.Cache.hasher(t.Key, t.Revision, format, selector)
			hashers[scope] = h
		}
		h.Reset()
		h.Write(raw)
		var id [32]byte
		h.Sum(id[:0])
		cached := t.cached(id)
		var r *fragmentRecord
		if cached == nil {
			var err error
			r, err = t.maskFragment(ctx, engine, stage, format, f, raw, processed, budget)
			if err != nil {
				return err
			}
			if t.retain(id, r, r.retainedBytes()) {
				// Only the private staged entry owns this record. Detach originals
				// from their potentially much larger decoded leaf after reservation.
				for i := range r.hits {
					o := &r.hits[i]
					o.Original, err = domain.NewSecretText(strings.Clone(o.Original.Reveal()))
					if err != nil {
						return err
					}
				}
			}
		} else {
			r = cached.(*fragmentRecord)
			if err := budget.Replay(r.cost); err != nil {
				return err
			}
			stage.Fields += r.fields
			for _, o := range r.hits {
				if err := stage.Snapshot.Pairs.Remember(o.Replacement, o.Original); err != nil {
					return err
				}
			}
		}
		mergeShadowed(&stage.Shadowed, r.shadowed)
		n := len(raw)
		if r.masked != nil {
			n = len(r.masked)
		}
		if n > math.MaxInt-processed {
			return budget.CheckOutput(math.MaxInt)
		}
		processed += n
		if err := budget.CheckOutput(processed); err != nil {
			return err
		}
		source += len(raw)
		if r.masked != nil {
			patches = append(patches, fragmentPatch{f.Start, f.End, r.masked})
		}
		if len(r.hits) > 0 {
			prefix := f.Path()
			for _, o := range r.hits {
				o.Source.Start += domain.ByteOffset(f.Start)
				o.Source.End += domain.ByteOffset(f.Start)
				o.Path = prefix + o.Path
				hits = append(hits, o)
			}
		}
		return nil
	})
	if !handled || err != nil {
		return nil, nil, handled, err
	}
	overhead := len(body) - source
	if overhead > math.MaxInt-processed {
		return nil, nil, true, budget.CheckOutput(math.MaxInt)
	}
	size := overhead + processed
	if err := budget.CheckOutput(size); err != nil {
		return nil, nil, true, err
	}
	if len(patches) == 0 {
		return body, nil, true, nil
	}
	sort.Slice(patches, func(i, j int) bool { return patches[i].start < patches[j].start })
	out := make([]byte, 0, size)
	pos := 0
	for _, p := range patches {
		out = append(out, body[pos:p.start]...)
		out = append(out, p.masked...)
		pos = p.end
	}
	return append(out, body[pos:]...), hits, true, nil
}

func (t *Turn) maskFragment(ctx context.Context, engine *detect.Engine, stage *Turn, format domain.WireFormat, f protocol.RequestFragment, raw []byte, prior int, budget *domain.WorkBudget) (*fragmentRecord, error) {
	before, fields := budget.Used(), stage.Fields
	p := &pass{engine: engine, mode: domain.Mask, budget: budget}
	visit := stage.visitor(ctx, p)
	edits, err := f.RedactFields(format, raw, func(field protocol.Field) ([]domain.BodyEdit, error) {
		if field.Structure != "" {
			return nil, errNeedsDocument
		}
		return visit(field)
	})
	if err != nil {
		return nil, err
	}
	r := &fragmentRecord{shadowed: p.shadowed, fields: stage.Fields - fields}
	hits := p.hits
	out, err := maskedBytes(raw, edits, hits, prior, budget)
	if err != nil {
		return nil, err
	}
	r.cost = budget.Used().Delta(before)
	if len(hits) == 0 {
		return r, nil
	}
	r.hits = hits
	r.masked = out
	return r, nil
}
