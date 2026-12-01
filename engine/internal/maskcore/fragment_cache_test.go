package maskcore

import (
	"bytes"
	"context"
	"errors"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/state"
)

func cacheForFragments(t *testing.T) *Cache {
	t.Helper()
	c := NewCache(CacheLimits{MaxBytes: 4 << 20, MaxEntries: 256, TTL: time.Hour}, time.Now)
	t.Cleanup(c.Close)
	return c
}

func fragmentKey(c *Cache, key domain.SessionKey, revision string, format domain.WireFormat, selector string, raw []byte) (id [32]byte) {
	h := c.hasher(key, revision, format, selector)
	h.Write(raw)
	h.Sum(id[:0])
	return id
}

func publishedFragment(c *Cache, id [32]byte) *cachedRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries[id]
}

const dataMessage = `{"content":[{"type":"input_text","text":"é x\\y \u0061da@lab.test /"}]}`
const argsMessage = `{"type":"function_call","arguments":"{\"a/b~c\":[\"ada@lab.test\",\"leo@other.test\"]}"}`
const schemaValue = `[{"description":"leo@other.test","parameters":{"properties":{"a/b~c":{"description":"ada@lab.test"}}}}]`

func TestFragmentReplayParity(t *testing.T) {
	c := cacheForFragments(t)
	engine := testEngine(t)
	input := `{"tools":` + schemaValue + `,"instructions":"ada@lab.test","input":[` + dataMessage + "," + argsMessage + `]}`
	later := `{"input":[` + argsMessage + `,{"content":"new@lab.test"},` + dataMessage + "," + dataMessage + `],"instructions":"ada@lab.test","tools":` + schemaValue + `}`
	tr := Turn{ExchangeID: "prime", RuleVersion: "rules", Cache: c, Revision: "rules"}
	if _, err := tr.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, []byte(input)); err != nil {
		t.Fatal(err)
	}
	tr.PublishCache()
	key := fragmentKey(c, tr.Key, tr.Revision, domain.WireFormatOpenAIResponses, "input", []byte(argsMessage))
	if publishedFragment(c, key) == nil {
		t.Fatal("admitted message missing from cache")
	}
	inherited := tr.Snapshot
	for _, tc := range []struct {
		format domain.WireFormat
		raw    string
	}{
		{domain.WireFormatOpenAIResponses, later},
		{domain.WireFormatOpenAIResponses, `{"input":[{"description":"ada@lab.test","content":"leo@other.test"}],"tools":[{"description":"ada@lab.test","content":"leo@other.test"}]}`},
		{domain.WireFormatClaude, `{"system":[{"type":"text","text":"ada@lab.test"}],"tools":` + schemaValue + `,"messages":[{"role":"assistant","content":[{"type":"tool_use","input":{"a/b~c":["ada@lab.test"]}}]}]}`},
	} {
		for i := 0; i < 2; i++ {
			warm := Turn{ExchangeID: "current", RuleVersion: "rules", Revision: "rules", Cache: c, Snapshot: inherited}
			stock := Turn{ExchangeID: "current", RuleVersion: "rules", Snapshot: inherited}
			got, err := warm.Mask(t.Context(), engine, domain.Mask, tc.format, []byte(tc.raw))
			want, ref := stock.Mask(t.Context(), engine, domain.Mask, tc.format, []byte(tc.raw))
			if err != nil || ref != nil || !bytes.Equal(got, want) || !reflect.DeepEqual(warm.Occurrences, stock.Occurrences) || !reflect.DeepEqual(warm.Snapshot, stock.Snapshot) {
				t.Fatalf("replay mismatch for %s: %v, %v", tc.format, err, ref)
			}
			for _, o := range warm.Occurrences {
				plain, ok, err := warm.Resolve(t.Context(), o.Replacement)
				if err != nil || !ok || plain != o.Original || string(got[o.Result.Start:o.Result.End]) != string(o.Replacement) {
					t.Fatal("bad component replay", o.ID)
				}
			}
			warm.PublishCache()
		}
	}
}

func TestFragmentAtomicAdmission(t *testing.T) {
	c := cacheForFragments(t)
	engine := testEngine(t)
	const msg = `{"content":"ada@lab.test"}`
	const format = domain.WireFormatOpenAIResponses
	const good = `{"input":[` + msg + `]}`
	tr := Turn{ExchangeID: "1", RuleVersion: "revision", Revision: "revision", Cache: c}
	key := fragmentKey(c, tr.Key, tr.Revision, format, "input", []byte(msg))
	for _, bad := range []string{
		`{"input":[` + msg + `,{"unused":{"a":1,"\u0061":2}}]}`,
		`{"input":[` + msg + `,{"type":"function_call","arguments":"{"}]}`,
		`{"input":[` + msg + `,{"content":[{"type":"text","signature":"signature","text":"a@lab.test"}]}]}`,
	} {
		if _, err := tr.Mask(t.Context(), engine, domain.Mask, format, []byte(bad)); err == nil || len(tr.Occurrences) != 0 {
			t.Fatal("partial publish", err)
		}
		tr.DiscardCache()
		if publishedFragment(c, key) != nil {
			t.Fatal("failed request published a cache entry")
		}
	}
	if _, err := tr.Mask(t.Context(), engine, domain.Mask, format, []byte(good)); err != nil {
		t.Fatal(err)
	}
	if publishedFragment(c, key) != nil {
		t.Fatal("published before admission")
	}
	tr.PublishCache()
	poison, _ := domain.NewSecretText("conflict")
	next := Turn{Cache: c, Revision: "revision"}
	if err := next.Snapshot.Pairs.Remember(tr.Occurrences[0].Replacement, poison); err != nil {
		t.Fatal(err)
	}
	if _, err := next.Mask(t.Context(), engine, domain.Mask, format, []byte(good)); !errors.Is(err, state.ErrCollision) || len(next.Occurrences) != 0 {
		t.Fatal("expected collision without partial edits", err)
	}
	next.DiscardCache()
	other := domain.NewSessionKey([32]byte{4})
	if publishedFragment(c, fragmentKey(c, other, tr.Revision, format, "input", []byte(msg))) != nil || publishedFragment(c, fragmentKey(c, tr.Key, "next-revision", format, "input", []byte(msg))) != nil {
		t.Fatal("cache isolation")
	}
	changedProject := Turn{Cache: c, Key: other, Revision: tr.Revision}
	_, err := changedProject.Mask(t.Context(), engine, domain.Mask, format, []byte(good))
	if err != nil || len(changedProject.Occurrences) != len(tr.Occurrences) || changedProject.Occurrences[0].Replacement == tr.Occurrences[0].Replacement {
		t.Fatal("replayed another project", err)
	}
	changedProject.PublishCache()
	empty, err := detect.New(catalog.Catalog{})
	if err != nil {
		t.Fatal(err)
	}
	reload := Turn{Cache: c, Key: tr.Key, Revision: "next-revision"}
	plain, err := reload.Mask(t.Context(), empty, domain.Mask, format, []byte(good))
	if err != nil || string(plain) != good || len(reload.Occurrences) != 0 {
		t.Fatal("replayed an obsolete rule", err)
	}
	reload.PublishCache()

}

func TestFragmentMeasuredLimits(t *testing.T) {
	engine := testEngine(t)
	c := cacheForFragments(t)
	limits := domain.WorkLimits{ScanBytes: 1 << 20, Tokens: 100, Candidates: 1000, ItemHashBytes: 1 << 20, FieldHashBytes: 1 << 20, NewTextBytes: 1 << 20, Occurrences: 1000, OutputBytes: 1 << 20}
	fresh := func(l domain.WorkLimits) Turn {
		t.Helper()
		b, err := domain.NewWorkBudget(l)
		if err != nil {
			t.Fatal(err)
		}
		return Turn{Budget: b, Cache: c, Revision: "revision"}
	}
	raw := []byte(`{"input":[{"content":"ada@lab.test"}],"instructions":"also ada@lab.test"}`)
	prime := fresh(limits)
	want, err := prime.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, raw)
	if err != nil {
		t.Fatal(err)
	}
	prime.PublishCache()
	l := limits
	l.OutputBytes = len(want)
	l.ScanBytes, l.NewTextBytes, l.FieldHashBytes = 1, 1, 1
	warm := fresh(l)
	got, err := warm.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, raw)
	if err != nil || !bytes.Equal(want, got) {
		t.Fatal("expected fragment hits under tight scan limits", err)
	}
	used := warm.Budget.Used()
	if used.ScanBytes != 0 || used.NewTextBytes != 0 || used.FieldHashBytes != 0 || used.ItemHashBytes == 0 || used.Occurrences != len(prime.Occurrences) {
		t.Fatal("bad hit costs", used)
	}
	warm.PublishCache()
	l.OutputBytes--
	oversize := fresh(l)
	if _, err := oversize.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, raw); err == nil || oversize.Budget.Failure().Counter != "max_output_bytes" || len(oversize.Occurrences) != 0 {
		t.Fatal("output budget", err)
	}
	l.OutputBytes++
	l.Occurrences = len(prime.Occurrences) - 1
	dense := fresh(l)
	if _, err := dense.Mask(t.Context(), engine, domain.Mask, domain.WireFormatOpenAIResponses, raw); err == nil || dense.Budget.Failure().Counter != "max_occurrences" || len(dense.Occurrences) != 0 {
		t.Fatal("occurrences budget", err)
	}
	canceled := fresh(limits)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := canceled.Mask(ctx, engine, domain.Mask, domain.WireFormatOpenAIResponses, raw); !errors.Is(err, context.Canceled) || canceled.pending != nil {
		t.Fatal("cancelled request left staged entries", err)
	}
}

func TestFragmentWireValidationOnHit(t *testing.T) {
	eng := testEngine(t)
	c := cacheForFragments(t)
	const format = domain.WireFormatOpenAIResponses
	for _, body := range []string{
		`{"input":[{"content":"\ud800 ada@lab.test"}],"model":"\udc00"}`,
		`{"\u0069nput":[{"content":"\ud800 ada@lab.test"}],"model":"\udc00"}`,
		`{"input":[{"k":1,"\u006b":2}]}`,
		`{"input":[],"\u0069nput":[]}`,
	} {
		for i := 0; i < 2; i++ {
			warm := Turn{Cache: c, Revision: "test"}
			var stock Turn
			got, err := warm.Mask(t.Context(), eng, domain.Mask, format, []byte(body))
			want, ref := stock.Mask(t.Context(), eng, domain.Mask, format, []byte(body))
			if (err == nil) != (ref == nil) || !bytes.Equal(got, want) || !reflect.DeepEqual(warm.Occurrences, stock.Occurrences) {
				t.Fatal("validation parity", i, err, ref)
			}
			warm.PublishCache()
		}
	}
	// The input object, input array, and item object already occupy three levels.
	const levels = 9997
	good := `{"z":` + strings.Repeat("[", levels) + "null" + strings.Repeat("]", levels) + `,"content":"ada@lab.test"}`
	oversized := []byte(`{"input":[` + strings.Replace(good, "null", "[null]", 1) + `]}`)
	for i := 0; i < 2; i++ {
		warm := Turn{Cache: c, Revision: "test"}
		_, err := warm.Mask(t.Context(), eng, domain.Mask, format, []byte(`{"input":[`+good+`]}`))
		if err != nil {
			t.Fatal("valid at JSON depth limit", err)
		}
		warm.PublishCache()
		bad := Turn{Cache: c, Revision: "test"}
		if _, err := bad.Mask(t.Context(), eng, domain.Mask, format, oversized); err == nil {
			t.Fatal("accepted oversized depth")
		}
	}
}

func TestFragmentErrorPrecedence(t *testing.T) {
	eng := testEngine(t)
	c := cacheForFragments(t)
	const format = domain.WireFormatOpenAIResponses
	for _, raw := range []string{
		`{"input":[{"content":[]},3,{"unused":{"x":1,"x":2}}]}`,
		`{"input":[{"content":"alice@lab.test"},{"unused":{"x":1,"x":2}}]}`,
		`{"input":[[{"x":1,"x":2}]]}`,
		`{"input":[{"type":"function_call","arguments":"{"},{"content":[{"type":"text","signature":"signature","text":"a@lab.test"}]}]}`,
		`{"input":[{"content":[{"type":"text","signature":"signature","text":"a@lab.test"}]},3]}`,
		`{"tools":[],"instructions":[{"type":"text","signature":"s","text":"a@lab.test"}],"input":[3]}`,
		`{"input":[{"content":"a@lab.test"}]}`,
	} {
		for _, limit := range []int{1, domain.DefaultWorkLimits().ScanBytes} {
			limits := domain.DefaultWorkLimits()
			limits.ScanBytes = limit
			full, _ := domain.NewWorkBudget(limits)
			fastBudget, _ := domain.NewWorkBudget(limits)
			stock := Turn{Budget: full}
			fast := Turn{Budget: fastBudget, Cache: c, Revision: "test"}
			_, ref := stock.Mask(t.Context(), eng, domain.Mask, format, []byte(raw))
			_, err := fast.Mask(t.Context(), eng, domain.Mask, format, []byte(raw))
			if (err == nil) != (ref == nil) || ref != nil && err.Error() != ref.Error() {
				t.Errorf("limit %d %s: cached %v full %v", limit, raw, err, ref)
			}
			if ref != nil && (fast.pending != nil || len(fast.Occurrences) != 0) {
				t.Error("partial results after rejection")
			}
			fast.DiscardCache()
		}
	}
	// The item budget is charged before a new value is decoded. Its wire
	// keys must still be checked before returning that accounting error.
	limited := domain.WorkLimits{ScanBytes: 100, Tokens: 100, Candidates: 100, ItemHashBytes: 1, FieldHashBytes: 100, NewTextBytes: 100, Occurrences: 100, OutputBytes: 100}
	for _, raw := range []string{`{"input":[{"k":0,"k":1}]}`, `{"input":[{}]}`} {
		b, _ := domain.NewWorkBudget(limited)
		fast := Turn{Budget: b, Cache: c}
		_, err := fast.Mask(t.Context(), eng, domain.Mask, format, []byte(raw))
		if _, parseErr := protocol.PrepareRequestDocument([]byte(raw)); parseErr != nil {
			if !errors.Is(err, parseErr) {
				t.Fatalf("invalid JSON object with exhausted hashing: %v", err)
			}
		} else if err == nil || b.Failure().Counter != "max_item_hash_bytes" {
			t.Fatal("lost budget reason", err)
		}
	}

}

func TestFragmentCacheItemsKeyNoCollision(t *testing.T) {
	eng := testEngine(t)
	c := cacheForFragments(t)

	for _, tc := range []struct {
		format domain.WireFormat
		prime  string
		bad    []string
	}{
		{
			format: domain.WireFormatClaude,
			prime:  `{"messages":[{"role":"user","content":"ok"}]}`,
			bad: []string{
				`{"messages":["messages"]}`,
				`{"messages":[{"role":"user","content":"ok"},"messages"]}`,
			},
		},
		{
			format: domain.WireFormatOpenAIResponses,
			prime:  `{"input":[{"role":"user","content":"ok"}]}`,
			bad: []string{
				`{"input":["input"]}`,
				`{"input":[{"role":"user","content":"ok"},"input"]}`,
			},
		},
	} {
		// Cold cache: staged itemsKey must not collide with an array item holding the same JSON bytes.
		for _, raw := range tc.bad {
			var stock Turn
			_, wantErr := stock.Mask(t.Context(), eng, domain.Mask, tc.format, []byte(raw))
			if wantErr == nil {
				t.Fatalf("stock accepted invalid %s body: %s", tc.format, raw)
			}
			warm := Turn{Cache: c, Revision: "rev"}
			if _, err := warm.Mask(t.Context(), eng, domain.Mask, tc.format, []byte(raw)); err == nil {
				t.Fatalf("cold cached turn accepted invalid %s body: %s", tc.format, raw)
			}
			warm.DiscardCache()
		}

		// Warm cache: publish a valid request so itemsKey is cached, then test the colliding payloads.
		prime := Turn{Cache: c, Revision: "rev"}
		if _, err := prime.Mask(t.Context(), eng, domain.Mask, tc.format, []byte(tc.prime)); err != nil {
			t.Fatalf("prime %s failed: %v", tc.format, err)
		}
		prime.PublishCache()

		for _, raw := range tc.bad {
			warm := Turn{Cache: c, Revision: "rev"}
			if _, err := warm.Mask(t.Context(), eng, domain.Mask, tc.format, []byte(raw)); err == nil {
				t.Fatalf("warm cached turn accepted invalid %s body: %s", tc.format, raw)
			}
			warm.DiscardCache()
		}
	}
}
