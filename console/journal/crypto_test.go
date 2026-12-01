package journal

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type testKeys struct {
	mu          sync.Mutex
	current     string
	keys        map[string][]byte
	reads       int
	unavailable bool
}

func (k *testKeys) Current(ctx context.Context) (Key, error) {
	k.mu.Lock()
	e := k.current
	k.mu.Unlock()
	return k.Lookup(ctx, e)
}
func (k *testKeys) Lookup(_ context.Context, e string) (Key, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reads++
	b := k.keys[e]
	if k.unavailable || len(b) == 0 {
		return Key{}, ErrKeyUnavailable
	}
	return Key{e, bytes.Clone(b)}, nil
}
func testRing() *testKeys {
	return &testKeys{current: "one", keys: map[string][]byte{"one": bytes.Repeat([]byte{1}, 32), "two": bytes.Repeat([]byte{2}, 32)}}
}
func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func encryptedFixture(t *testing.T) (*Store, *testKeys, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "journal")
	k := testRing()
	s, e := Open(dir, time.Hour, time.Now, k)
	must(t, e)
	t.Cleanup(func() { s.Close() })
	return s, k, dir
}

func TestEncryptedJournalOnDiskAndReveal(t *testing.T) {
	s, k, dir := encryptedFixture(t)
	ctx := WithOriginals(context.Background())
	canary := "ORIGINAL_CANARY_4f9e823be765"
	r := Record{ID: "f", Path: canary, Revision: "r", Hits: []Hit{{ID: "h", RuleID: "rule", Original: canary, Path: canary}}, RuleYAML: map[string]string{"rule": "examples: [" + canary + "]"}}
	b := Body{Text: canary, Available: true}
	r.OriginalRequest, r.SentRequest, r.ReceivedResponse, r.ClientResponse = b, b, b, b
	must(t, s.Put(ctx, r))
	for _, suffix := range []string{"", "-wal", "-shm"} {
		raw, e := os.ReadFile(filepath.Join(dir, "journal.db") + suffix)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		must(t, e)
		if bytes.Contains(raw, []byte(canary)) {
			t.Fatalf("plaintext in %s", suffix)
		}
	}
	got, e := s.Flow(ctx, "f")
	must(t, e)
	if got.OriginalRequest.Text != canary || got.SentRequest.Text != canary || got.ReceivedResponse.Text != canary || got.ClientResponse.Text != canary || got.Hits[0].Original != canary || got.Path != canary || got.Hits[0].Path != canary {
		t.Fatal("roundtrip failed")
	}
	src, e := s.RuleVersion(ctx, "rule", "r")
	must(t, e)
	if !strings.Contains(src, canary) {
		t.Fatal("rule version lost")
	}
	k.mu.Lock()
	k.unavailable = true
	before := k.reads
	k.mu.Unlock()
	public, e := s.Flow(WithoutOriginals(ctx), "f")
	must(t, e)
	if public.OriginalRequest.Text != "" || public.Hits[0].Original != "" || public.Path != "" {
		t.Fatal("disclosure")
	}
	_, e = s.Hits(WithoutOriginals(ctx), "rule", 10, "")
	must(t, e)
	k.mu.Lock()
	after := k.reads
	k.mu.Unlock()
	if before != after {
		t.Fatal("metadata read requested keys")
	}
	if _, e = s.Flow(ctx, "f"); !errors.Is(e, ErrKeyUnavailable) {
		t.Fatalf("missing key: %v", e)
	}
}

func TestRotationRestartAndRetirement(t *testing.T) {
	ctx := WithOriginals(context.Background())
	s, k, dir := encryptedFixture(t)
	for i := 0; i < 40; i++ {
		must(t, s.Put(ctx, Record{ID: string(rune('a' + i)), OriginalRequest: Body{Text: "secret"}, Revision: "r", RuleYAML: map[string]string{"rule": "secret rule"}}))
	}
	k.mu.Lock()
	k.current = "two"
	k.mu.Unlock()
	must(t, s.Put(ctx, Record{ID: "new", OriginalRequest: Body{Text: "new secret"}}))
	for i := 0; i < 10; i++ {
		refs, e := s.EpochReferences(ctx)
		must(t, e)
		if refs["one"] == 0 {
			break
		}
		must(t, s.Rewrap(ctx))
	}
	refs, e := s.EpochReferences(ctx)
	must(t, e)
	if refs["one"] != 0 || refs["two"] == 0 {
		t.Fatal(refs)
	}
	k.mu.Lock()
	delete(k.keys, "one")
	k.mu.Unlock()
	must(t, s.Close())
	s, e = Open(dir, time.Hour, time.Now, k)
	must(t, e)
	defer s.Close()
	r, e := s.Flow(ctx, "a")
	must(t, e)
	if r.OriginalRequest.Text != "secret" {
		t.Fatal(r)
	}
	src, e := s.RuleVersion(ctx, "rule", "r")
	must(t, e)
	if src != "secret rule" {
		t.Fatal(src)
	}
}

func TestAuthenticationAndMaintenanceIsolation(t *testing.T) {
	s, k, _ := encryptedFixture(t)
	ctx := WithOriginals(context.Background())
	for _, id := range []string{"a", "b"} {
		must(t, s.Put(ctx, Record{ID: id, OriginalRequest: Body{Text: id}}))
	}
	// A ciphertext from another record cannot be used, even under the same key.
	_, e := s.db.Exec("UPDATE secrets SET data=(SELECT data FROM secrets WHERE owner='a' AND kind='original_request') WHERE owner='b' AND kind='original_request'")
	must(t, e)
	if _, e = s.Flow(ctx, "b"); !errors.Is(e, ErrCorrupt) {
		t.Fatal(e)
	}
	// Truncation is an error, never a panic or a silent empty original.
	_, e = s.db.Exec("UPDATE secrets SET data=x'00' WHERE owner='b' AND kind='path'")
	must(t, e)
	if _, e = s.Flow(ctx, "b"); !errors.Is(e, ErrCorrupt) {
		t.Fatal(e)
	}
	k.mu.Lock()
	k.current = "two"
	k.mu.Unlock()
	if e = s.Rewrap(ctx); !errors.Is(e, ErrCorrupt) {
		t.Fatal(e)
	}
	k.mu.Lock()
	delete(k.keys, "one")
	k.mu.Unlock()
	if _, e = s.Flow(ctx, "a"); e != nil {
		t.Fatal("corrupt neighbor blocked rewrap", e)
	}
	must(t, s.Put(ctx, Record{ID: "c", OriginalRequest: Body{Text: "new"}}))
}

func TestMissingFileKeyNeverRegenerated(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	ctx := WithOriginals(context.Background())
	s, e := Open(dir, time.Hour, time.Now)
	must(t, e)
	must(t, s.Put(ctx, Record{ID: "f"}))
	must(t, s.Close())
	path := filepath.Join(DefaultKeyDir(dir), "journal-1.key")
	must(t, os.Remove(path))
	if _, e = Open(dir, time.Hour, time.Now); !errors.Is(e, ErrKeyUnavailable) {
		t.Fatal(e)
	}
	if _, e = os.Stat(path); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("missing key recreated")
	}
}

func TestExplicitLegacyClear(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	must(t, os.MkdirAll(dir, 0700))
	path := filepath.Join(dir, "journal.db")
	must(t, os.WriteFile(path, nil, 0600))
	db, e := sql.Open("sqlite3", path)
	must(t, e)
	_, e = db.Exec("PRAGMA journal_mode=WAL; CREATE TABLE flows(id TEXT,summary BLOB); INSERT INTO flows VALUES('f','PLAINTEXT_CANARY'); PRAGMA user_version=2")
	must(t, e)
	must(t, db.Close())
	if _, e = Open(dir, time.Hour, time.Now); e == nil {
		t.Fatal("silently migrated plaintext")
	}
	must(t, ClearLegacy(context.Background(), dir))
	for _, suffix := range []string{"", "-wal"} {
		b, e := os.ReadFile(path + suffix)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		must(t, e)
		if bytes.Contains(b, []byte("PLAINTEXT_CANARY")) {
			t.Fatal("legacy plaintext retained")
		}
	}
	s, e := Open(dir, time.Hour, time.Now)
	must(t, e)
	defer s.Close()
	if e = ClearLegacy(context.Background(), dir); e == nil {
		t.Fatal("schema3 cleared by legacy command")
	}
}

func BenchmarkEncrypt128KiB(b *testing.B) {
	k := Key{"one", bytes.Repeat([]byte{1}, 32)}
	body := bytes.Repeat([]byte("x"), 128<<10)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		_, e := seal(k, "flow", "original_request", body)
		if e != nil {
			b.Fatal(e)
		}
	}
}
func BenchmarkPut128KiB(b *testing.B) {
	s, e := Open(filepath.Join(b.TempDir(), "journal"), time.Hour, time.Now, testRing())
	must(b, e)
	defer s.Close()
	r := Record{ID: "f", OriginalRequest: Body{Text: strings.Repeat("x", 128<<10), Available: true}}
	b.SetBytes(128 << 10)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		must(b, s.Put(context.Background(), r))
	}
}

func TestConcurrentJournalRotation(t *testing.T) {
	s, k, _ := encryptedFixture(t)
	ctx := WithOriginals(context.Background())
	var wg sync.WaitGroup
	for n := 0; n < 4; n++ {
		wg.Go(func() {
			for i := 0; i < 12; i++ {
				id := fmt.Sprintf("%d-%d", n, i)
				if err := s.Put(ctx, Record{ID: id, OriginalRequest: Body{Text: id}}); err != nil {
					t.Error(err)
					return
				}
				r, err := s.Flow(ctx, id)
				if err != nil || r.OriginalRequest.Text != id {
					t.Errorf("roundtrip %s: %v", id, err)
					return
				}
			}
		})
	}
	wg.Go(func() {
		k.mu.Lock()
		k.current = "two"
		k.mu.Unlock()
		for i := 0; i < 5; i++ {
			if err := s.Rewrap(ctx); err != nil {
				t.Error(err)
				return
			}
		}
	})
	wg.Wait()
	for i := 0; i < 10; i++ {
		refs, err := s.EpochReferences(ctx)
		must(t, err)
		if refs["one"] == 0 {
			return
		}
		must(t, s.Rewrap(ctx))
	}
	t.Fatal("rotation did not converge")
}

func TestAuditRejectsUnavailableKeyAndExpiryNeedsNoKey(t *testing.T) {
	s, k, _ := encryptedFixture(t)
	ctx := WithOriginals(context.Background())
	w := NewWriter(s, true, true)
	defer w.Close()
	must(t, w.RecordDurable(ctx, Record{ID: "old", OriginalRequest: Body{Text: "secret"}}))
	k.mu.Lock()
	k.unavailable = true
	k.mu.Unlock()
	if err := w.RecordDurable(ctx, Record{ID: "new", OriginalRequest: Body{Text: "secret"}}); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatal(err)
	}
	if _, err := s.Flow(WithoutOriginals(ctx), "new"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("failed audit committed", err)
	}
	// Expiry must work even after a key has been retired or lost.
	_, err := s.db.Exec("UPDATE flows SET finished=0")
	must(t, err)
	must(t, s.Prune(ctx))
	refs, err := s.EpochReferences(ctx)
	must(t, err)
	if len(refs) != 0 {
		t.Fatal(refs)
	}
}

func TestAADBinding(t *testing.T) {
	k := Key{ID: "one", Bytes: bytes.Repeat([]byte{1}, 32)}
	b, err := seal(k, "flow", "original_request", []byte("secret"))
	must(t, err)
	for _, tc := range []struct{ id, kind, epoch string }{{"other", "original_request", "one"}, {"flow", "client_response", "one"}, {"flow", "original_request", "two"}} {
		other := Key{ID: tc.epoch, Bytes: k.Bytes}
		if _, err = unseal(other, tc.id, tc.kind, b); !errors.Is(err, ErrCorrupt) {
			t.Fatal(tc, err)
		}
	}
}

func BenchmarkDurablePut128KiB(b *testing.B) {
	s, e := Open(filepath.Join(b.TempDir(), "journal"), time.Hour, time.Now, testRing())
	must(b, e)
	defer s.Close()
	must(b, s.SetDurable())
	w := NewWriter(s, true, true)
	defer w.Close()
	r := Record{ID: "f", OriginalRequest: Body{Text: strings.Repeat("x", 128<<10), Available: true}}
	b.SetBytes(128 << 10)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		must(b, w.RecordDurable(context.Background(), r))
	}
}

func (k *testKeys) FingerprintKey(context.Context) ([]byte, error) {
	return bytes.Repeat([]byte{93}, 32), nil
}
