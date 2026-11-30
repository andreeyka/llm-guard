// Package journal connects the console journal (console/journal, S8) to the
// plugin as journal.store: console. Engine events reach it through the
// plugin event fan-out; the host fields of each exchange (path, endpoint,
// format, start) travel in the event context (journal.WithExchange).
//
// What is stored follows journal.capture: metadata keeps no bodies, redacted
// keeps privacy-checked bodies, originals keeps original values and bodies.
// The journal directory (default data_dir/journal) must be owner-only. The
// portal that reads it is S13.
package journal

import (
	"context"
	"fmt"
	"time"

	console "github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/guard"
)

// Name is the journal.store value of the console journal.
const Name = "console"

// Register makes journal.store: console available.
func Register() error { return guard.RegisterJournal(Name, Open) }

// Annotate is the guard.Options.Annotate hook: it attaches the host fields
// of an exchange to the context the engine emits events with.
func Annotate(ctx context.Context, x guard.ExchangeInfo) context.Context {
	return console.WithExchange(ctx, &console.Exchange{
		Started: x.Started, Method: x.Method, Path: x.Path, Endpoint: x.Endpoint, Format: x.Format,
	})
}

// Open opens the journal store, its asynchronous writer and the event sink.
func Open(_ context.Context, spec guard.JournalSpec) (guard.Journal, error) {
	dir, err := spec.ResolvePath(spec.Config.Dir)
	if err != nil {
		return nil, fmt.Errorf("journal.dir: %w", err)
	}
	epoch := spec.Config.KeyEpoch
	if epoch == "" {
		epoch = "1"
	}
	keyDir := spec.Config.KeyDir
	if keyDir == "" {
		keyDir = "keys/journal"
	}
	keyDir, err = spec.ResolvePath(keyDir)
	if err != nil {
		return nil, fmt.Errorf("journal.key_dir: %w", err)
	}
	store, err := console.Open(dir, spec.Config.TTL, time.Now, console.FileKeys{Dir: keyDir, Epoch: epoch})
	if err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	// Every commit reaches stable storage: the audit path promises it, and
	// asynchronous writes are off the request path anyway.
	if err := store.SetDurable(); err != nil {
		store.Close()
		return nil, fmt.Errorf("journal: %w", err)
	}
	originals := spec.Config.Capture == "originals"
	bodies := spec.Config.Capture != "metadata"
	w := console.NewWriter(store, originals, bodies)
	return &journal{store: store, writer: w, sink: console.NewSink(w)}, nil
}

type journal struct {
	store  *console.Store
	writer *console.Writer
	sink   *console.Sink
}

func (j *journal) Emit(ctx context.Context, ev engine.Event) error { return j.sink.Emit(ctx, ev) }

// EmitDurable is the audit path: it returns after the record committed.
func (j *journal) EmitDurable(ctx context.Context, ev engine.Event) error {
	return j.sink.EmitDurable(ctx, ev)
}

func (j *journal) Fingerprinter() engine.Fingerprinter { return j.writer.Fingerprinter() }

func (j *journal) Dropped() uint64 { return j.writer.Dropped() }

// Store exposes the journal store to the portal (S13).
func (j *journal) Store() *console.Store { return j.store }

func (j *journal) Close() error {
	werr := j.writer.Close()
	serr := j.store.Close()
	if werr != nil {
		return werr
	}
	return serr
}

func (j *journal) MaintenanceError() string { return j.store.MaintenanceError() }
