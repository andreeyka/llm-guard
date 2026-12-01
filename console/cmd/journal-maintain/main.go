// journal-maintain is an offline administrative tool. Stop both hosts first.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
)

// Open requires a positive TTL, but maintenance never calls Prune or starts a Writer.
const maintenanceTTL = 100 * 365 * 24 * time.Hour

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("journal-maintain", flag.ContinueOnError)
	dir := flags.String("dir", "", "journal directory")
	keyDir := flags.String("key-dir", "", "journal keys directory (required for rewrap)")
	action := flags.String("action", "epochs", "epochs, rewrap, or clear-legacy")
	epoch := flags.String("epoch", "1", "current journal key epoch")
	confirm := flags.Bool("confirm-delete-plaintext", false, "authorize irreversible schema-2 cleanup")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return fmt.Errorf("--dir is required")
	}
	if *action == "clear-legacy" {
		if !*confirm {
			return fmt.Errorf("--confirm-delete-plaintext is required; stop all hosts first")
		}
		return journal.ClearLegacy(ctx, *dir)
	}
	if *action != "rewrap" && *action != "epochs" {
		return fmt.Errorf("unknown action")
	}
	if *action == "rewrap" {
		if *keyDir == "" {
			return fmt.Errorf("--key-dir is required")
		}
		keys := journal.FileKeys{Dir: *keyDir, Epoch: *epoch}
		if _, err := keys.Lookup(ctx, *epoch); err != nil {
			return fmt.Errorf("key for epoch %q not found in %s; switch a host to this key_epoch first: %w", *epoch, *keyDir, err)
		}
		s, err := journal.Open(*dir, maintenanceTTL, time.Now, keys)
		if err != nil {
			return err
		}
		defer s.Close()
		for {
			active, err := s.ActiveEpoch(ctx)
			if err != nil {
				return err
			}
			refs, err := s.EpochReferences(ctx)
			if err != nil {
				return err
			}
			var old int64
			for e, n := range refs {
				if e != active {
					old += n
				}
			}
			if old == 0 {
				break
			}
			if err = s.Rewrap(ctx); err != nil {
				return err
			}
		}
		if err = s.Close(); err != nil {
			return err
		}
	}
	report, err := journal.Inspect(ctx, *dir, *epoch)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}
