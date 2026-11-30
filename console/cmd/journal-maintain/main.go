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

func main() {
	dir := flag.String("dir", "", "journal directory")
	keyDir := flag.String("key-dir", "", "journal keys directory (required except clear-legacy)")
	action := flag.String("action", "epochs", "epochs, rewrap, or clear-legacy")
	epoch := flag.String("epoch", "1", "current journal key epoch")
	ttl := flag.Duration("ttl", 30*24*time.Hour, "retention; match host configuration")
	confirm := flag.Bool("confirm-delete-plaintext", false, "authorize irreversible schema-2 cleanup")
	flag.Parse()
	if err := run(*dir, *keyDir, *action, *epoch, *ttl, *confirm); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(dir, keyDir, action, epoch string, ttl time.Duration, confirm bool) error {
	if dir == "" {
		return fmt.Errorf("--dir is required")
	}
	ctx := context.Background()
	if action == "clear-legacy" {
		if !confirm {
			return fmt.Errorf("--confirm-delete-plaintext is required; stop all hosts first")
		}
		return journal.ClearLegacy(ctx, dir)
	}
	if action != "rewrap" && action != "epochs" {
		return fmt.Errorf("unknown action")
	}
	if keyDir == "" {
		return fmt.Errorf("--key-dir is required")
	}
	s, err := journal.Open(dir, ttl, time.Now, journal.FileKeys{Dir: keyDir, Epoch: epoch})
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
		old := int64(0)
		for e, n := range refs {
			if e != active {
				old += n
			}
		}
		if action == "epochs" || old == 0 {
			return json.NewEncoder(os.Stdout).Encode(struct {
				Active     string           `json:"active_epoch"`
				References map[string]int64 `json:"references"`
			}{active, refs})
		}
		if err = s.Rewrap(ctx); err != nil {
			return err
		}
	}
}
