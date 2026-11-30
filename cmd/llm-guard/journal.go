package main

import (
	"path/filepath"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"llm-guard/internal/config"
)

func openJournal(cfg config.Config) (*journal.Store, error) {
	epoch := cfg.Journal.KeyEpoch
	if epoch == "" {
		epoch = "1"
	}
	keyDir := cfg.Journal.KeyDir
	if keyDir == "" {
		keyDir = filepath.Join(filepath.Dir(filepath.Clean(cfg.CADir)), ".llm-guard-keys", "journal")
	}
	return journal.Open(cfg.Journal.Dir, time.Duration(cfg.Journal.TTL), time.Now, journal.FileKeys{Dir: keyDir, Epoch: epoch})
}
