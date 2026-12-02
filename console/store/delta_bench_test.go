package store

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

func turnPairs(p engine.StateSnapshot, turn int) engine.StateSnapshot {
	p.Pairs = append([]engine.ReplacementPair(nil), p.Pairs...)
	for j := 0; j < 5; j++ {
		p.Pairs = append(p.Pairs, engine.ReplacementPair{Marker: fmt.Sprintf("marker-%d-%d", turn, j), Original: fmt.Sprintf("original-secret-value-%d-%d", turn, j), Source: engine.PairSource{RuleID: "test-rule", EntityType: "secret", Origin: engine.Origin{ExchangeID: fmt.Sprint(turn), OccurrenceID: fmt.Sprint(j), RuleVersion: "version-one"}}})
	}
	return p
}

func BenchmarkStoreTurns(b *testing.B) { benchmarkStoreTurns(b, 0, []int{100, 1000}) }

// BenchmarkCheckpointDepth is an explicit, heavier depth comparison. It is
// separate from the default BenchmarkStoreTurns acceptance run.
func BenchmarkCheckpointDepth(b *testing.B) {
	for _, depth := range []int{32, 64, 1024} {
		b.Run(fmt.Sprint(depth), func(b *testing.B) { benchmarkStoreTurns(b, depth, []int{1000}) })
	}
}

func benchmarkStoreTurns(b *testing.B, depth int, counts []int) {
	for _, mode := range []string{"SequentialPublish", "LoadLatest", "LoadOld"} {
		for _, count := range counts {
			b.Run(fmt.Sprintf("%s/%d", mode, count), func(b *testing.B) {
				path := filepath.Join(privateTempDir(b), "state.db")
				k := keys()
				s, err := Open(Options{Path: path, TTL: time.Hour, Keys: k, IndexKeys: k, MaxDeltaDepth: depth})
				if err != nil {
					b.Fatal(err)
				}
				defer s.Close()
				p := engine.StateSnapshot{}
				for i := 0; i < count; i++ {
					if i > 0 {
						p, _, err = s.Load(b.Context(), scope, fmt.Sprint(i-1))
						if err != nil {
							b.Fatal(err)
						}
					}
					if err = s.Publish(b.Context(), scope, fmt.Sprint(i), turnPairs(p, i)); err != nil {
						b.Fatal(err)
					}
				}
				var bodyBytes int64
				if err = s.db.QueryRow("SELECT sum(length(body)) FROM state_snapshots").Scan(&bodyBytes); err != nil {
					b.Fatal(err)
				}
				if _, err = s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
					b.Fatal(err)
				}
				info, err := os.Stat(path)
				if err != nil {
					b.Fatal(err)
				}
				p, _, err = s.Load(b.Context(), scope, fmt.Sprint(count-1))
				if err != nil {
					b.Fatal(err)
				}
				next := turnPairs(p, count)
				id := fmt.Sprint(count - 1)
				if mode == "LoadOld" {
					id = fmt.Sprint(count / 10)
				}
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if mode == "SequentialPublish" {
						err = s.Publish(b.Context(), scope, fmt.Sprintf("next-%d", i), next)
					} else {
						_, _, err = s.Load(b.Context(), scope, id)
					}
					if err != nil {
						b.Fatal(err)
					}
				}
				b.StopTimer()
				b.ReportMetric(float64(bodyBytes), "body-bytes")
				b.ReportMetric(float64(info.Size()), "db-bytes")
			})
		}
	}
}
