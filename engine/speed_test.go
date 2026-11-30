package engine

import (
	"context"
	"regexp"
	"runtime"
	"testing"
	"time"
)

// maskingSpeedLimits bound the CPU time of one cold request (mask plus the
// observe-mode pass) on 100 KiB of each corpus, in units of the reference
// work below on the same body. Measured on 2026-11-30 (S14, Xeon Gold
// 6448H): code 5.1-6.3 and logs 11.8-13.1, while the matcher before S14
// gave 10-11.3 and 20.3-20.6. The limits leave about 1.4 times the room
// for noise and other machines, and still fail on the old matcher. Russian
// text (S14b, same machine): 14.5-15.1, 46.1-47.4 before the side DFA.
var maskingSpeedLimits = map[corpusKind]float64{corpusCode: 8.5, corpusLogs: 18, corpusRussian: 21}

// speedReference is plain Go regexp work: the detector spends most of its
// time in the same package, so the ratio follows the machine, not the load.
var speedReference = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`)

// TestMaskingSpeed is a soft regression threshold for masking speed. Each
// side is the fastest of several runs in thread CPU time, so other
// processes on the machine do not count.
func TestMaskingSpeed(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("speed is not measured in -short or -race builds")
	}
	if _, ok := threadCPU(); !ok {
		t.Skip("thread CPU time is not available on this platform")
	}
	ctx := context.Background()
	p, err := Compile(ctx, PolicySpec{Budget: DefaultBudget()})
	if err != nil {
		t.Fatal(err)
	}
	for kind, limit := range maskingSpeedLimits {
		body := corpusRequest(kind, 100<<10)
		masking := fastestCPU(7, func() { maskCore(t, ctx, p, body) })
		reference := fastestCPU(7, func() { speedReference.FindAllIndex(body, -1) })
		ratio := float64(masking) / float64(reference)
		t.Logf("%s 100KiB: masking %v, reference %v, ratio %.2f (limit %.1f)", kind, masking, reference, ratio, limit)
		if ratio > limit {
			t.Errorf("%s 100KiB: masking costs %.2f reference runs, more than %.1f", kind, ratio, limit)
		}
	}
}

// fastestCPU returns the least thread CPU time of n runs of work.
func fastestCPU(n int, work func()) time.Duration {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	best := time.Duration(-1)
	for range n {
		start, _ := threadCPU()
		work()
		end, _ := threadCPU()
		if d := end - start; best < 0 || d < best {
			best = d
		}
	}
	return best
}
