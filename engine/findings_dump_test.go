package engine

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"os"
	"regexp/syntax"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/maskcore"
	"github.com/andreeyka/llm-guard/engine/protocol"
)

// TestDumpFindings writes every finding of the built-in catalog on the
// masking corpora, on texts generated from each rule's own expression and on
// the rule examples, one "engine|rule|type|path|start-end|value" line each,
// plus a digest of each masked corpus body. Two dumps taken before and after
// a change to the matcher or the rules must be equal.
//
//	LLMGUARD_FINDINGS_DUMP=/path/out.txt go test . -run TestDumpFindings -count=1
func TestDumpFindings(t *testing.T) {
	path := os.Getenv("LLMGUARD_FINDINGS_DUMP")
	if path == "" {
		t.Skip("set LLMGUARD_FINDINGS_DUMP to a file to dump findings")
	}
	ctx := context.Background()
	p, err := Compile(ctx, PolicySpec{Budget: DefaultBudget(), Failure: FailurePolicy{ObserveBestEffort: true}})
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	out := bufio.NewWriter(file)
	defer out.Flush()
	engines := map[string]*detect.Engine{"enforce": p.set.Engine, "observe": p.set.Engine.Observer()}
	dump := func(source, path, text string, field detect.FieldContext, sample *catalog.FieldSelector) {
		for _, name := range []string{"enforce", "observe"} {
			var result domain.ScanResult
			var err error
			if sample != nil || field.Endpoint == "" {
				result, err = engines[name].DetectSample(ctx, text, sample)
			} else {
				result, err = engines[name].DetectField(ctx, text, new(domain.WorkBudget), field)
			}
			if err != nil {
				fmt.Fprintf(out, "%s|%s|%s|error %v\n", source, name, path, err)
				continue
			}
			for _, f := range result.Findings {
				fmt.Fprintf(out, "%s|%s|%s|%s|%s|%d-%d|%q\n", source, name, f.RuleID, f.Type, path, f.Span.Start, f.Span.End, text[f.Span.Start:f.Span.End])
			}
		}
	}
	for _, kind := range []corpusKind{corpusCode, corpusLogs} {
		for _, kib := range []int{100, 1600} {
			source := fmt.Sprintf("%s/%dKiB", kind, kib)
			body := corpusRequest(kind, kib<<10)
			if err := protocol.VisitJSON(body, func(f protocol.Field) error {
				dump(source, f.Path, f.Text, detect.FieldContext{Endpoint: "anthropic-messages", Path: f.Path, Key: f.Key, Structure: f.Structure}, nil)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			budget, _ := domain.NewWorkBudget(p.work.Limits(len(body)))
			turn := maskcore.Turn{Key: domain.NewSessionKey([32]byte{}), Endpoint: "anthropic-messages", Budget: budget, RuleVersion: string(p.revision)}
			masked, err := turn.Mask(ctx, p.set.Engine, domain.Mask, domain.WireFormatClaude, body)
			fmt.Fprintf(out, "%s|masked|%x|%v\n", source, sha256.Sum256(masked), err)
		}
	}
	r := rand.New(rand.NewPCG(14, 0x5eed))
	for _, rule := range p.set.Catalog.Rules {
		source := "rule/" + string(rule.ID)
		if rule.Examples != nil {
			for i, text := range append(append([]string{}, rule.Examples.Match...), rule.Examples.Skip...) {
				dump(source, fmt.Sprintf("example/%d", i), text, detect.FieldContext{}, rule.Field)
			}
		}
		pattern, err := detect.CompilePattern(rule)
		if err != nil {
			t.Fatal(err)
		}
		re, err := syntax.Parse(pattern.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		re = re.Simplify()
		var b strings.Builder
		for i := range 200 {
			sample := generate(r, re)
			if rule.Field != nil {
				dump(source, fmt.Sprintf("generated/%d", i), sample, detect.FieldContext{}, rule.Field)
				continue
			}
			keyword := ""
			if len(rule.Keywords) > 0 {
				keyword = rule.Keywords[r.IntN(len(rule.Keywords))].Value
			}
			switch i % 4 {
			case 0:
				fmt.Fprintf(&b, "%s = %q\n", keyword, sample)
			case 1:
				fmt.Fprintf(&b, "%s: %s and more text\n", keyword, sample)
			case 2:
				fmt.Fprintf(&b, "export %s=%s\n", strings.ToUpper(keyword), sample)
			default:
				fmt.Fprintf(&b, "%s%s %s\n", keyword, sample, sample)
			}
		}
		if rule.Field == nil {
			dump(source, "generated", b.String(), detect.FieldContext{Endpoint: "anthropic-messages", Path: "messages.0.content"}, nil)
		}
	}
}

// generate writes a random string that the expression probably matches.
// Assertions produce nothing, so a few samples fail them; they still are
// texts the rules have to read alike before and after a change.
func generate(r *rand.Rand, re *syntax.Regexp) string {
	var b strings.Builder
	var walk func(*syntax.Regexp)
	repeat := func(sub *syntax.Regexp, lo, hi int) {
		if hi < 0 || hi > lo+6 {
			hi = lo + 6
		}
		for range lo + r.IntN(hi-lo+1) {
			walk(sub)
		}
	}
	walk = func(re *syntax.Regexp) {
		switch re.Op {
		case syntax.OpLiteral:
			for _, c := range re.Rune {
				if re.Flags&syntax.FoldCase != 0 && r.IntN(2) == 0 {
					c = []rune(strings.ToUpper(string(c)))[0]
				}
				b.WriteRune(c)
			}
		case syntax.OpCharClass:
			if len(re.Rune) == 0 {
				return
			}
			i := 2 * r.IntN(len(re.Rune)/2)
			lo, hi := re.Rune[i], re.Rune[i+1]
			if hi-lo > 200 {
				hi = lo + 200
			}
			c := lo + rune(r.IntN(int(hi-lo)+1))
			if !utf8.ValidRune(c) {
				c = lo
			}
			b.WriteRune(c)
		case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
			b.WriteByte("abcXYZ019-_./ "[r.IntN(14)])
		case syntax.OpCapture:
			walk(re.Sub[0])
		case syntax.OpStar:
			repeat(re.Sub[0], 0, -1)
		case syntax.OpPlus:
			repeat(re.Sub[0], 1, -1)
		case syntax.OpQuest:
			repeat(re.Sub[0], 0, 1)
		case syntax.OpRepeat:
			repeat(re.Sub[0], re.Min, re.Max)
		case syntax.OpConcat:
			for _, sub := range re.Sub {
				walk(sub)
			}
		case syntax.OpAlternate:
			walk(re.Sub[r.IntN(len(re.Sub))])
		}
	}
	walk(re)
	return b.String()
}
