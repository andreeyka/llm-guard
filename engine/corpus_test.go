// Copied from internal/guard/corpus_test.go of the root module: keep both copies
// equal so engine and proxy benchmarks measure the same bytes. The Russian
// corpus (corpus_ru_test.go) exists only here.

package engine

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
)

// The masking corpora stand for what a coding agent sends: source files it
// read and tool output such as service logs. Both are generated from a fixed
// seed, so thresholds and benchmarks see the same bytes on every run.
type corpusKind string

const (
	corpusCode corpusKind = "code"
	corpusLogs corpusKind = "logs"
)

// Canaries close every corpus request. A provider must never see them.
const (
	canaryEmail = "canary.person@corp-example.com"
	canaryKey   = "sk-proj-Zx9QmW4tLr8vKp2NcY7bHd5sGf3jTq6aEu1oIx0z"
)

func corpusText(kind corpusKind, size int) string {
	r := rand.New(rand.NewPCG(uint64(len(kind)), 0x5eed))
	var b strings.Builder
	b.Grow(size + 4096)
	for b.Len() < size {
		switch kind {
		case corpusCode:
			writeCodeFile(&b, r)
		case corpusRussian:
			writeRussianItem(&b, r)
		default:
			writeLogLine(&b, r)
		}
	}
	text := b.String()[:size]
	if i := strings.LastIndexByte(text, '\n'); i > 0 {
		text = text[:i+1]
	}
	return text
}

var (
	codeNouns = []string{"request", "field", "budget", "rule", "turn", "stream", "frame", "record", "token", "window", "cache", "route", "policy", "snapshot", "journal", "engine", "buffer", "header", "entry", "scope"}
	codeVerbs = []string{"read", "write", "mask", "apply", "parse", "close", "visit", "match", "resolve", "encode", "decode", "verify", "load", "store", "flush", "build", "render", "split", "merge", "check"}
	codeTypes = []string{"string", "int", "[]byte", "error", "bool", "context.Context", "*Config", "map[string]int", "[]Entry", "time.Duration"}
	words     = []string{"the", "value", "is", "kept", "until", "every", "field", "has", "been", "read", "and", "a", "later", "call", "returns", "it", "once", "only", "when", "nothing", "else", "remains", "in", "this", "path"}
	hosts     = []string{"db-3.internal.corp", "cache.svc.cluster.local", "api.payments-corp.com", "auth.example-corp.net", "queue-7.prod.corp", "metrics.ops.example.org"}
	people    = []string{"alice.smith", "bob.jones", "carol.white", "dave.miller", "erin.clark", "frank.lewis", "grace.young", "henry.king"}
	domains   = []string{"example-corp.com", "mail.example.org", "corp-mail.net"}
	paths     = []string{"/api/v1/users", "/api/v1/orders", "/v2/items", "/healthz", "/static/app.js", "/login", "/api/v1/search", "/metrics"}
	levels    = []string{"INFO", "INFO", "INFO", "DEBUG", "WARN", "ERROR"}
)

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

func ident(r *rand.Rand) string {
	return pick(r, codeVerbs) + strings.ToUpper(pick(r, codeNouns)[:1]) + pick(r, codeNouns)[1:]
}

func sentence(r *rand.Rand, n int) string {
	ws := make([]string, n)
	for i := range ws {
		ws[i] = pick(r, words)
	}
	return strings.Join(ws, " ")
}

func ipv4(r *rand.Rand) string {
	if r.IntN(2) == 0 {
		return fmt.Sprintf("10.%d.%d.%d", r.IntN(256), r.IntN(256), 1+r.IntN(254))
	}
	return fmt.Sprintf("%d.%d.%d.%d", 1+r.IntN(223), r.IntN(256), r.IntN(256), 1+r.IntN(254))
}

func hexString(r *rand.Rand, n int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = digits[r.IntN(16)]
	}
	return string(b)
}

// writeCodeFile emits one Go-like source file: package clause, imports,
// types, functions with comments, string literals, errors and constants.
func writeCodeFile(b *strings.Builder, r *rand.Rand) {
	pkg := pick(r, codeNouns)
	fmt.Fprintf(b, "package %s\n\nimport (\n\t\"context\"\n\t\"errors\"\n\t\"fmt\"\n\t\"strings\"\n\t\"time\"\n)\n\n", pkg)
	fmt.Fprintf(b, "// %s %s.\nconst default%sTimeout = %d * time.Second\n\n", strings.ToUpper(pkg[:1])+pkg[1:], sentence(r, 8), strings.ToUpper(pkg[:1])+pkg[1:], 1+r.IntN(60))
	for range 2 + r.IntN(3) {
		name := strings.ToUpper(pick(r, codeNouns)[:1]) + pick(r, codeNouns)[1:] + pick(r, []string{"State", "Options", "Result", "Reader"})
		fmt.Fprintf(b, "// %s %s.\ntype %s struct {\n", name, sentence(r, 10), name)
		for range 2 + r.IntN(5) {
			field := pick(r, codeNouns)
			fmt.Fprintf(b, "\t%s %s `json:\"%s\"`\n", strings.ToUpper(field[:1])+field[1:], pick(r, codeTypes), field)
		}
		b.WriteString("}\n\n")
	}
	for range 4 + r.IntN(6) {
		fn, arg := ident(r), pick(r, codeNouns)
		fmt.Fprintf(b, "// %s %s.\n// %s.\nfunc %s(ctx context.Context, %s %s) (%s, error) {\n", fn, sentence(r, 12), sentence(r, 9), fn, arg, pick(r, codeTypes), pick(r, codeTypes))
		for range 3 + r.IntN(8) {
			v := pick(r, codeNouns)
			switch r.IntN(9) {
			case 0:
				fmt.Fprintf(b, "\tif err := ctx.Err(); err != nil {\n\t\treturn nil, fmt.Errorf(\"%s %s: %%w\", err)\n\t}\n", pick(r, codeVerbs), v)
			case 1:
				fmt.Fprintf(b, "\t%s := strings.TrimSpace(%s.%s)\n", v, arg, strings.ToUpper(v[:1])+v[1:])
			case 2:
				fmt.Fprintf(b, "\tfor i := 0; i < len(%s); i++ {\n\t\t%s[i] = %s(%s[i])\n\t}\n", v, v, ident(r), v)
			case 3:
				fmt.Fprintf(b, "\t// %s.\n\t%s, ok := %s[%q]\n\tif !ok {\n\t\treturn nil, errors.New(%q)\n\t}\n", sentence(r, 7), v, pick(r, codeNouns), pick(r, codeNouns), "missing "+v)
			case 4:
				fmt.Fprintf(b, "\turl := %q\n", "https://"+pick(r, hosts)+pick(r, paths))
			case 5:
				fmt.Fprintf(b, "\tconst %sDigest = %q\n", v, hexString(r, 40))
			case 6:
				fmt.Fprintf(b, "\tswitch %s {\n\tcase %d, %d:\n\t\treturn %s(ctx, %s)\n\tdefault:\n\t\tbreak\n\t}\n", v, r.IntN(1000), r.IntN(1000), ident(r), arg)
			case 7:
				fmt.Fprintf(b, "\tlog.Printf(\"%s %%s took %%v\", %s, time.Since(start))\n", sentence(r, 4), v)
			default:
				fmt.Fprintf(b, "\t%s = append(%s, %s{%s: %d, %s: %q})\n", v, v, strings.ToUpper(v[:1])+v[1:], strings.ToUpper(pick(r, codeNouns)[:1])+"ame", r.IntN(4096), "Label", pick(r, words))
			}
		}
		b.WriteString("\treturn nil, nil\n}\n\n")
	}
}

// writeLogLine emits service and access log lines with addresses, host:port
// pairs, e-mail addresses and key=value fields, as tools print them.
func writeLogLine(b *strings.Builder, r *rand.Rand) {
	ts := fmt.Sprintf("2026-11-%02dT%02d:%02d:%02d.%03dZ", 1+r.IntN(30), r.IntN(24), r.IntN(60), r.IntN(60), r.IntN(1000))
	user := pick(r, people) + "@" + pick(r, domains)
	switch r.IntN(5) {
	case 0, 1:
		fmt.Fprintf(b, "%s - %s [30/Nov/2026:%02d:%02d:%02d +0000] \"%s %s/%d HTTP/1.1\" %d %d \"-\" \"curl/8.%d\"\n",
			ipv4(r), pick(r, people), r.IntN(24), r.IntN(60), r.IntN(60), pick(r, []string{"GET", "POST", "PUT"}), pick(r, paths), r.IntN(100000), pick(r, []int{200, 200, 201, 304, 404, 500}), r.IntN(90000), r.IntN(10))
	case 2:
		fmt.Fprintf(b, "%s %s request id=%s method=GET path=%s status=%d latency=%dms client=%s:%d upstream=%s:%d user=%s\n",
			ts, pick(r, levels), hexString(r, 16), pick(r, paths), pick(r, []int{200, 204, 404}), r.IntN(900), ipv4(r), 1024+r.IntN(60000), pick(r, hosts), pick(r, []int{443, 5432, 6379, 8080, 9092}), user)
	case 3:
		fmt.Fprintf(b, "%s %s worker=%d job=%s queue=%s:%d attempt=%d duration=%dms retry_after=%ds owner=%s\n",
			ts, pick(r, levels), r.IntN(32), pick(r, codeVerbs)+"-"+pick(r, codeNouns), pick(r, hosts), 5672, r.IntN(5), r.IntN(20000), r.IntN(120), user)
	default:
		fmt.Fprintf(b, "%s %s %s: dial tcp %s:%d: connect: connection refused (peer=%s session=%s)\n",
			ts, pick(r, levels), sentence(r, 5), ipv4(r), pick(r, []int{443, 5432, 8443}), pick(r, hosts), hexString(r, 24))
	}
}

// corpusRequest builds a Claude Messages history from the corpus in 8 KiB
// turns and ends it with the canaries.
func corpusRequest(kind corpusKind, size int) []byte {
	text := corpusText(kind, size)
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	var messages []message
	for i := 0; len(text) > 0; i++ {
		n := min(len(text), 8<<10)
		if j := strings.LastIndexByte(text[:n], '\n'); j > 0 && n < len(text) {
			n = j + 1
		}
		messages = append(messages, message{Role: []string{"user", "assistant"}[i%2], Content: text[:n]})
		text = text[n:]
	}
	if len(messages)%2 == 0 {
		messages = append(messages, message{Role: "user", Content: "continue"})
	}
	last := &messages[len(messages)-1]
	last.Content += "\nContact " + canaryEmail + " and use api_key=" + canaryKey + " for the retry.\n"
	body, err := json.Marshal(map[string]any{"model": "claude-test", "max_tokens": 1024, "messages": messages})
	if err != nil {
		panic(err)
	}
	return body
}
