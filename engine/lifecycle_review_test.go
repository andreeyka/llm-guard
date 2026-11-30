package engine_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestLifecycleUnrestoredPlainResponse(t *testing.T) {
	for _, observe := range []bool{false, true} {
		for _, status := range []int{200, 500} {
			t.Run(fmt.Sprintf("observe=%t/status=%d", observe, status), func(t *testing.T) {
				w := newWorld(t, withSpec(func(s *engine.PolicySpec) {
					if observe {
						s.Mode = engine.ObserveMode
					}
				}))
				op := engine.CountTokens
				if observe {
					op = engine.Generate
				}
				request := engine.Document{Format: engine.OpenAIChat, Operation: op, Body: []byte(chatRequest("hello", true))}
				makeExchange := func() *engine.Exchange {
					x := w.beginWith(engine.BeginRequest{Format: engine.OpenAIChat, Operation: op, Streaming: true})
					if r := x.Mask(bg, request); r.Fault != nil {
						t.Fatal(r.Fault)
					}
					t.Cleanup(func() { x.Finish(bg, engine.Delivery{}) })
					return x
				}
				info := engine.ResponseInfo{Format: engine.OpenAIChat, StatusCode: status, MediaType: "text/plain", Framing: engine.Auto}
				r := makeExchange().Restore(bg, info, []byte("plain answer"))
				output, end := run(t, w.stream(makeExchange(), info), "plain answer")
				want := engine.Deliver
				if status == 500 {
					want = engine.PassUpstream
				}
				if r.Action != want || end.Action != want || r.Partial != (status == 500) || end.Partial != (status == 500) || string(r.Body) != "plain answer" || output != "plain answer" {
					t.Fatalf("buffer=%+v stream=%+v output=%q", r, end, output)
				}
			})
		}
	}
}

func TestLifecycleWhitespaceJSONResponseMatrix(t *testing.T) {
	w := newWorld(t)
	for _, media := range []string{"application/json", "text/event-stream"} {
		for _, framing := range []engine.Framing{engine.Auto, engine.JSONDocument} {
			for _, body := range []string{" ", " \n\t"} {
				t.Run(fmt.Sprintf("%s/%d/%q", media, framing, body), func(t *testing.T) {
					x, _ := w.streamedChat(email)
					y, _ := w.streamedChat(email)
					defer x.Finish(bg, engine.Delivery{})
					defer y.Finish(bg, engine.Delivery{})
					info := engine.ResponseInfo{Format: engine.OpenAIChat, StatusCode: 200, MediaType: media, Framing: framing}
					r := x.Restore(bg, info, []byte(body))
					out, end := run(t, w.stream(y, info), body)
					if r.Action != end.Action || r.Partial != end.Partial || string(r.Body) != out || (r.Fault == nil) != (end.Fault == nil) {
						t.Fatalf("buffer=%+v stream=%+v output=%q", r, end, out)
					}
				})
			}
		}
	}
}

// Inspect the guard order instead of injecting a mutable hash hook into the hot
// path or relying on timings. Each guard must return before the direct SHA call.
func assertVerifyChecksBeforeHashing(t *testing.T) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "exchange.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Verify" || fn.Recv == nil {
			continue
		}
		guards := map[string]bool{"terminal": false, "finished": false, "Err": false, "Format": false, "Operation": false}
		for _, stmt := range fn.Body.List {
			if check, ok := stmt.(*ast.SwitchStmt); ok {
				for _, clause := range check.Body.List {
					c := clause.(*ast.CaseClause)
					if len(c.Body) != 1 {
						continue
					}
					if _, ok := c.Body[0].(*ast.ReturnStmt); !ok {
						continue
					}
					for _, expr := range c.List {
						ast.Inspect(expr, func(n ast.Node) bool {
							if sel, ok := n.(*ast.SelectorExpr); ok {
								if _, exists := guards[sel.Sel.Name]; exists {
									guards[sel.Sel.Name] = true
								}
							}
							return true
						})
					}
				}
			}
			hashed := false
			ast.Inspect(stmt, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := sel.X.(*ast.Ident)
				if ok && pkg.Name == "sha256" && sel.Sel.Name == "Sum256" {
					hashed = true
				}
				return true
			})
			if hashed {
				for name, checked := range guards {
					if !checked {
						t.Errorf("Verify hashes before the %s refusal guard", name)
					}
				}
				return
			}
		}
		t.Fatal("Verify SHA-256 call not found")
	}
	t.Fatal("Verify method not found")
}

func TestLifecycleRawSSESplitBOMPreservesBytes(t *testing.T) {
	w := newWorld(t)
	for _, prefix := range []string{"", " ", "\n"} {
		for _, malformed := range []bool{false, true} {
			for size := 1; size <= 4; size++ {
				t.Run(fmt.Sprintf("prefix=%q/malformed=%t/chunk=%d", prefix, malformed, size), func(t *testing.T) {
					x, _ := w.streamedChat(email)
					defer x.Finish(bg, engine.Delivery{})
					input := []byte(prefix + "\xef\xbb\xbf" + chatFrame(0, "hello"))
					// Valid UTF-8 BOM bytes alone do not cause pass-through. A malformed
					// following frame exercises exact rollback as well as normal delivery.
					if malformed {
						input = append(input, []byte("data: not-json\n\n")...)
					}
					input = append(input, []byte(chatEnd(0)+chatDone)...)
					var chunks []string
					for i := 0; i < len(input); i += size {
						chunks = append(chunks, string(input[i:min(i+size, len(input))]))
					}
					got, end := run(t, w.stream(x, sseInfo(engine.OpenAIChat)), chunks...)
					if got != string(input) {
						t.Fatalf("wire bytes changed:\nwant %x\n got %x", input, got)
					}
					if malformed && end.Action != engine.PassUpstream {
						t.Fatalf("expected rollback: %+v", end)
					}
				})
			}
		}
	}
}
