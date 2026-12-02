package guard

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNoBareGoStatements(t *testing.T) {
	for _, dir := range []string{".", "../history", "../safego"} {
		files, err := os.ReadDir(dir)
		if os.IsNotExist(err) && dir == "../safego" {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if !strings.HasSuffix(file.Name(), ".go") || strings.HasSuffix(file.Name(), "_test.go") {
				continue
			}
			path := filepath.Join(dir, file.Name())
			fs := token.NewFileSet()
			f, err := parser.ParseFile(fs, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if ok && dir == "../safego" && file.Name() == "spawn.go" && fn.Name.Name == "Spawn" {
					continue
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					if _, ok := n.(*ast.GoStmt); ok {
						t.Errorf("bare go statement: %s", fs.Position(n.Pos()))
					}
					return true
				})
			}
		}
	}
}

func TestRetireRecoversPanic(t *testing.T) {
	p := New(Options{Factory: func(context.Context, Config, Resources) (Engine, error) { return &fakeEngine{}, nil }})
	p.rt.Store(nil) // register publishes this retired runtime before its worker starts.
	defer p.Shutdown()
	_, err := p.register(context.Background(), lifecycleRequest{ConfigYAML: []byte("data_dir: " + t.TempDir() + "\n")})
	if err != nil {
		t.Fatal(err)
	}
	waitLifecycle(t, func() bool { return p.counters.get("panic:retire") == 1 })
	p.gate.Lock()
	n := len(p.retired)
	p.gate.Unlock()
	if n != 0 {
		t.Fatalf("retired runtimes: %d", n)
	}
}

type panicCloseEngine struct{ fakeEngine }

func (*panicCloseEngine) Close(context.Context) error { panic("close") }
func TestRetireClosePanicAlreadyGuarded(t *testing.T) {
	p := New(Options{})
	cfg, _ := ParseConfig(nil)
	rt := newRuntime(cfg, &panicCloseEngine{}, "")
	p.retired[rt] = struct{}{}
	p.retire(rt)
	if len(p.retired) != 0 {
		t.Fatal("retired runtime leaked")
	}
}

func TestSpawnRecoversDeferredPanic(t *testing.T) {
	done := make(chan string, 1)
	var cleaned atomic.Bool
	spawn(func(name string) {
		if !cleaned.Load() {
			done <- "cleanup skipped"
			return
		}
		done <- name
	}, "cleanup", func() {
		defer cleaned.Store(true)
		defer func() { panic("secret panic value") }()
	})
	select {
	case name := <-done:
		if name != "panic:cleanup" {
			t.Fatalf("report = %q", name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("panic not reported")
	}
}

func TestSpawnRecoversReporterPanic(t *testing.T) {
	done := make(chan struct{})
	spawn(func(string) { defer close(done); panic("reporter") }, "reporter", func() { panic("worker") })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reporter not called")
	}
}
