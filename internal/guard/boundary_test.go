package guard

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The proxy host uses only the public engine package: the core packages
// under engine/ are sealed into engine/internal later (S15).
func TestHostUsesOnlyPublicEngineAPI(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	const core = "github.com/andreeyka/llm-guard/engine/"
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if path, _ := strconv.Unquote(imp.Path.Value); strings.HasPrefix(path, core) {
				t.Errorf("%s imports the engine core package %s", name, path)
			}
		}
	}
}
