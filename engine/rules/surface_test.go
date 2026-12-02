package rules_test

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/rules"
)

var updateSurface = flag.Bool("update-surface", false, "rewrite testdata/api.txt from the current surface")

// The public surface of engine/rules: every exported name of the package,
// with a value or a type that carries it. A name missing here, or listed
// here and gone from the package, fails TestPublicSurface.
var surface = map[string]any{
	// Types (aliases and the package's own).
	"RuleID": rules.RuleID(""), "RuleAction": rules.RuleAction(""), "Category": rules.Category(""), "EntityType": rules.EntityType(""),
	"Document": rules.Document{}, "Catalog": rules.Catalog{}, "Rule": rules.Rule{}, "Exception": rules.Exception{}, "Source": rules.Source{},
	"Scope": rules.Scope{}, "FieldSelector": rules.FieldSelector{}, "Structure": rules.Structure(""), "RegexFlag": rules.RegexFlag(""),
	"Boundary": rules.Boundary(""), "Specificity": rules.Specificity(""), "Keyword": rules.Keyword{}, "KeywordBoundary": rules.KeywordBoundary(""),
	"Check": rules.Check{}, "CheckID": rules.CheckID(""), "AssignmentValue": rules.AssignmentValue{}, "Examples": rules.Examples{},
	"Layout": rules.Layout{}, "LayoutPart": rules.LayoutPart{}, "FieldPolicy": rules.FieldPolicy{}, "KeepCapture": rules.KeepCapture{},
	"Hide": rules.Hide{}, "Literal": rules.Literal(""), "Capture": rules.Capture(""), "LayerFile": rules.LayerFile{},
	"ConfigError": rules.ConfigError{}, "ConfigErrorKind": rules.ConfigErrorKind(""), "LayerError": rules.LayerError{},
	"Input": rules.Input{}, "Set": rules.Set{}, "PriorityTier": rules.PriorityTier(""), "MergePolicy": rules.MergePolicy(""),
	"MaskSpec": rules.MaskSpec{}, "MaskMode": rules.MaskMode(""), "AliasSource": rules.AliasSource{}, "GeneratorID": rules.GeneratorID(""),
	"Dataset": rules.Dataset{}, "DatasetEntry": rules.DatasetEntry{}, "DatasetTable": rules.DatasetTable{}, "Lexeme": rules.Lexeme{},
	"GroupOverride": rules.GroupOverride{},

	// Constants.
	"Disabled": constant{rules.Disabled}, "Enforce": constant{rules.Enforce}, "Observe": constant{rules.Observe},
	"CategoryPII": constant{rules.CategoryPII}, "CategorySecrets": constant{rules.CategorySecrets},
	"Version": constant{rules.Version}, "ConsoleFile": constant{rules.ConsoleFile},
	"TierInferred": constant{rules.TierInferred}, "TierStructured": constant{rules.TierStructured}, "TierVendor": constant{rules.TierVendor},
	"TierContextual": constant{rules.TierContextual}, "TierGeneric": constant{rules.TierGeneric},
	"MergeDefault": constant{rules.MergeDefault}, "MergeAuto": constant{rules.MergeAuto}, "MergeNone": constant{rules.MergeNone},
	"MinPriority": constant{rules.MinPriority}, "MaxPriority": constant{rules.MaxPriority},
	"ConfigErrorUnknownWordlist": constant{rules.ConfigErrorUnknownWordlist},
	"CaptureMatch":               constant{rules.CaptureMatch}, "CaptureValue": constant{rules.CaptureValue},
	"RegexFlagIgnoreCase": constant{rules.RegexFlagIgnoreCase}, "RegexFlagMultiline": constant{rules.RegexFlagMultiline},
	"BoundaryNone": constant{rules.BoundaryNone}, "BoundaryWord": constant{rules.BoundaryWord}, "BoundaryDigits": constant{rules.BoundaryDigits},
	"BoundaryAlnum": constant{rules.BoundaryAlnum}, "BoundaryPhone": constant{rules.BoundaryPhone}, "BoundaryAddress": constant{rules.BoundaryAddress},
	"BoundaryIP": constant{rules.BoundaryIP}, "BoundaryIdentifier": constant{rules.BoundaryIdentifier}, "BoundaryDNS": constant{rules.BoundaryDNS},
	"BoundaryCoordinate": constant{rules.BoundaryCoordinate}, "BoundaryUserHost": constant{rules.BoundaryUserHost}, "BoundaryAuthority": constant{rules.BoundaryAuthority},
	"SpecificityDefault": constant{rules.SpecificityDefault}, "SpecificityExplicitContext": constant{rules.SpecificityExplicitContext},
	"KeywordBoth": constant{rules.KeywordBoth}, "KeywordLeading": constant{rules.KeywordLeading}, "KeywordTrailing": constant{rules.KeywordTrailing}, "KeywordNone": constant{rules.KeywordNone},
	"GeoPoint": constant{rules.GeoPoint}, "GeoBox": constant{rules.GeoBox}, "CheckAssignmentValue": constant{rules.CheckAssignmentValue},
	"ConfigErrorInvalidYAML": constant{rules.ConfigErrorInvalidYAML}, "ConfigErrorInvalidVersion": constant{rules.ConfigErrorInvalidVersion},
	"ConfigErrorInvalidRule": constant{rules.ConfigErrorInvalidRule}, "ConfigErrorInvalidScope": constant{rules.ConfigErrorInvalidScope},
	"ConfigErrorInvalidRegex": constant{rules.ConfigErrorInvalidRegex}, "ConfigErrorUnknownFlag": constant{rules.ConfigErrorUnknownFlag},
	"ConfigErrorUnknownValidator": constant{rules.ConfigErrorUnknownValidator}, "ConfigErrorInvalidGroup": constant{rules.ConfigErrorInvalidGroup},
	"ConfigErrorInvalidLayout": constant{rules.ConfigErrorInvalidLayout}, "ConfigErrorDuplicateRule": constant{rules.ConfigErrorDuplicateRule},
	"ConfigErrorMissingRule": constant{rules.ConfigErrorMissingRule}, "ConfigErrorExample": constant{rules.ConfigErrorExample},
	"ConfigErrorInvalidDataset": constant{rules.ConfigErrorInvalidDataset}, "ConfigErrorUnknownDataset": constant{rules.ConfigErrorUnknownDataset},
	"ConfigErrorInvalidMask": constant{rules.ConfigErrorInvalidMask},
	"MaskToken":              constant{rules.MaskToken}, "MaskAlias": constant{rules.MaskAlias}, "MaskRedact": constant{rules.MaskRedact},
	"GeneratorUsername": constant{rules.GeneratorUsername}, "GeneratorDomain": constant{rules.GeneratorDomain}, "GeneratorEmail": constant{rules.GeneratorEmail},
	"GeneratorIPv4": constant{rules.GeneratorIPv4}, "GeneratorIPv6": constant{rules.GeneratorIPv6}, "GeneratorURI": constant{rules.GeneratorURI},
	"GeneratorPhone": constant{rules.GeneratorPhone}, "GeneratorTimezone": constant{rules.GeneratorTimezone},
	"GeneratorCoordinates": constant{rules.GeneratorCoordinates}, "GeneratorBBox": constant{rules.GeneratorBBox},

	// Variables and functions. The generic DecodeStrictDocument is
	// instantiated with a local type, rendered as T.
	"FS": variable{&rules.FS}, "Load": rules.Load, "LoadLayers": rules.LoadLayers, "ReadLayers": rules.ReadLayers,
	"DecodeRule": rules.DecodeRule, "DecodeException": rules.DecodeException, "DecodeStrictDocument": rules.DecodeStrictDocument[T],
	"Diff": rules.Diff, "RuleVersion": rules.RuleVersion, "PreserveMultilineText": rules.PreserveMultilineText,
	"Validate": rules.Validate, "Compile": rules.Compile, "ExpandWordlists": rules.ExpandWordlists,
	"MaskModes": rules.MaskModes, "Generators": rules.Generators,
}

type (
	constant struct{ v any }
	variable struct{ p any }
	// T stands for the type parameter of DecodeStrictDocument.
	T struct{}
)

const enginePath = "github.com/andreeyka/llm-guard/engine"

// TestPublicSurface pins the whole API of engine/rules: names, signatures,
// struct fields with their tags, and the method sets of every type the
// model reaches, including types of engine/internal reached through an alias.
// Adding an exported method to internal/catalog therefore fails here until
// testdata/api.txt and docs/engine/contract.md accept it:
//
//	go test ./rules -run TestPublicSurface -update-surface
func TestPublicSurface(t *testing.T) {
	declared := exportedNames(t)
	var missing, gone []string
	for _, n := range declared {
		if _, ok := surface[n]; !ok {
			missing = append(missing, n)
		}
	}
	for n := range surface {
		if !slices.Contains(declared, n) {
			gone = append(gone, n)
		}
	}
	if len(missing)+len(gone) > 0 {
		slices.Sort(gone)
		t.Fatalf("surface list out of date: not listed %v, no longer declared %v", missing, gone)
	}

	s := newSnapshot()
	got := s.render()
	if len(s.unnamed) > 0 {
		t.Errorf("types of the public model without a public name in engine/rules: %v", s.unnamed)
	}
	golden := filepath.Join("testdata", "api.txt")
	if *updateSurface {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("the public surface of engine/rules changed; review the diff, update docs/engine/contract.md and run with -update-surface\n%s", lineDiff(string(want), got))
	}
}

// exportedNames lists the exported top-level declarations of the package sources.
func exportedNames(t *testing.T) []string {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.IsExported() {
					names = append(names, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						if spec.Name.IsExported() {
							names = append(names, spec.Name.Name)
						}
					case *ast.ValueSpec:
						for _, n := range spec.Names {
							if n.IsExported() {
								names = append(names, n.Name)
							}
						}
					}
				}
			}
		}
	}
	slices.Sort(names)
	return names
}

type snapshot struct {
	public  map[reflect.Type]string
	seen    map[reflect.Type]bool
	queue   []reflect.Type
	unnamed []string
}

func newSnapshot() *snapshot {
	s := &snapshot{public: map[reflect.Type]string{reflect.TypeFor[T](): "T"}, seen: map[reflect.Type]bool{}}
	for name, v := range surface {
		switch v.(type) {
		case constant, variable:
		default:
			if rt := reflect.TypeOf(v); rt.Kind() != reflect.Func {
				s.public[rt] = name
			}
		}
	}
	return s
}

func (s *snapshot) render() string {
	var lines []string
	names := make([]string, 0, len(surface))
	for n := range surface {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		switch v := surface[name].(type) {
		case constant:
			lines = append(lines, fmt.Sprintf("const %s %s = %#v", name, s.typeName(reflect.TypeOf(v.v)), v.v))
		case variable:
			lines = append(lines, fmt.Sprintf("var %s %s", name, s.typeName(reflect.TypeOf(v.p).Elem())))
		default:
			rt := reflect.TypeOf(v)
			if rt.Kind() == reflect.Func {
				lines = append(lines, "func "+name+strings.TrimPrefix(s.typeName(rt), "func"))
			}
		}
	}
	for rt := range s.public {
		s.enqueue(rt)
	}
	for len(s.queue) > 0 {
		rt := s.queue[0]
		s.queue = s.queue[1:]
		lines = append(lines, s.describe(rt)...)
	}
	slices.Sort(lines)
	slices.Sort(s.unnamed)
	return strings.Join(lines, "\n") + "\n"
}

func (s *snapshot) enqueue(rt reflect.Type) {
	if rt.Name() == "" || !strings.HasPrefix(rt.PkgPath(), enginePath) && rt != reflect.TypeFor[T]() || s.seen[rt] {
		return
	}
	s.seen[rt] = true
	if rt == reflect.TypeFor[T]() {
		return
	}
	if _, ok := s.public[rt]; !ok {
		s.unnamed = append(s.unnamed, rt.PkgPath()+"."+rt.Name())
	}
	s.queue = append(s.queue, rt)
}

// describe renders the fields and methods of one named type of the engine.
func (s *snapshot) describe(rt reflect.Type) []string {
	name := s.typeName(rt)
	lines := []string{fmt.Sprintf("type %s %s", name, s.underlying(rt))}
	if rt.Kind() == reflect.Struct {
		for i := range rt.NumField() {
			f := rt.Field(i)
			if !f.IsExported() {
				lines = append(lines, fmt.Sprintf("type %s has unexported fields", name))
				continue
			}
			line := fmt.Sprintf("field %s.%s %s", name, f.Name, s.typeName(f.Type))
			if f.Tag != "" {
				line += fmt.Sprintf(" `%s`", f.Tag)
			}
			lines = append(lines, line)
		}
	}
	value := map[string]bool{}
	for i := range rt.NumMethod() {
		m := rt.Method(i)
		value[m.Name] = true
		lines = append(lines, fmt.Sprintf("method (%s) %s%s", name, m.Name, s.signature(m.Type)))
	}
	pt := reflect.PointerTo(rt)
	for i := range pt.NumMethod() {
		if m := pt.Method(i); !value[m.Name] {
			lines = append(lines, fmt.Sprintf("method (*%s) %s%s", name, m.Name, s.signature(m.Type)))
		}
	}
	return lines
}

func (s *snapshot) underlying(rt reflect.Type) string {
	if rt.Kind() == reflect.Struct {
		return "struct"
	}
	return rt.Kind().String()
}

// signature renders a method type without its receiver.
func (s *snapshot) signature(ft reflect.Type) string {
	var in, out []string
	for i := 1; i < ft.NumIn(); i++ {
		in = append(in, s.param(ft, i))
	}
	for i := range ft.NumOut() {
		out = append(out, s.typeName(ft.Out(i)))
	}
	return "(" + strings.Join(in, ", ") + ")" + results(out)
}

func (s *snapshot) param(ft reflect.Type, i int) string {
	if ft.IsVariadic() && i == ft.NumIn()-1 {
		return "..." + s.typeName(ft.In(i).Elem())
	}
	return s.typeName(ft.In(i))
}

func results(out []string) string {
	switch len(out) {
	case 0:
		return ""
	case 1:
		return " " + out[0]
	}
	return " (" + strings.Join(out, ", ") + ")"
}

// typeName names a type with the public names of engine types and queues
// every engine type it reaches.
func (s *snapshot) typeName(rt reflect.Type) string {
	if rt.Name() != "" {
		s.enqueue(rt)
		if n, ok := s.public[rt]; ok {
			return n
		}
		if rt.PkgPath() == "" {
			return rt.Name()
		}
		return rt.String()
	}
	switch rt.Kind() {
	case reflect.Pointer:
		return "*" + s.typeName(rt.Elem())
	case reflect.Slice:
		return "[]" + s.typeName(rt.Elem())
	case reflect.Map:
		return "map[" + s.typeName(rt.Key()) + "]" + s.typeName(rt.Elem())
	case reflect.Func:
		var in, out []string
		for i := range rt.NumIn() {
			in = append(in, s.param(rt, i))
		}
		for i := range rt.NumOut() {
			out = append(out, s.typeName(rt.Out(i)))
		}
		return "func(" + strings.Join(in, ", ") + ")" + results(out)
	case reflect.Interface:
		if rt.NumMethod() == 0 {
			return "any"
		}
	}
	return rt.String()
}

func lineDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	var b strings.Builder
	for _, l := range w {
		if !slices.Contains(g, l) {
			b.WriteString("- " + l + "\n")
		}
	}
	for _, l := range g {
		if !slices.Contains(w, l) {
			b.WriteString("+ " + l + "\n")
		}
	}
	return b.String()
}
