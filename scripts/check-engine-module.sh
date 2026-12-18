#!/usr/bin/env bash
# Pre-release cleanliness checks for the engine module:
#
#   1. CGO_ENABLED=0 go build ./... in engine;
#   2. go list -deps has no mitmproxy, SQLite, CPA, or other repository modules;
#   3. an external module builds without replace and without go.work: engine is
#      taken as a version from a file-based GOPROXY (git archive of the committed
#      HEAD:engine), and its dependencies from the local module cache. The
#      consumer uses only engine and engine/rules: it masks a request and
#      declares rules in Go with every typed value of the model (flags,
#      boundaries, specificity, checks, examples, structures, layouts). An
#      import of engine/internal/... must fail.
#
#   scripts/check-engine-module.sh [revision]   (default: HEAD)
#
# No network access is needed. The check uses a separate module cache that is
# removed at the end, so the temporary version v0.0.0-check never reaches the
# shared GOMODCACHE.
set -euo pipefail

rev=${1:-HEAD}
fail() {
	echo "check-engine-module: $*" >&2
	exit 1
}

[[ $rev != -* ]] || fail "invalid git revision: $rev"
root=$(git rev-parse --show-toplevel)
rev=$(git -C "$root" rev-parse --verify --end-of-options "$rev^{commit}") || fail "unknown git revision"
module=github.com/andreeyka/llm-guard/engine
version=v0.0.0-check
cache=$(go env GOMODCACHE)
work=$(mktemp -d "${GOTMPDIR:-${TMPDIR:-/tmp}}/check-engine.XXXXXX")
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT

echo "== CGO_ENABLED=0 go build ./... (engine)"
(cd "$root/engine" && GOWORK=off CGO_ENABLED=0 go build ./...) || fail "engine does not build without cgo"

echo "== go list -deps (engine)"
deps=$(cd "$root/engine" && GOWORK=off go list -deps ./...)
if bad=$(grep -E 'mitmproxy|sqlite|router-for-me|CLIProxyAPI|^llm-guard/|llm-guard/(console|plugins)' <<<"$deps"); then
	fail "forbidden dependencies: $bad"
fi
echo "$(wc -l <<<"$deps") packages, none forbidden; third-party: $(grep -E '^[a-z0-9.-]+\.[a-z]+/' <<<"$deps" | grep -v "^$module" | cut -d/ -f1-3 | sort -u | tr '\n' ' ')"

echo "== external module without replace ($module@$version from $rev)"
proxy=$work/proxy/$module/@v
mkdir -p "$proxy"
git -C "$root" archive --format=zip --prefix="$module@$version/" -o "$proxy/$version.zip" "$rev:engine"
git -C "$root" show "$rev:engine/go.mod" >"$proxy/$version.mod"
printf '{"Version":"%s","Time":"2026-01-01T00:00:00Z"}\n' "$version" >"$proxy/$version.info"
echo "$version" >"$proxy/list"

consumer=$work/consumer
mkdir -p "$consumer/internalimport"
cat >"$consumer/go.mod" <<MOD
module example.com/enginecheck

go 1.26.0

require $module $version
MOD
cat >"$consumer/main.go" <<'GO'
// Command enginecheck masks one request through the public API only.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

type keys struct{}

func (keys) Current(context.Context, engine.Scope) (engine.KeyMaterial, error) {
	return engine.KeyMaterial{ID: "check", Bytes: make([]byte, 32)}, nil
}

func main() {
	ctx := context.Background()
	set, err := rules.Compile(rules.Input{})
	if err != nil {
		fail(err)
	}
	p, err := engine.Compile(ctx, engine.PolicySpec{Budget: engine.DefaultBudget()})
	if err != nil {
		fail(err)
	}
	e, err := engine.New(p, engine.Options{}, engine.Dependencies{Keys: keys{}})
	if err != nil {
		fail(err)
	}
	defer e.Close(ctx)
	secret := "ghp_" + "Zx9QmW4tLr8vKp2NcY7bHd5sGf3jTq6aEu1o"
	body := []byte(`{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"token ` + secret + `"}]}`)
	begin := e.Begin(ctx, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.Claude, Operation: engine.Generate, EndpointID: "anthropic-messages"})
	if begin.Fault != nil {
		fail(begin.Fault)
	}
	r := begin.Exchange.Mask(ctx, engine.Document{Format: engine.Claude, Operation: engine.Generate, Body: body})
	begin.Exchange.Finish(ctx, engine.Delivery{Outcome: engine.DeliveryRejected})
	if r.Action != engine.ForwardProtected || bytes.Contains(r.Body, []byte(secret)) {
		fail(fmt.Errorf("not masked: %v %v", r.Action, r.Fault))
	}
	declared := declare()
	fmt.Printf("masked with %d rules, revision %.12s; declared %d typed rules in Go\n", len(set.Catalog.Rules), p.Revision(), declared)
}

// declare builds rules with every typed value of the public model in Go,
// writes them as a layer and compiles it on both sides: rules.Compile for
// control and engine.Compile for data.
func declare() int {
	minimum := 3
	doc := rules.Document{Version: rules.Version, Datasets: map[string]*rules.Dataset{
		"check_towns": {Arity: 2, Templates: map[string][]string{"a": {"a", "y"}}, Entries: []rules.DatasetEntry{
			{Stem: "Lun", Template: "a"}, {Forms: []string{"Nova Vila", "Novoy Vily"}}}},
		"check_aliases": {Arity: 2, Templates: map[string][]string{"a": {"a", "y"}}, Entries: []rules.DatasetEntry{
			{Template: "a", Stems: []string{"Mir", "Sel"}}}, CaseVariants: true},
	}, Rules: []rules.Rule{{
		ID: "check_ticket", Title: "Ticket", Tags: []string{"check"}, Category: rules.CategoryPII, Action: rules.Enforce,
		Scope:   rules.Scope{Paths: []string{"/messages/*/content"}},
		Pattern: `TCK-[0-9]{6}`, Flags: []rules.RegexFlag{rules.RegexFlagIgnoreCase, rules.RegexFlagMultiline},
		Boundary: rules.BoundaryWord, Specificity: rules.SpecificityExplicitContext,
		Layout: rules.Layout{Value: rules.CaptureMatch, Parts: []rules.LayoutPart{
			{Hide: &rules.Hide{Capture: rules.CaptureValue, Type: rules.EntityType("asset_id")}},
		}},
		Keywords:  []rules.Keyword{{Value: "ticket", Boundary: rules.KeywordBoth}},
		MinLength: minimum,
		Checks:    []rules.Check{{ID: rules.CheckID("mixed_chars")}},
		Examples:  &rules.Examples{Match: []string{"ticket TCK-123456"}, Skip: []string{"ticket TCK-12"}},
		Mask:      &rules.MaskSpec{Mode: rules.MaskRedact},
	}, {
		ID: "check_town", Category: rules.CategoryPII, Action: rules.Enforce, Lexicon: "check_towns",
		Boundary: rules.BoundaryIdentifier, NotPrecededBy: `name=`,
		Layout: rules.Layout{Value: rules.CaptureMatch, Parts: []rules.LayoutPart{
			{Hide: &rules.Hide{Capture: rules.CaptureValue, Type: rules.EntityType("city")}},
		}},
		Mask:     &rules.MaskSpec{Mode: rules.MaskAlias, AliasSource: rules.AliasSource{Pool: "check_aliases"}},
		Examples: &rules.Examples{Match: []string{"from Luny"}, Skip: []string{"name=Luna"}},
	}, {
		ID: "check_point", Category: rules.CategoryPII, Action: rules.Observe,
		Field:   &rules.FieldSelector{Structure: rules.GeoPoint},
		Pattern: `.+`,
		Layout: rules.Layout{Value: rules.CaptureMatch, Parts: []rules.LayoutPart{
			{Hide: &rules.Hide{Capture: rules.CaptureValue, Type: rules.EntityType("coordinates")}},
		}},
		Mask: &rules.MaskSpec{Mode: rules.MaskAlias, Types: map[rules.EntityType]rules.AliasSource{
			"coordinates": {Generator: rules.GeneratorCoordinates}}},
	}, {
		ID: "check_assignment", Category: rules.CategorySecrets, Action: rules.Disabled,
		Pattern: `key=([0-9a-f]{32,64})`, Boundary: rules.BoundaryNone,
		Checks: []rules.Check{{ID: rules.CheckAssignmentValue, AssignmentValue: &rules.AssignmentValue{MinWidth: 32, MaxWidth: 64}}},
		Layout: rules.Layout{Value: rules.Capture("$1"), Parts: []rules.LayoutPart{
			{Literal: ptr(rules.Literal("key="))},
			{Hide: &rules.Hide{Capture: rules.CaptureValue, Type: rules.EntityType("secret")}},
		}},
	}}}
	data, err := yaml.Marshal(doc)
	if err != nil {
		fail(err)
	}
	if !slices.Contains(rules.Generators(), rules.GeneratorCoordinates) || rules.MaskModes()[0] != rules.MaskToken {
		fail(errors.New("mask registries"))
	}
	for _, r := range doc.Rules {
		if err := r.Validate(); err != nil {
			fail(fmt.Errorf("%s: %w", r.ID, err))
		}
	}
	if _, err := rules.Compile(rules.Input{Layers: []rules.LayerFile{{Name: "declared.yaml", Data: data}}}); err != nil {
		fail(fmt.Errorf("declared rules: %w\n%s", err, data))
	}
	if _, err := engine.Compile(context.Background(), engine.PolicySpec{Budget: engine.DefaultBudget(),
		Layers: []engine.Layer{{Name: "declared.yaml", YAML: data}}}); err != nil {
		fail(fmt.Errorf("declared rules, policy: %w", err))
	}
	var e *rules.ConfigError
	_, err = rules.Compile(rules.Input{Layers: []rules.LayerFile{{Name: "bad.yaml", Data: []byte("version: 4\nrules:\n  - {id: x, category: PII, action: enforce, pattern: '([', layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}}\n")}}})
	if !errors.As(err, &e) || e.Kind != rules.ConfigErrorInvalidRegex {
		fail(fmt.Errorf("invalid rule: %v", err))
	}
	return len(doc.Rules)
}

func ptr[T any](v T) *T { return &v }

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
GO
cat >"$consumer/internalimport/x.go" <<'GO'
package internalimport

import _ "github.com/andreeyka/llm-guard/engine/internal/domain"
GO

export GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=mod" GOSUMDB=off GOMODCACHE=$work/modcache
export GOPROXY="file://$work/proxy,file://$cache/cache/download"
(cd "$consumer" && go mod tidy -e >/dev/null 2>&1 || true)
(cd "$consumer" && CGO_ENABLED=0 go build -o "$work/enginecheck" .) || fail "the external module does not build"
"$work/enginecheck" || fail "the external module did not mask"
if out=$(cd "$consumer" && go build ./internalimport 2>&1); then
	fail "an external module imported engine/internal"
fi
grep -q 'use of internal package' <<<"$out" || fail "unexpected error for engine/internal: $out"
echo "engine/internal is closed: $(grep -m1 'use of internal package' <<<"$out")"
echo "ok"
