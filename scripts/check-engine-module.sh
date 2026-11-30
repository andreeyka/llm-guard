#!/usr/bin/env bash
# Проверки чистоты модуля engine перед выпуском:
#
#   1. CGO_ENABLED=0 go build ./... в engine;
#   2. в go list -deps нет mitmproxy, SQLite, CPA и других модулей репозитория;
#   3. внешний модуль собирается без replace и без go.work: engine берётся как
#      версия из файлового GOPROXY (git archive закоммиченного HEAD:engine),
#      а его зависимости — из локального кеша модулей. Потребитель использует
#      только engine и engine/rules; импорт engine/internal/... обязан
#      провалиться.
#
#   scripts/check-engine-module.sh [ревизия]   (по умолчанию HEAD)
#
# Сеть не нужна. Кеш модулей проверки отдельный и удаляется в конце, так что
# временная версия v0.0.0-check не попадает в общий GOMODCACHE.
set -euo pipefail

rev=${1:-HEAD}
fail() {
	echo "check-engine-module: $*" >&2
	exit 1
}

root=$(git rev-parse --show-toplevel)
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
	"fmt"
	"os"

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
	fmt.Printf("masked with %d rules, revision %.12s\n", len(set.Catalog.Rules), p.Revision())
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
GO
cat >"$consumer/internalimport/x.go" <<'GO'
package internalimport

import _ "github.com/andreeyka/llm-guard/engine/internal/domain"
GO

export GOWORK=off GOFLAGS=-mod=mod GOSUMDB=off GOMODCACHE=$work/modcache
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
