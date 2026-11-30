#!/usr/bin/env bash
# Reproducible CPA stand for the llm-guard plugin (S7).
#
# Builds the c-shared plugin, CPA from the stock snapshot and from the local
# patch branch (git archive, the source trees are never modified), and the
# fake upstream; then runs the stage-0 scenarios of 03/07/09 and checks that
# no secret reaches the upstream.
#
#   EXPECT=refuse  (default) engine is the S2 stub: every protected request
#                  must be refused and the upstream must receive nothing.
#   EXPECT=mask    real engine (S12): upstream sees markers, client sees originals.
#
# Environment (defaults in brackets):
#   STAND            [/home/user/llmguard-research/s7-stand]  build and run directory
#   CPA_STOCK_REPO   [/home/user/llmguard-research/CLIProxyAPI]  CPA_STOCK_REF   [dbe641f]
#   CPA_PATCHED_REPO [/home/user/llmguard-research/cpa-patches]  CPA_PATCHED_REF [llmguard/required-and-selected-executor]
#   CPA_PORT [18717]  UP_PORT [18700]  SCENARIOS ["stock strict-required patched required-missing management"]
#   GOCACHE / GOTMPDIR  keep them on disk; /tmp is a small tmpfs.
set -uo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
RESEARCH=/home/user/llmguard-research
STAND=${STAND:-$RESEARCH/s7-stand}
EXPECT=${EXPECT:-refuse}
CPA_STOCK_REPO=${CPA_STOCK_REPO:-$RESEARCH/CLIProxyAPI}
CPA_STOCK_REF=${CPA_STOCK_REF:-dbe641f}
CPA_PATCHED_REPO=${CPA_PATCHED_REPO:-$RESEARCH/cpa-patches}
CPA_PATCHED_REF=${CPA_PATCHED_REF:-llmguard/required-and-selected-executor}
CPA_PORT=${CPA_PORT:-18717}
UP_PORT=${UP_PORT:-18700}
SCENARIOS=${SCENARIOS:-"stock strict-required patched required-missing management"}
export GOCACHE=${GOCACHE:-$RESEARCH/gocache-s7}
export GOTMPDIR=${GOTMPDIR:-$RESEARCH/gotmp-s7}
mkdir -p "$GOCACHE" "$GOTMPDIR" "$STAND/bin" "$STAND/run"

RUN=$STAND/run
UPLOG=$RUN/upstream-log
SO=$STAND/bin/llm-guard.so
CLIENT_KEY=s7-client-key
MGMT_KEY=s7-mgmt-secret
SECRET=ghp_A1b2C3d4E5A1b2C3d4E5A1b2C3d4E5abcdef
TEXT="deploy with token $SECRET please"
FAILED=0
H=(-H "Authorization: Bearer $CLIENT_KEY" -H "x-api-key: $CLIENT_KEY" -H "x-goog-api-key: $CLIENT_KEY" -H "Content-Type: application/json" -H "anthropic-version: 2023-06-01")

log() { printf '%s\n' "$*"; }
fail() { log "  FAIL: $*"; FAILED=$((FAILED + 1)); }

build_plugin() {
	log "== build plugin"
	(cd "$HERE" && go build -buildmode=c-shared -o "$SO" .) || exit 1
	(cd "$HERE" && go build -o "$STAND/bin/fakeup" ./internal/e2e/fakeup) || exit 1
}

# build_cpa NAME REPO REF — rebuilds only when REF moved.
build_cpa() {
	local name=$1 repo=$2 ref=$3 rev src
	rev=$(git -C "$repo" rev-parse "$ref^{commit}") || { log "cannot resolve $ref in $repo"; exit 1; }
	if [ -x "$STAND/bin/cpa-$name" ] && [ "$(cat "$STAND/bin/cpa-$name.rev" 2>/dev/null)" = "$rev" ]; then
		log "== cpa-$name up to date (${rev:0:10})"
		return
	fi
	log "== build cpa-$name from $repo@${rev:0:10}"
	src=$STAND/src-$name
	rm -rf "$src" && mkdir -p "$src"
	git -C "$repo" archive "$rev" | tar -x -C "$src" || exit 1
	(cd "$src" && go build -o "$STAND/bin/cpa-$name" ./cmd/server) || exit 1
	echo "$rev" >"$STAND/bin/cpa-$name.rev"
}

# mkconfig OUT PLUGIN_YAML [REQUIRED]
mkconfig() {
	local out=$1 extra=$2 required=${3:-false}
	cat >"$out" <<EOF
config-version: 8
server:
  host: "127.0.0.1"
  port: $CPA_PORT
management:
  allow-remote: false
  secret-key: "$MGMT_KEY"
  disable-control-panel: true
access:
  api-keys:
    - "$CLIENT_KEY"
api-keys:
  openai-compatibility:
    - name: "fake"
      base-url: "http://127.0.0.1:$UP_PORT/v1"
      keys:
        - api-key: "sk-fake"
      models:
        - name: "echo-model"
          alias: "echo"
plugins:
  enabled: true
  dir: "$RUN/plugins"
  configs:
    llm-guard:
      enabled: true
      priority: 100
      required: $required
      data_dir: "$RUN/data"
$extra
oauth:
  auth-dir: "$RUN/auths"
EOF
}

stop() {
	for f in "$RUN/cpa.pid" "$RUN/fakeup.pid"; do
		[ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null
		rm -f "$f"
	done
	sleep 0.3
}

# start CPA_BIN CONFIG [install-plugin]
start() {
	stop
	rm -rf "$UPLOG" "$RUN/plugins" && mkdir -p "$UPLOG" "$RUN/plugins/linux/amd64" "$RUN/data" "$RUN/auths"
	[ "${3:-yes}" = yes ] && cp "$SO" "$RUN/plugins/linux/amd64/llm-guard.so"
	"$STAND/bin/fakeup" "127.0.0.1:$UP_PORT" "$UPLOG" >"$RUN/fakeup.log" 2>&1 &
	echo $! >"$RUN/fakeup.pid"
	(cd "$RUN" && exec "$1" -config "$2" >"$RUN/cpa.log" 2>&1) &
	echo $! >"$RUN/cpa.pid"
	for _ in $(seq 1 80); do
		curl -s "127.0.0.1:$CPA_PORT/v1/models" "${H[@]}" | grep -q '"echo"' && break
		sleep 0.25
	done
	sleep 1 # model registration settles (07)
	grep -ia "plugin registered\|invalid metadata" "$RUN/cpa.log" | sed 's/.*pluginhost: /  host: /' | cut -c1-140
}

upstream_count() { find "$UPLOG" -type f | wc -l; }
upstream_leaks() { grep -l "$SECRET" "$UPLOG"/* 2>/dev/null | wc -l; }

# case NAME PATH BODY [want_refusal_status]
case_one() {
	local name=$1 path=$2 body=$3 want=${4:-}
	local before after code resp
	before=$(upstream_count)
	resp=$(curl -sN -m 20 -w '\n%{http_code}' "127.0.0.1:$CPA_PORT$path" "${H[@]}" -d "$body")
	code=$(tail -1 <<<"$resp")
	after=$(upstream_count)
	local leaks client_secret=no marker=no
	leaks=$(upstream_leaks)
	grep -q "$SECRET" <<<"$resp" && client_secret=yes
	grep -q 'dlp:' <<<"$resp" && marker=yes
	printf '  %-22s http=%s upstream+=%s leaks=%s client_secret=%s marker=%s\n' "$name" "$code" $((after - before)) "$leaks" "$client_secret" "$marker"
	[ "$leaks" = 0 ] || fail "$name: SECRET REACHED THE UPSTREAM"
	if [ -n "$want" ]; then
		[ "$code" = "$want" ] || fail "$name: http $code, want $want"
		[ $((after - before)) = 0 ] || fail "$name: refused request reached the upstream"
		return
	fi
	case $EXPECT in
	refuse)
		[[ $code =~ ^[45] ]] || fail "$name: http $code, want a refusal"
		[ $((after - before)) = 0 ] || fail "$name: refused request reached the upstream"
		;;
	mask)
		[ "$code" = 200 ] || fail "$name: http $code"
		[ "$client_secret" = yes ] || fail "$name: client did not get the original"
		[ "$marker" = no ] || fail "$name: marker leaked to the client"
		;;
	esac
}

matrix() {
	local want=${1:-}
	case_one openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" "$want"
	case_one openai-stream /v1/chat/completions "{\"model\":\"echo\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" "$want"
	case_one claude /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" "$want"
	case_one claude-stream /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" "$want"
	case_one responses /v1/responses "{\"model\":\"echo\",\"input\":\"$TEXT\"}" "$want"
	case_one responses-stream /v1/responses "{\"model\":\"echo\",\"stream\":true,\"input\":\"$TEXT\"}" "$want"
	case_one gemini "/v1beta/models/echo:generateContent" "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"$TEXT\"}]}]}" "$want"
	case_one gemini-stream "/v1beta/models/echo:streamGenerateContent?alt=sse" "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"$TEXT\"}]}]}" "$want"
	case_one claude-count_tokens /v1/messages/count_tokens "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" "$want"
	case_one openai-frag-tail /v1/chat/completions "{\"model\":\"echo\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"FRAG tail $SECRET\"}]}" "$want"
}

# attestation WANT — host route attestation (patch (b)) as seen by the plugin.
attestation() {
	local got
	got=$(curl -s "127.0.0.1:$CPA_PORT/v0/management/llm-guard/status" -H "Authorization: Bearer $MGMT_KEY" -H "X-Management-Key: $MGMT_KEY" |
		grep -o '"host_attestation_seen":[a-z]*' | cut -d: -f2)
	log "  host attestation seen: ${got:-?}"
	[ "$got" = "$1" ] || fail "host attestation seen=$got, want $1"
}

alive() {
	if kill -0 "$(cat "$RUN/cpa.pid" 2>/dev/null)" 2>/dev/null; then log "  cpa alive"; else fail "CPA process died"; fi
}

scenario_stock() {
	log "== stock CPA, conservative scheme (EXPECT=$EXPECT)"
	mkconfig "$RUN/stock.yaml" ""
	start "$STAND/bin/cpa-stock" "$RUN/stock.yaml"
	matrix
	# Gemini countTokens is indistinguishable in model.route on stock CPA (09 G7).
	case_one gemini-countTokens "/v1beta/models/echo:countTokens" "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"$TEXT\"}]}]}" "$([ "$EXPECT" = refuse ] && echo 503 || echo 501)"
	attestation false
	alive
}

scenario_strict-required() {
	log "== stock CPA, strict: required (09 B3: honest refusal without attestation)"
	mkconfig "$RUN/strict.yaml" "      strict: required"
	start "$STAND/bin/cpa-stock" "$RUN/strict.yaml"
	local want=403
	[ "$EXPECT" = refuse ] && want=503
	case_one openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" $want
	case_one claude-stream /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" $want
	alive
}

scenario_patched() {
	log "== patched CPA, strict: auto, required: true (EXPECT=$EXPECT)"
	mkconfig "$RUN/patched.yaml" "" true
	start "$STAND/bin/cpa-patched" "$RUN/patched.yaml"
	matrix
	# With route_operation the patched host lets the plugin mask Gemini countTokens in before.
	case_one gemini-countTokens "/v1beta/models/echo:countTokens" "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"$TEXT\"}]}]}"
	attestation true
	alive
}

scenario_required-missing() {
	log "== patched CPA, required plugin missing (09 A2): host refuses with 503"
	mkconfig "$RUN/missing.yaml" "" true
	start "$STAND/bin/cpa-patched" "$RUN/missing.yaml" no
	case_one openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" 503
	case_one claude-stream /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" 503
}

scenario_management() {
	log "== management routes (03 F3: authenticated only)"
	mkconfig "$RUN/stock.yaml" ""
	start "$STAND/bin/cpa-stock" "$RUN/stock.yaml"
	local anon auth body
	anon=$(curl -s -o /dev/null -w '%{http_code}' "127.0.0.1:$CPA_PORT/v0/management/llm-guard/status")
	body=$(curl -s -w '\n%{http_code}' "127.0.0.1:$CPA_PORT/v0/management/llm-guard/status" -H "Authorization: Bearer $MGMT_KEY" -H "X-Management-Key: $MGMT_KEY")
	auth=$(tail -1 <<<"$body")
	log "  status without key: $anon, with key: $auth $(head -1 <<<"$body" | cut -c1-160)"
	[ "$anon" = 401 ] || fail "status reachable without the management key"
	[ "$auth" = 200 ] || fail "status not served with the management key"
	local health
	health=$(curl -s -o /dev/null -w '%{http_code}' "127.0.0.1:$CPA_PORT/v0/management/llm-guard/health" -H "Authorization: Bearer $MGMT_KEY" -H "X-Management-Key: $MGMT_KEY")
	log "  health: $health"
	if [ "$EXPECT" = refuse ]; then [ "$health" = 503 ] || fail "stub engine reported healthy"; else [ "$health" = 200 ] || fail "health $health"; fi
}

build_plugin
build_cpa stock "$CPA_STOCK_REPO" "$CPA_STOCK_REF"
build_cpa patched "$CPA_PATCHED_REPO" "$CPA_PATCHED_REF"
for s in $SCENARIOS; do "scenario_$s"; done
stop
if [ "$FAILED" -eq 0 ]; then log "== e2e: all checks passed (EXPECT=$EXPECT)"; else log "== e2e: $FAILED check(s) FAILED"; exit 1; fi
