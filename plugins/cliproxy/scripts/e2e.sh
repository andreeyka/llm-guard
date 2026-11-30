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
#   EXPECT=mask    real engine (S12): upstream sees markers; the client text,
#                  assembled per protocol, equals the sent text; count_tokens
#                  returns numbers of a masked request; a stream cut inside a
#                  marker delivers exactly the retained upstream bytes.
#   e2e.sh selftest  checks the validators on recorded protocol shapes only.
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

upstream_count() { find "$UPLOG" -name 'upstream-*.json' | wc -l; }
upstream_leaks() { grep -l "$SECRET" "$UPLOG"/upstream-*.json 2>/dev/null | wc -l; }

# assemble PROTO — client-visible text of a response on stdin: buffered JSON
# or SSE/bare-JSON stream events, deltas concatenated in order (review V7:
# a secret split across events is only visible after assembly).
assemble() {
	local f
	case $1 in
	openai) f='.choices[0].message.content // .choices[0].delta.content // empty' ;;
	claude) f='if .type == "content_block_delta" then .delta.text // empty elif .content then ([.content[]? | .text // empty] | join("")) else empty end' ;;
	responses) f='if .type == "response.output_text.delta" then .delta elif .output then ([.output[]?.content[]? | select(.type == "output_text") | .text] | join("")) else empty end' ;;
	gemini) f='[.candidates[0].content.parts[]? | .text // empty] | join("")' ;;
	esac
	sed -e 's/^data: //' | grep -E '^[[:space:]]*[{[]' | jq -rj "$f" 2>/dev/null
}

# restore_markers — expected client text for upstream text: complete markers
# become the original, an incomplete trailing marker stays as sent.
restore_markers() { sed -E "s/\[dlp:[^] ]*\]/$SECRET/g"; }

counter() {
	curl -s "127.0.0.1:$CPA_PORT/v0/management/llm-guard/status" -H "Authorization: Bearer $MGMT_KEY" -H "X-Management-Key: $MGMT_KEY" |
		jq -r ".counters[\"$1\"] // 0" 2>/dev/null
}

# case_one NAME KIND PATH BODY [want_status]
#   KIND: gen:<proto> | count | cut:<proto>
#   With want_status the case is a refusal check in both EXPECT modes.
case_one() {
	local name=$1 kind=$2 path=$3 body=$4 want=${5:-}
	local before after code resp masked_before
	before=$(upstream_count)
	masked_before=$(counter masked_before)
	resp=$(curl -sN -m 20 -w '\n%{http_code}' "127.0.0.1:$CPA_PORT$path" "${H[@]}" -d "$body")
	code=$(tail -1 <<<"$resp")
	resp=$(sed '$d' <<<"$resp")
	after=$(upstream_count)
	local leaks marker=no
	leaks=$(upstream_leaks)
	grep -q 'dlp:' <<<"$resp" && marker=yes
	printf '  %-22s http=%s upstream+=%s leaks=%s marker=%s\n' "$name" "$code" $((after - before)) "$leaks" "$marker"
	[ "$leaks" = 0 ] || fail "$name: SECRET REACHED THE UPSTREAM"
	if [ -n "$want" ]; then
		[ "$code" = "$want" ] || fail "$name: http $code, want $want"
		[ $((after - before)) = 0 ] || fail "$name: refused request reached the upstream"
		return
	fi
	if [ "$EXPECT" = refuse ]; then
		[[ $code =~ ^[45] ]] || fail "$name: http $code, want a refusal"
		[ $((after - before)) = 0 ] || fail "$name: refused request reached the upstream"
		return
	fi
	[ "$code" = 200 ] || { fail "$name: http $code"; return; }
	case $kind in
	gen:*)
		local got
		got=$(assemble "${kind#gen:}" <<<"$resp")
		[ $((after - before)) -ge 1 ] || fail "$name: generation did not reach the upstream"
		[ "$got" = "$(text_of "$body")" ] || fail "$name: client text [$got] != sent text"
		;;
	count)
		# Token counts are numbers, never restored text; the request must
		# have been masked before the host counted it (review V7).
		jq -e '[.input_tokens, .totalTokens, .total_tokens] | map(select(type == "number")) | length > 0' <<<"$resp" >/dev/null ||
			fail "$name: no token count in [$resp]"
		[ "$(counter masked_before)" -gt "${masked_before:-0}" ] || fail "$name: count request was not masked"
		[ "$marker" = no ] || fail "$name: marker in count response"
		;;
	cut:*)
		local got sent want_text
		sent=$(cat "$(ls -t "$UPLOG"/sent-*.txt | head -1)")
		want_text=$(restore_markers <<<"$sent")
		got=$(assemble "${kind#cut:}" <<<"$resp")
		[ "$got" = "$want_text" ] || fail "$name: client tail [$got] != expected [$want_text]"
		;;
	esac
}

# text_of BODY — the user text of a request body of any protocol.
text_of() { jq -r '.messages[-1].content // .input // .contents[-1].parts[0].text' <<<"$1"; }

matrix() {
	local want=${1:-}
	case_one openai gen:openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" "$want"
	case_one openai-stream gen:openai /v1/chat/completions "{\"model\":\"echo\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" "$want"
	case_one claude gen:claude /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" "$want"
	case_one claude-stream gen:claude /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" "$want"
	case_one responses gen:responses /v1/responses "{\"model\":\"echo\",\"input\":\"$TEXT\"}" "$want"
	case_one responses-stream gen:responses /v1/responses "{\"model\":\"echo\",\"stream\":true,\"input\":\"$TEXT\"}" "$want"
	case_one gemini gen:gemini "/v1beta/models/echo:generateContent" "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"$TEXT\"}]}]}" "$want"
	case_one gemini-stream gen:gemini "/v1beta/models/echo:streamGenerateContent?alt=sse" "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"$TEXT\"}]}]}" "$want"
	case_one claude-count_tokens count /v1/messages/count_tokens "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" "$want"
	# Fragmented 7-byte writes, no final event: full text must arrive.
	case_one openai-frag gen:openai /v1/chat/completions "{\"model\":\"echo\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"FRAG $TEXT\"}]}" "$want"
	# Upstream ends inside a marker: exact retained bytes, no original (03 F2).
	case_one openai-cut-marker cut:openai /v1/chat/completions "{\"model\":\"echo\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"CUT:4 pre $SECRET mid $SECRET\"}]}" "$want"
	case_one claude-cut-marker cut:claude /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"CUT:4 pre $SECRET mid $SECRET\"}]}" "$want"
}

# selftest — validates the assemblers on recorded protocol shapes, no CPA.
selftest() {
	log "== validator selftest"
	local t='to'"ken $SECRET ok"
	check() { [ "$2" = "$3" ] && log "  ok   $1" || fail "selftest $1: [$2] != [$3]"; }
	check openai "$(printf '{"choices":[{"message":{"content":"%s"}}]}' "$t" | assemble openai)" "$t"
	check openai-stream "$(printf 'data: {"choices":[{"delta":{"content":"to"}}]}\n\ndata: {"choices":[{"delta":{"content":"ken ghp_A1b2C3d4E5A1b2C3d4E5"}}]}\n\ndata: {"choices":[{"delta":{"content":"A1b2C3d4E5abcdef ok"}}]}\n\ndata: [DONE]\n\n' | assemble openai)" "$t"
	check claude "$(printf '{"content":[{"type":"text","text":"%s"}]}' "$t" | assemble claude)" "$t"
	check claude-stream "$(printf 'event: message_start\ndata: {"type":"message_start","message":{}}\n\nevent: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"token ghp_A1b2"}}\n\nevent: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"C3d4E5A1b2C3d4E5A1b2C3d4E5abcdef ok"}}\n\n' | assemble claude)" "$t"
	check responses "$(printf '{"output":[{"type":"message","content":[{"type":"output_text","text":"%s"}]}]}' "$t" | assemble responses)" "$t"
	check responses-stream "$(printf 'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"token ghp_A1b2C3d4E5A1b2C3d4E5A1b2C3d4E5abcdef"}\n\nevent: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":" ok"}\n\n' | assemble responses)" "$t"
	check gemini "$(printf '{"candidates":[{"content":{"parts":[{"text":"%s"}]}}]}' "$t" | assemble gemini)" "$t"
	check gemini-stream "$(printf 'data: {"candidates":[{"content":{"parts":[{"text":"token ghp_A1b2C3d4E5A1b2C3d4E5A1b2C3d4E5abcdef"}]}}]}\n\ndata: {"candidates":[{"content":{"parts":[{"text":" ok"}]}}]}\n\n' | assemble gemini)" "$t"
	check restore-complete "$(restore_markers <<<'pre [dlp:secret:AB12] mid [dlp:se')" "pre $SECRET mid [dlp:se"
	check text_of "$(text_of '{"contents":[{"parts":[{"text":"x y"}]}]}')" "x y"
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
	case_one gemini-countTokens count "/v1beta/models/echo:countTokens" "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"$TEXT\"}]}]}" "$([ "$EXPECT" = refuse ] && echo 503 || echo 501)"
	attestation false
	alive
}

scenario_strict-required() {
	log "== stock CPA, strict: required (09 B3: honest refusal without attestation)"
	mkconfig "$RUN/strict.yaml" "      strict: required"
	start "$STAND/bin/cpa-stock" "$RUN/strict.yaml"
	local want=403
	[ "$EXPECT" = refuse ] && want=503
	case_one openai gen:openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" $want
	case_one claude-stream gen:claude /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" $want
	alive
}

scenario_patched() {
	log "== patched CPA, strict: auto, required: true (EXPECT=$EXPECT)"
	mkconfig "$RUN/patched.yaml" "" true
	start "$STAND/bin/cpa-patched" "$RUN/patched.yaml"
	matrix
	# With route_operation the patched host lets the plugin mask Gemini countTokens in before.
	case_one gemini-countTokens count "/v1beta/models/echo:countTokens" "{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"$TEXT\"}]}]}"
	attestation true
	alive
}

scenario_required-missing() {
	log "== patched CPA, required plugin missing (09 A2): host refuses with 503"
	mkconfig "$RUN/missing.yaml" "" true
	start "$STAND/bin/cpa-patched" "$RUN/missing.yaml" no
	case_one openai gen:openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" 503
	case_one claude-stream gen:claude /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" 503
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

if [ "${1:-}" = selftest ]; then
	selftest
	[ "$FAILED" -eq 0 ] && { log "== selftest passed"; exit 0; }
	exit 1
fi
selftest
build_plugin
build_cpa stock "$CPA_STOCK_REPO" "$CPA_STOCK_REF"
build_cpa patched "$CPA_PATCHED_REPO" "$CPA_PATCHED_REF"
for s in $SCENARIOS; do "scenario_$s"; done
stop
if [ "$FAILED" -eq 0 ]; then log "== e2e: all checks passed (EXPECT=$EXPECT)"; else log "== e2e: $FAILED check(s) FAILED"; exit 1; fi
