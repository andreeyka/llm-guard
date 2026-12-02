#!/usr/bin/env bash
# Reproducible CPA stand for the llm-guard plugin.
#
# Builds the c-shared plugin, the fake upstream and CPA from two refs: stock
# dbe641f and the patched host (dbe641f + git am 0001-0009, docs/plugins/
# cliproxy.md "Развёртывание с чистого checkout"), each through git archive,
# so the source trees are never modified. Then runs the scenarios and checks
# that no secret reaches the upstream.
#
#   EXPECT=mask    (default) real engine: upstream sees markers; the client
#                  text, assembled per protocol, equals the sent text;
#                  count_tokens returns numbers of a masked request; a stream
#                  cut inside a marker delivers exactly the retained bytes.
#   EXPECT=refuse  broken engine: every protected request must be refused and
#                  the upstream must receive nothing.
#   e2e.sh selftest  checks the validators on recorded protocol shapes only;
#                  needs no CPA and no environment.
#   e2e.sh bench     end-to-end overhead on 100 KB and 1.6 MB bodies.
#
# Environment (required ones have no default):
#   CPA_STOCK_REPO    required: a CPA clone holding CPA_STOCK_REF
#   CPA_STOCK_REF     [dbe641f]
#   CPA_PATCHED_REPO  [$CPA_STOCK_REPO]  a CPA clone holding CPA_PATCHED_REF
#   CPA_PATCHED_REF   [llmguard]  the branch of git am 0001-0009 on dbe641f
#   STAND             required: build and run directory (binaries, configs, logs)
#   CPA_PORT [18717]  UP_PORT [18700]
#   SCENARIOS         [all, in this order:] stock strict-required patched
#                     required-missing management mutating pingpong-stock
#                     pingpong-patched hotreload durable credential reconfigure
#                     multiturn journal
#   GOCACHE / GOTMPDIR  Go defaults unless set; keep them on disk if /tmp is a
#                     small tmpfs.
set -uo pipefail

HERE=${PLUGIN_DIR:-$(cd "$(dirname "$0")/.." && pwd)}
EXPECT=${EXPECT:-mask}
CPA_STOCK_REPO=${CPA_STOCK_REPO:-}
CPA_STOCK_REF=${CPA_STOCK_REF:-dbe641f}
CPA_PATCHED_REPO=${CPA_PATCHED_REPO:-$CPA_STOCK_REPO}
CPA_PATCHED_REF=${CPA_PATCHED_REF:-llmguard}
CPA_PORT=${CPA_PORT:-18717}
UP_PORT=${UP_PORT:-18700}
SCENARIOS=${SCENARIOS:-"stock strict-required patched required-missing management mutating pingpong-stock pingpong-patched hotreload durable credential reconfigure multiturn journal"}
STAND=${STAND:-}
if [ "${1:-}" != selftest ]; then
	[ -n "$CPA_STOCK_REPO" ] || { echo "e2e.sh: set CPA_STOCK_REPO to a CPA clone (docs/plugins/cliproxy.md, step 5)" >&2; exit 2; }
	[ -n "$STAND" ] || { echo "e2e.sh: set STAND to a build and run directory" >&2; exit 2; }
	mkdir -p "$STAND/bin" "$STAND/run"
fi
for d in "${GOCACHE:-}" "${GOTMPDIR:-}"; do [ -z "$d" ] || mkdir -p "$d"; done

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
	"$HERE/scripts/build.sh" "$SO" 2>&1 | grep -v 'sqlite3-binding\|warning:\|^ *[0-9]* |\|^ *|\|In function\|go-sqlite3' || exit 1
	[ -f "$SO" ] || exit 1
	(cd "$HERE" && go build -o "$STAND/bin/fakeup" ./internal/e2e/fakeup) || exit 1
	(cd "$HERE" && go build -buildmode=c-shared -o "$STAND/bin/observer.so" ./internal/e2e/observer) || exit 1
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
${KEYS:-        - api-key: "sk-fake"}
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
${OBSERVER:+    observer:
      enabled: true
$OBSERVER}
oauth:
  auth-dir: "$RUN/auths"
EOF
}

# stop terminates CPA and the fake upstream and waits until they are gone:
# a lingering CPA keeps the auth bolt database locked for the next start.
stop() {
	[ -n "${STAND:-}" ] || return 0
	local f pid
	for f in "$RUN/cpa.pid" "$RUN/fakeup.pid"; do
		[ -f "$f" ] || continue
		pid=$(cat "$f" 2>/dev/null || true)
		if [[ "$pid" =~ ^[0-9]+$ ]] && [[ "$pid" =~ [1-9] ]]; then
			kill "$pid" 2>/dev/null || true
			for _ in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
			kill -9 "$pid" 2>/dev/null || true
		fi
		rm -f "$f"
	done
}

cleanup() { local rc=$?; stop; exit "$rc"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# restart_cpa CPA_BIN CONFIG — restart CPA only; the fake upstream, the plugin
# data_dir and the auth dir (credential-identity.key) survive.
restart_cpa() {
	local pid
	pid=$(cat "$RUN/cpa.pid")
	kill "$pid" 2>/dev/null
	for _ in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
	kill -9 "$pid" 2>/dev/null
	(cd "$RUN" && exec "$1" -config "$2" >"$RUN/cpa.log" 2>&1) &
	echo $! >"$RUN/cpa.pid"
	for _ in $(seq 1 80); do
		curl -s -m 2 "127.0.0.1:$CPA_PORT/v1/models" "${H[@]}" | grep -q '"echo"' && break
		sleep 0.25
	done
	sleep 1
}

# Prepare both plugin instances, including an existing stand from an older run.
prepare_data_dirs() {
	mkdir -p -m 700 "$RUN/data" "$RUN/data-two" "$RUN/data/journal" "$RUN/data-two/journal" &&
		chmod 700 "$RUN/data" "$RUN/data-two" "$RUN/data/journal" "$RUN/data-two/journal"
}

# start CPA_BIN CONFIG [install-plugin]
start() {
	stop
	rm -rf "$UPLOG" "$RUN/plugins" && mkdir -p "$UPLOG" "$RUN/plugins/linux/amd64" "$RUN/auths"
	prepare_data_dirs || { fail "cannot prepare private plugin directories"; return 1; }
	[ "${3:-yes}" = yes ] && cp "$SO" "$RUN/plugins/linux/amd64/llm-guard.so"
	[ -n "${OBSERVER:-}" ] && cp "$STAND/bin/observer.so" "$RUN/plugins/linux/amd64/observer.so"
	"$STAND/bin/fakeup" "127.0.0.1:$UP_PORT" "$UPLOG" >"$RUN/fakeup.log" 2>&1 &
	echo $! >"$RUN/fakeup.pid"
	(cd "$RUN" && exec "$1" -config "$2" >"$RUN/cpa.log" 2>&1) &
	echo $! >"$RUN/cpa.pid"
	for _ in $(seq 1 80); do
		curl -s -m 2 "127.0.0.1:$CPA_PORT/v1/models" "${H[@]}" | grep -q '"echo"' && break
		sleep 0.25
	done
	sleep 1 # model registration settles (07)
	grep -ia "plugin registered\|invalid metadata" "$RUN/cpa.log" | sed 's/.*pluginhost: /  host: /' | cut -c1-140
}

upstream_count() { find "$UPLOG" -name 'upstream-*.json' | wc -l; }
# upstream_masked — the newest upstream body carries markers (provider sees markers).
upstream_masked() { grep -q 'dlp:' "$(ls -t "$UPLOG"/upstream-*.json | head -1)"; }
# upstream_leaks counts upstream bodies that carry the secret either as raw
# bytes or in any decoded JSON string value (escaped forms such as \u0067hp_
# are invisible to a byte search).
upstream_leaks() {
	local f n=0
	for f in "$UPLOG"/upstream-*.json; do
		[ -e "$f" ] || continue
		if grep -q "$SECRET" "$f" || jq -r '.. | strings' "$f" 2>/dev/null | grep -q "$SECRET"; then
			n=$((n + 1))
		fi
	done
	echo $n
}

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
#   KIND: gen:<proto> | count | cut:<proto> | upstream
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
		upstream_masked || fail "$name: the provider did not see markers"
		[ "$got" = "$(text_of "$body")" ] || fail "$name: client text [$got] != sent text"
		;;
	upstream)
		# The host translates the part in its own way: only the provider side
		# is checked (masked, reached the upstream).
		[ $((after - before)) -ge 1 ] || fail "$name: did not reach the upstream"
		upstream_masked || fail "$name: the provider did not see markers"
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
	local work
	work=$(mktemp -d "${GOTMPDIR:-${TMPDIR:-/tmp}}/e2e-selftest.XXXXXX") || { fail "cannot create selftest directory"; return 1; }
	(
		local RUN=$work/run dir
		umask 002
		prepare_data_dirs || exit 1
		for dir in "$RUN/data" "$RUN/data-two" "$RUN/data/journal" "$RUN/data-two/journal"; do
			[ "$(stat -c %a "$dir")" = 700 ] || exit 1
			chmod 775 "$dir" || exit 1
		done
		prepare_data_dirs || exit 1
		for dir in "$RUN/data" "$RUN/data-two" "$RUN/data/journal" "$RUN/data-two/journal"; do
			[ "$(stat -c %a "$dir")" = 700 ] || exit 1
		done
	) || fail "plugin directories must be 0700 under umask 002, including existing directories"
	rm -rf "$work"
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
	# Claude document with a text source and nested tool_result text (S9 review fixes).
	case_one claude-document upstream /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"document\",\"source\":{\"type\":\"text\",\"media_type\":\"text/plain\",\"data\":\"$TEXT\"}},{\"type\":\"text\",\"text\":\"summarize\"}]}]}"
	case_one claude-tool_result upstream /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"messages\":[{\"role\":\"user\",\"content\":\"read it\"},{\"role\":\"assistant\",\"content\":[{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"read\",\"input\":{}}]},{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"t1\",\"content\":[{\"type\":\"text\",\"text\":\"$TEXT\"}]}]}]}"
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
	# Claude document with a text source and nested tool_result text (S9 review fixes).
	case_one claude-document upstream /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"document\",\"source\":{\"type\":\"text\",\"media_type\":\"text/plain\",\"data\":\"$TEXT\"}},{\"type\":\"text\",\"text\":\"summarize\"}]}]}"
	case_one claude-tool_result upstream /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"messages\":[{\"role\":\"user\",\"content\":\"read it\"},{\"role\":\"assistant\",\"content\":[{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"read\",\"input\":{}}]},{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"t1\",\"content\":[{\"type\":\"text\",\"text\":\"$TEXT\"}]}]}]}"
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

scenario_mutating() {
	log "== stock CPA, foreign after-hook rewrites the masked body (07 §1в D, review V5)"
	for mode in space secret; do
		OBSERVER="      priority: 10
      mutate_after: $mode
      secret: \"$SECRET\"" mkconfig "$RUN/mutating.yaml" ""
		OBSERVER=1 start "$STAND/bin/cpa-stock" "$RUN/mutating.yaml"
		# Our executor sees a payload that differs from what it masked: digest refusal.
		case_one "mutate-$mode" gen:openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" 500
		case_one "mutate-$mode-stream" gen:claude /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" 500
	done
	alive
}

# Two "router + executor" plugins (09 G2). The observer routes everything
# to its pass-through executor with a higher priority.
pingpong_config() {
	OBSERVER="      priority: 200
      route: \"executor:observer\"
      executor: true" mkconfig "$RUN/pingpong.yaml" "" "${1:-false}"
}

scenario_pingpong-stock() {
	log "== stock CPA, router ping-pong (09 G2: known host blocker, must not leak)"
	pingpong_config
	OBSERVER=1 start "$STAND/bin/cpa-stock" "$RUN/pingpong.yaml"
	local before code
	before=$(upstream_count)
	code=$(curl -s -o /dev/null -m 8 -w '%{http_code}' "127.0.0.1:$CPA_PORT/v1/chat/completions" "${H[@]}" -d "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}")
	log "  ping-pong: http=$code upstream+=$(($(upstream_count) - before)) leaks=$(upstream_leaks)"
	[ "$(upstream_leaks)" = 0 ] || fail "ping-pong leaked the secret"
	alive
}

scenario_pingpong-patched() {
	log "== patched CPA, router ping-pong, strict: auto — the attested route goes to a foreign executor: 403"
	pingpong_config true
	OBSERVER=1 start "$STAND/bin/cpa-patched" "$RUN/pingpong.yaml"
	case_one pingpong-strict gen:openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}" 403
	log "== patched CPA, router ping-pong, strict: off — caller-chain skip (patch (г)) and conservative masking"
	OBSERVER="      priority: 200
      route: \"executor:observer\"
      executor: true" mkconfig "$RUN/pingpong.yaml" "      strict: off" true
	OBSERVER=1 start "$STAND/bin/cpa-patched" "$RUN/pingpong.yaml"
	case_one pingpong gen:openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}"
	case_one pingpong-stream gen:claude /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}"
	alive
}

# Hot replacement of the plugin binary while a slow stream is running: CPA
# quiesces the old instance (which drains honestly) and loads the new one.
scenario_hotreload() {
	log "== stock CPA, hot replacement of llm-guard.so during a slow stream"
	mkconfig "$RUN/hot.yaml" ""
	start "$STAND/bin/cpa-stock" "$RUN/hot.yaml"
	local slow="SLOW $TEXT and a long tail to keep the stream open for a while"
	local body="{\"model\":\"echo\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$slow\"}]}"
	curl -sN -m 60 "127.0.0.1:$CPA_PORT/v1/chat/completions" "${H[@]}" -d "$body" >"$RUN/hot-stream.txt" &
	local pid=$!
	sleep 1
	cp "$SO" "$RUN/plugins/linux/amd64/llm-guard-v0.1.1.so"
	rm -f "$RUN/plugins/linux/amd64/llm-guard.so"
	sed -i 's/priority: 100/priority: 101/' "$RUN/hot.yaml" # config change triggers ApplyConfig
	wait $pid
	local got
	got=$(assemble openai <"$RUN/hot-stream.txt")
	log "  slow stream after reload: $(printf %s "$got" | cut -c1-60)…"
	if [ "$EXPECT" = mask ]; then
		[ "$got" = "$slow" ] || fail "hot reload: stream text [$got] != sent"
	fi
	[ "$(upstream_leaks)" = 0 ] || fail "hot reload leaked the secret"
	for _ in $(seq 1 40); do grep -qa "hot.reload\|hot-reload\|replaced\|plugin registered.*0.1.1\|version=0.1.1" "$RUN/cpa.log" && break; sleep 0.5; done
	grep -ai "quiesce\|hot\|registered" "$RUN/cpa.log" | sed 's/.*pluginhost: /  host: /' | cut -c1-150 | tail -4
	case_one after-reload gen:openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}"
	alive
}

# bench — end-to-end overhead (03 E3/E5 method): non-streaming OpenAI Chat
# echo of a code-like body with secrets, median of BENCH_N requests after a
# warm-up, for CPA without the plugin, the conservative scheme (stock CPA)
# and strict mode (patched CPA, attested route).
bench_one() { # label size_kib
	local body=$STAND/bench-$2.json times=() t
	curl -s -o /dev/null -m 120 "127.0.0.1:$CPA_PORT/v1/chat/completions" "${H[@]}" --data-binary @"$body"
	for _ in $(seq 1 "${BENCH_N:-6}"); do
		t=$(curl -s -o "$RUN/bench-resp.json" -m 120 -w '%{time_total} %{http_code}' "127.0.0.1:$CPA_PORT/v1/chat/completions" "${H[@]}" --data-binary @"$body")
		[ "${t#* }" = 200 ] || fail "bench $1 $2 KiB: http ${t#* }"
		times+=("${t% *}")
	done
	local med
	med=$(printf '%s\n' "${times[@]}" | sort -n | awk '{a[NR]=$1} END {m=(NR%2)?a[(NR+1)/2]:(a[NR/2]+a[NR/2+1])/2; printf "%.1f", m*1000}')
	local leaks=$(upstream_leaks) rss
	rss=$(ps -o rss= -p "$(cat "$RUN/cpa.pid")" | awk '{printf "%d", $1/1024}')
	printf '  %-14s %5s KiB  median %8s ms  (n=%s)  rss %s MB  upstream_leaks=%s\n' "$1" "$2" "$med" "${BENCH_N:-6}" "$rss" "$leaks"
	[ "$leaks" = 0 ] || fail "bench leaked"
}

bench_status() {
	curl -s "127.0.0.1:$CPA_PORT/v0/management/llm-guard/status" -H "Authorization: Bearer $MGMT_KEY" -H "X-Management-Key: $MGMT_KEY" |
		jq -c '{mask: .timings.mask, mask_executor: .timings.mask_executor, verify: .timings.verify, restore: .timings.restore}' 2>/dev/null
}

bench() {
	(cd "$HERE" && go run ./internal/e2e/benchbody 100 >"$STAND/bench-100.json" && go run ./internal/e2e/benchbody 1600 >"$STAND/bench-1600.json") || exit 1
	log "== bench: plugin absent (stock CPA)"
	mkconfig "$RUN/bench.yaml" ""
	start "$STAND/bin/cpa-stock" "$RUN/bench.yaml" no
	bench_one off 100
	bench_one off 1600
	log "== bench: conservative scheme (stock CPA)"
	start "$STAND/bin/cpa-stock" "$RUN/bench.yaml"
	bench_one conservative 100
	bench_one conservative 1600
	log "  plugin timings: $(bench_status)"
	log "== bench: strict mode (patched CPA, attested route)"
	mkconfig "$RUN/bench-strict.yaml" "" true
	start "$STAND/bin/cpa-patched" "$RUN/bench-strict.yaml"
	bench_one strict 100
	bench_one strict 1600
	log "  plugin timings: $(bench_status)"
}

# Durable history (S10 SQLite) in the production .so, and two copies of that
# .so with their own statically linked SQLite in one CPA (state.md smoke).
scenario_durable() {
	# Two copies are two "router + executor" plugins: on stock CPA they recurse
	# (09 G2), so the smoke runs on the patched host; each copy's attested route
	# targets the other copy's executor, hence strict: off.
	log "== patched CPA, history.store: sqlite, two production copies of the plugin"
	mkconfig "$RUN/durable.yaml" "      strict: \"off\"
      history: {store: sqlite, backend: stand}
    guard-two:
      enabled: true
      priority: 50
      id: guard-two
      strict: \"off\"
      data_dir: \"$RUN/data-two\"
      history: {store: sqlite, backend: stand}"
	start "$STAND/bin/cpa-patched" "$RUN/durable.yaml"
	cp "$SO" "$RUN/plugins/linux/amd64/guard-two.so"
	sed -i 's/priority: 50/priority: 51/' "$RUN/durable.yaml"
	for _ in $(seq 1 40); do grep -qa "plugin_id=guard-two" "$RUN/cpa.log" && break; sleep 0.5; done
	grep -a "plugin registered" "$RUN/cpa.log" | sed 's/.*pluginhost: /  host: /' | cut -c1-110
	grep -qa "plugin registered plugin_id=guard-two" "$RUN/cpa.log" || fail "second copy did not register"
	matrix
	local db
	for db in "$RUN/data/history-v2.sqlite" "$RUN/data-two/history-v2.sqlite"; do
		[ -s "$db" ] || fail "no durable store at $db"
		! grep -qa "$SECRET" "$db"* || fail "plaintext secret in $db"
	done
	log "  durable stores: $(ls -la "$RUN/data/history-v2.sqlite" "$RUN/data-two/history-v2.sqlite" | awk '{print $5}' | paste -sd' ') bytes, plaintext secret: none"
	alive
}

# responses_turn ID INPUT [PREVIOUS] — one buffered Responses request; prints
# "<http> <response id> <client text>".
responses_turn() {
	local prev="" body resp code
	[ -n "${3:-}" ] && prev="\"previous_response_id\":\"$3\","
	body="{\"model\":\"echo\",$prev\"input\":\"$2\"}"
	resp=$(curl -s -m 20 -w '\n%{http_code}' "127.0.0.1:$CPA_PORT/v1/responses" "${H[@]}" -d "$body")
	code=$(tail -1 <<<"$resp")
	resp=$(sed '$d' <<<"$resp")
	printf '%s %s %s\n' "$code" "$(jq -r '.id // "-"' <<<"$resp" 2>/dev/null)" "$(assemble responses <<<"$resp")"
}

last_key() { cat "$(ls -t "$UPLOG"/key-*.txt | head -1)"; }

# Credential identity (patch S4c): the history Backend is
# credential_namespace#credential_id of the serving attempt.
scenario_credential() {
	log "== patched CPA, credential identity: two keys, isolated histories"
	KEYS='        - api-key: "sk-fake"
        - api-key: "sk-fake2"' mkconfig "$RUN/cred.yaml" "      history: {store: sqlite}"
	rm -rf "$RUN/data" "$RUN/auths"
	start "$STAND/bin/cpa-patched" "$RUN/cred.yaml"
	local t1 id1 k1 t2 k2 t3 k3
	t1=$(responses_turn c1 "token $SECRET please")
	id1=$(cut -d' ' -f2 <<<"$t1"); k1=$(last_key)
	log "  turn 1: http=${t1%% *} id=$id1 key=$k1"
	[ "${t1%% *}" = 200 ] && [ "$id1" != "-" ] || { fail "credential turn 1: $t1"; return; }
	# Round robin: the next request goes to the other key.
	t2=$(responses_turn c2 "RECALL" "$id1"); k2=$(last_key)
	log "  continuation on key=$k2: http=${t2%% *}"
	if [ "$k2" != "$k1" ]; then
		[ "${t2%% *}" = 409 ] || fail "continuation on another credential: $t2"
	fi
	t3=$(responses_turn c3 "RECALL" "$id1"); k3=$(last_key)
	log "  continuation on key=$k3: http=${t3%% *} text=$(cut -d' ' -f3- <<<"$t3" | cut -c1-80)"
	if [ "$k3" = "$k1" ]; then
		[ "${t3%% *}" = 200 ] && grep -q "$SECRET" <<<"$t3" || fail "continuation on the same credential not restored: $t3"
	fi
	[ "$(upstream_leaks)" = 0 ] || fail "credential scenario leaked"
	local backends
	backends=$(wc -l <"$RUN/data/history-backends" 2>/dev/null || echo 0)
	log "  attested backends: $backends; status: $(curl -s "127.0.0.1:$CPA_PORT/v0/management/llm-guard/status" -H "Authorization: Bearer $MGMT_KEY" -H "X-Management-Key: $MGMT_KEY" | jq -c .history)"

	log "== patched CPA restart: continuation from SQLite"
	restart_cpa "$STAND/bin/cpa-patched" "$RUN/cred.yaml"
	local tr kr ok=0
	for i in 1 2; do # round robin: one of two requests reaches the parent's key
		tr=$(responses_turn "r$i" "RECALL" "$id1"); kr=$(last_key)
		log "  after restart key=$kr: http=${tr%% *}"
		[ "$kr" = "$k1" ] && [ "${tr%% *}" = 200 ] && grep -q "$SECRET" <<<"$tr" && ok=1
	done
	[ $ok = 1 ] || fail "continuation after restart not restored"

	log "== patched CPA, failover sk-bad → sk-fake keeps the history under the last attempt"
	KEYS='        - api-key: "sk-bad"
        - api-key: "sk-fake"' mkconfig "$RUN/cred-failover.yaml" "      history: {store: sqlite}"
	rm -rf "$RUN/data"
	start "$STAND/bin/cpa-patched" "$RUN/cred-failover.yaml"
	local f1 fid keys
	responses_turn warm "warm up" >/dev/null # round robin: the next request starts on sk-bad
	rm -f "$UPLOG"/key-*.txt
	f1=$(responses_turn f1 "token $SECRET please")
	fid=$(cut -d' ' -f2 <<<"$f1")
	keys=$(cat "$UPLOG"/key-*.txt | sort | uniq -c | paste -sd' ')
	log "  turn 1: http=${f1%% *} upstream keys: $keys"
	grep -q sk-bad <<<"$keys" && grep -q sk-fake <<<"$keys" || fail "turn 1 did not fail over: $keys"
	local f2
	f2=$(responses_turn f2 "RECALL" "$fid")
	log "  continuation: http=${f2%% *} key=$(last_key) text=$(cut -d' ' -f3- <<<"$f2" | cut -c1-80)"
	[ "${f2%% *}" = 200 ] && grep -q "$SECRET" <<<"$f2" || fail "failover continuation: $f2"
	[ "$(wc -l <"$RUN/data/history-backends")" = 1 ] || fail "failover published under more than one credential: $(cat "$RUN/data/history-backends")"
	[ "$(upstream_leaks)" = 0 ] || fail "failover leaked"
	alive
}

# CPA sends plugin.reconfigure on every ApplyConfig: the in-memory history
# must survive it (review S12, important 1).
scenario_reconfigure() {
	log "== patched CPA, memory history survives a reconfigure (CPA ApplyConfig)"
	KEYS='        - api-key: "sk-fake"' mkconfig "$RUN/cred-mem.yaml" ""
	start "$STAND/bin/cpa-patched" "$RUN/cred-mem.yaml"
	local m1 mid m2
	m1=$(responses_turn m1 "token $SECRET please"); mid=$(cut -d' ' -f2 <<<"$m1")
	sed -i 's/priority: 100/priority: 99/' "$RUN/cred-mem.yaml"
	for _ in $(seq 1 40); do grep -qa "config file changed" "$RUN/cpa.log" && break; sleep 0.25; done
	sleep 2
	m2=$(responses_turn m2 "RECALL" "$mid")
	log "  continuation after reconfigure: http=${m2%% *} text=$(cut -d' ' -f3- <<<"$m2" | cut -c1-80)"
	[ "${m2%% *}" = 200 ] && grep -q "$SECRET" <<<"$m2" || fail "reconfigure lost the in-memory history: $m2"

	alive
}

# Multi-turn histories with every role, tool calls and tool arguments for
# the four protocols, plus a JSON-escaped secret (review S12, stand item 4).
scenario_multiturn() {
	log "== stock CPA, multi-turn histories with tools and an escaped secret"
	mkconfig "$RUN/multi.yaml" ""
	start "$STAND/bin/cpa-stock" "$RUN/multi.yaml"
	local S=$SECRET A="{\\\"token\\\":\\\"$SECRET\\\"}"
	case_one multi-openai upstream /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"system\",\"content\":\"deploy key $S\"},{\"role\":\"user\",\"content\":\"read the config\"},{\"role\":\"assistant\",\"content\":null,\"tool_calls\":[{\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"$A\"}}]},{\"role\":\"tool\",\"tool_call_id\":\"c1\",\"content\":\"token=$S\"},{\"role\":\"user\",\"content\":\"summarize $S please\"}]}"
	case_one multi-claude upstream /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"system\":\"deploy key $S\",\"messages\":[{\"role\":\"user\",\"content\":\"read it\"},{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"calling\"},{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"read\",\"input\":{\"token\":\"$S\"}}]},{\"role\":\"user\",\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"t1\",\"content\":\"token=$S\"},{\"type\":\"text\",\"text\":\"summarize please\"}]}]}"
	case_one multi-responses upstream /v1/responses "{\"model\":\"echo\",\"instructions\":\"deploy key $S\",\"input\":[{\"type\":\"message\",\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"read it\"}]},{\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"read\",\"arguments\":\"$A\"},{\"type\":\"function_call_output\",\"call_id\":\"c1\",\"output\":\"token=$S\"},{\"type\":\"message\",\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"summarize please\"}]}]}"
	case_one multi-gemini upstream "/v1beta/models/echo:generateContent" "{\"systemInstruction\":{\"parts\":[{\"text\":\"deploy key $S\"}]},\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"read it\"}]},{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"read\",\"args\":{\"token\":\"$S\"}}}]},{\"role\":\"user\",\"parts\":[{\"functionResponse\":{\"name\":\"read\",\"response\":{\"output\":\"token=$S\"}}},{\"text\":\"summarize please\"}]}]}"
	# The secret JSON-escaped in the client body (\u0067 is 'g').
	case_one escaped-openai upstream /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"token \\u0067hp_${SECRET#ghp_} please\"}]}"
	alive
}

# The console journal through CPA: records land in data_dir/journal, and
# with capture: metadata the database holds no secret.
scenario_journal() {
	log "== stock CPA, journal.store: console"
	mkconfig "$RUN/journal.yaml" "      journal: {store: console}"
	rm -rf "$RUN/data/journal"
	start "$STAND/bin/cpa-stock" "$RUN/journal.yaml"
	case_one journal-openai gen:openai /v1/chat/completions "{\"model\":\"echo\",\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}"
	case_one journal-claude-stream gen:claude /v1/messages "{\"model\":\"echo\",\"max_tokens\":100,\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"$TEXT\"}]}"
	sleep 1
	local db=$RUN/data/journal/journal.db flows
	flows=$(sqlite3 "$db" 'select count(*) from flows' 2>/dev/null || python3 -c "import sqlite3,sys;print(sqlite3.connect(sys.argv[1]).execute('select count(*) from flows').fetchone()[0])" "$db")
	log "  journal flows: $flows"
	[ "${flows:-0}" -ge 2 ] || fail "journal has $flows flows"
	! grep -qa "$SECRET" "$db"* || fail "secret in the journal database"
	alive
}

if [ "${1:-}" = bench ]; then
	build_plugin
	build_cpa stock "$CPA_STOCK_REPO" "$CPA_STOCK_REF"
	build_cpa patched "$CPA_PATCHED_REPO" "$CPA_PATCHED_REF"
	bench
	stop
	[ "$FAILED" -eq 0 ] || exit 1
	exit 0
fi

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
