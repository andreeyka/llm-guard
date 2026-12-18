#!/usr/bin/env bash
# Запуск llm-guard в публичном режиме tls.acme_ip: без домена и без
# готового сертификата. Сертификат Let's Encrypt на публичный IP выпускается
# и обновляется самим сервисом (tls-alpn-01 на порту 443).
#
#   scripts/run-public.sh [команда]
#
#   run      (по умолчанию) собрать и запустить в этой консоли; Ctrl+C — остановка
#   start    собрать и запустить демоном (systemd --user); переживает выход и перезагрузку
#   stop     остановить демона и убрать из автозапуска
#   restart  пересобрать и перезапустить демона
#   status   состояние демона и сертификата
#   logs     лог демона в реальном времени
#   info     ещё раз показать адреса, логин и команды подключения
#   selftest run offline validation and command checks
#
# Переменные (все необязательные; читаются командами run, start, restart):
#   PUBLIC_IP     публичный IP для сертификата; по умолчанию определяется через api.ipify.org
#   RUN_DIR       каталог с секретами, конфигом, CA, журналом и кэшем сертификата
#                 (по умолчанию ~/llm-guard-public)
#   PROXY_LISTEN  адрес прокси (по умолчанию 0.0.0.0:8080)
#   ADMIN_LISTEN  адрес консоли журнала; должен быть на порту 443 (по умолчанию 0.0.0.0:443)
#   STAGING=1     тестовый каталог Let's Encrypt: недоверенный сертификат, мягкие лимиты
#   ACME_EMAIL    контакт для аккаунта ACME
#   BYPASS        хосты через запятую, которые прокси пропускает без расшифровки,
#                 например 'github.com,*.github.com,registry.npmjs.org'
#   MASK_MODE     token (по умолчанию) или alias: начальный режим маскирования всех
#                 групп новой политики; alias достаётся правилам с источником псевдонима
#   RULESETS_BASE_URL  HTTPS-адрес каталога с YAML rule-sets: core-secrets.yaml,
#                 pii-ru.yaml, pii-global.yaml, pii-infra-geo.yaml и
#                 saas-gitleaks.yaml. Обязателен при первом запуске, затем берётся
#                 из config.yaml; режимы и правила меняются в консоли
#                 (policy.db в data_dir), а не здесь.
#   LLM_GUARD_RULES_TOKEN  токен чтения, если rule-sets лежат в приватном репозитории
#   TRUSTED_CLIENT  стабильное имя владельца прокси (по умолчанию owner): к нему привязана
#                 история продолжений (previous_response_id, в том числе внутри
#                 WebSocket-сессии). Один прокси — один владелец; имя сохраняется при перезапуске
# Ключи лежат в $RUN_DIR/env: LLM_GUARD_PROXY_KEY (клиенты прокси) и
# LLM_GUARD_ADMIN_KEY (вход в консоль журнала).
set -euo pipefail
export LC_ALL=${LC_ALL:-C.UTF-8}
export PATH="$PATH:/usr/sbin:/sbin"

if [[ -t 1 ]]; then
    B=$'\e[1m' D=$'\e[2m' C=$'\e[36m' G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' N=$'\e[0m'
else
    B='' D='' C='' G='' Y='' R='' N=''
fi
say()     { printf '%s\n' "$*"; }
note()    { printf '%s●%s %s\n' "$Y" "$N" "$*"; }
ok()      { printf '%s✓%s %s\n' "$G" "$N" "$*"; }
section() { printf '\n  %s%s%s\n' "$C$B" "$1" "$N"; }
# Ширина считается в символах (${#1}), а не в байтах, как у printf %-Ns.
row()     { printf '    %s%s%s%*s %s\n' "$D" "$1" "$N" $((11 - ${#1})) '' "$2"; }
cmd()     { printf '    %s%s%s\n' "$G" "$1" "$N"; }
step()    { printf '      %s%s%s\n' "$G" "$1" "$N"; }
fail()    { printf '%s✗ %s%s\n' "$R" "$*" "$N" >&2; exit 1; }

repo=$(cd "$(dirname "$0")/.." && pwd)
self="scripts/run-public.sh"
run_dir=${RUN_DIR:-$HOME/llm-guard-public}
unit=llm-guard-public.service
unit_file=$HOME/.config/systemd/user/$unit
bin=$run_dir/llm-guard

daemon_active() { systemctl --user is-active --quiet "$unit" 2>/dev/null; }
port_busy() {
    local LC_ALL=C
    [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( $1 <= 65535 )) || return 1
    ss -H -ltn "sport = :$1" | grep -q .
}

valid_ipv4() {
    local LC_ALL=C
    local a b c d
    [[ $1 =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] || return 1
    a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
    (( 10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255 ))
}

valid_ip() {
    local LC_ALL=C
    valid_ipv4 "$1" && return 0
    # This is a YAML-safe IPv6 alphabet; config.Read validates the address itself.
    [[ $1 == *:* && $1 =~ ^[0-9A-Fa-f:.]+$ ]]
}

valid_listen() {
    local LC_ALL=C
    local host port
    if [[ $1 =~ ^\[([0-9A-Fa-f:.]+)\]:([1-9][0-9]{0,4})$ ]]; then
        host=${BASH_REMATCH[1]} port=${BASH_REMATCH[2]}
        [[ $host == *:* ]] && valid_ip "$host" || return 1
    elif [[ $1 =~ ^([^:]*):([1-9][0-9]{0,4})$ ]]; then
        host=${BASH_REMATCH[1]} port=${BASH_REMATCH[2]}
        [[ -z $host || $host == localhost ]] || valid_ipv4 "$host" || return 1
    else
        return 1
    fi
    (( port <= 65535 ))
}

valid_email() {
    local LC_ALL=C
    [[ -z $1 ]] && return 0
    [[ ${#1} -le 254 && $1 =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$ ]]
}

valid_run_dir() {
    [[ $1 == /* && $1 != *\\* && $1 != *$'\n'* && $1 != *$'\r'* && $1 != *"'"* ]]
}

valid_rulesets_base_url() {
    local LC_ALL=C
    [[ ${#1} -le 2048 && $1 =~ ^https://[A-Za-z0-9._~%/:@+=-]+$ ]]
}

valid_trusted_client() {
    local LC_ALL=C
    [[ $1 =~ ^[A-Za-z0-9._-]{1,64}$ ]]
}

url_host() {
    if [[ $1 == *:* ]]; then printf '[%s]' "$1"; else printf '%s' "$1"; fi
}

load_env() {
    [[ -f $run_dir/env ]] || fail "Нет $run_dir/env — сначала запустите: $self start"
    # shellcheck source=/dev/null
    . "$run_dir/env"
}

# prepare: секреты, сборка, право на порт 443 и config.yaml.
prepare() {
    local proxy_listen=${PROXY_LISTEN:-0.0.0.0:8080} admin_listen=${ADMIN_LISTEN:-0.0.0.0:443}
    valid_run_dir "$run_dir" || fail "RUN_DIR содержит недопустимые символы."
    valid_listen "$proxy_listen" || fail "Некорректный PROXY_LISTEN."
    valid_listen "$admin_listen" || fail "Некорректный ADMIN_LISTEN."
    valid_email "${ACME_EMAIL:-}" || fail "Некорректный ACME_EMAIL."
    local ip=${PUBLIC_IP:-$(curl -fsS -4 --max-time 10 https://api.ipify.org || true)}
    valid_ip "$ip" || fail "Некорректный публичный IP, задайте PUBLIC_IP."
    local rulesets_base=${RULESETS_BASE_URL:-}
    if [[ -z $rulesets_base && -f $run_dir/config.yaml ]]; then
        rulesets_base=$(sed -n "s#^ *- {id: core-secrets, type: remote, url: '\\(.*\\)/core-secrets\\.yaml'.*#\\1#p" "$run_dir/config.yaml" | head -1)
    fi
    rulesets_base=${rulesets_base%/}
    [[ -n $rulesets_base ]] || fail "Задайте RULESETS_BASE_URL — HTTPS-адрес каталога с YAML rule-sets."
    valid_rulesets_base_url "$rulesets_base" || fail "Некорректный RULESETS_BASE_URL."
    mkdir -p "$run_dir"
    chmod 700 "$run_dir"
    # Секреты создаются один раз и переживают перезапуски. Недостающий ключ
    # дописывается, прежние логин и пароль заменяются ключами.
    (
        umask 077
        touch "$run_dir/env"
        if grep -q LLM_GUARD_ACCESS_ "$run_dir/env"; then
            sed -i '/LLM_GUARD_ACCESS_/d' "$run_dir/env"
            note "Логин и пароль заменены ключами прокси и консоли"
        fi
        local var
        for var in LLM_GUARD_PROJECT_KEY LLM_GUARD_PROXY_KEY LLM_GUARD_ADMIN_KEY; do
            grep -q "^export $var=" "$run_dir/env" && continue
            if [[ $var == LLM_GUARD_PROJECT_KEY ]]; then
                echo "export $var=$(openssl rand -base64 32)" >>"$run_dir/env"
            else
                echo "export $var=$(openssl rand -hex 32)" >>"$run_dir/env"
            fi
            note "Создан $var в $run_dir/env"
        done
        chmod 600 "$run_dir/env"
    )
    load_env

    # Бинарник заменяется только при изменении: так сохраняется право на порт 443.
    say "${D}… сборка${N}"
    (cd "$repo" && go build -o "$bin.new" ./cmd/llm-guard) || fail "Сборка не удалась."
    if [[ -f $bin ]] && cmp -s "$bin" "$bin.new"; then
        rm "$bin.new"
    else
        mv "$bin.new" "$bin"
    fi
    local unpriv_start=1024
    if [[ -r /proc/sys/net/ipv4/ip_unprivileged_port_start ]]; then
        unpriv_start=$(< /proc/sys/net/ipv4/ip_unprivileged_port_start)
    fi
    if (( unpriv_start > 443 )) && ! getcap "$bin" | grep -q cap_net_bind_service; then
        note "Порт 443 требует права cap_net_bind_service — нужен sudo:"
        sudo setcap cap_net_bind_service=+ep "$bin" || fail "Право на порт 443 не выдано."
    fi

    # Хосты из BYPASS идут сквозным туннелем: их клиентам не нужен MITM CA.
    local bypass="" host
    IFS=, read -ra hosts <<<"${BYPASS:-}"
    for host in "${hosts[@]}"; do
        host=$(echo "$host" | tr -d "[:space:]'")
        [[ -n $host ]] && bypass+="${bypass:+, }'$host'"
    done

    local mask_mode=${MASK_MODE:-}
    if [[ -z $mask_mode && -f $run_dir/config.yaml ]]; then
        mask_mode=$(sed -n "s/^ *group_masks: {'\\*': \([a-z]*\)}$/\1/p" "$run_dir/config.yaml" | head -1)
    fi
    mask_mode=${mask_mode:-token}
    [[ $mask_mode == token || $mask_mode == alias ]] || fail "MASK_MODE должен быть token или alias."

    # Один владелец на прокси со стабильным именем, как в профиле продакшна:
    # без trusted_client продолжения получают missing_parent (HTTP 422, WebSocket 1008).
    local trusted_client=${TRUSTED_CLIENT:-}
    if [[ -z $trusted_client && -f $run_dir/config.yaml ]]; then
        trusted_client=$(conf trusted_client)
    fi
    trusted_client=${trusted_client:-owner}
    valid_trusted_client "$trusted_client" || fail "TRUSTED_CLIENT — имя из латиницы, цифр, '.', '_' и '-', до 64 символов."

    local directory=https://acme-v02.api.letsencrypt.org/directory
    [[ ${STAGING:-} == 1 ]] && directory=https://acme-staging-v02.api.letsencrypt.org/directory
    cat >"$run_dir/config.yaml" <<EOF
listen: '$proxy_listen'
admin: {listen: '$admin_listen'}
tls:
  acme_ip:
    ip: '$ip'
    directory: $directory
    email: '${ACME_EMAIL:-}'
intercept: {bypass: [$bypass], sniff_body: true}
data_dir: .llm-guard
rulesets:
  - {id: core-secrets, type: remote, url: '$rulesets_base/core-secrets.yaml', token_env: LLM_GUARD_RULES_TOKEN, update_interval: 6h, enabled: true}
  - {id: pii-ru, type: remote, url: '$rulesets_base/pii-ru.yaml', token_env: LLM_GUARD_RULES_TOKEN, update_interval: 6h, enabled: true}
  - {id: pii-global, type: remote, url: '$rulesets_base/pii-global.yaml', token_env: LLM_GUARD_RULES_TOKEN, update_interval: 6h, enabled: true}
  - {id: pii-infra-geo, type: remote, url: '$rulesets_base/pii-infra-geo.yaml', token_env: LLM_GUARD_RULES_TOKEN, update_interval: 6h, enabled: true}
  - {id: saas-gitleaks, type: remote, url: '$rulesets_base/saas-gitleaks.yaml', token_env: LLM_GUARD_RULES_TOKEN, update_interval: 6h, enabled: false}
bootstrap:
  provider_credentials: block
  group_masks: {'*': $mask_mode}
ca_dir: .llm-guard-ca
trusted_client: '$trusted_client'
journal: {enabled: true, dir: .llm-guard-journal, ttl: 30d, store_originals: true, store_bodies: true}
EOF
}

# conf KEY: значение из сгенерированного config.yaml, чтобы info и status
# показывали то, с чем сервис реально запущен.
conf() { sed -n "s/^ *$1: *'\{0,1\}\([^'}]*\)'\{0,1\}}\{0,1\}$/\1/p" "$run_dir/config.yaml" | head -1; }

banner() {
    local B=$B D=$D C=$C G=$G Y=$Y R=$R N=$N
    if [[ ! -t 1 ]]; then
        B='' D='' C='' G='' Y='' R='' N=''
    fi
    load_env
    [[ -f $run_dir/config.yaml ]] || fail "Нет $run_dir/config.yaml — сначала запустите: $self start"
    local ip proxy_listen admin_listen directory proxy_port proxy_url ca_name cert_file cert_state until mode
    ip=$(url_host "$(conf ip)")
    proxy_listen=$(conf listen)
    admin_listen=$(sed -n "s/^admin: {listen: '\(.*\)'}$/\1/p" "$run_dir/config.yaml")
    directory=$(conf directory)
    proxy_port=${proxy_listen##*:}
    proxy_url="https://guard:$LLM_GUARD_PROXY_KEY@$ip:$proxy_port"
    ca_name="Let's Encrypt"
    [[ $directory == *staging* ]] && ca_name="Let's Encrypt ${Y}staging${N} (недоверенный, для проверки)"
    cert_file=$run_dir/.llm-guard-tls/${directory#https://}
    cert_file=${cert_file%%/directory}/cert.pem
    if [[ -f $cert_file ]] && until=$(openssl x509 -in "$cert_file" -noout -enddate 2>/dev/null); then
        cert_state="${G}есть${N}, действует до ${until#notAfter=}"
    else
        cert_state="${Y}будет выпущен при старте${N}"
    fi
    if daemon_active; then
        mode="${G}демон${N} (systemd --user, $unit)"
    elif port_busy "${admin_listen##*:}"; then
        mode="${G}запущен в консоли${N} (run)"
    else
        mode="${Y}не запущен${N}"
    fi

    printf '\n  %sllm-guard%s %s· публичный режим tls.acme_ip%s\n' "$B" "$N" "$D" "$N"
    section "КЛЮЧИ"
    row "Прокси"  "$B$LLM_GUARD_PROXY_KEY$N"
    row "Консоль" "$B$LLM_GUARD_ADMIN_KEY$N  ${D}← вводится на экране входа${N}"
    section "АДРЕСА"
    row "Консоль" "https://$ip/"
    row "Прокси"  "$proxy_url"
    row "MITM CA" "https://$ip/ca.pem"
    row "Слушает" "прокси $proxy_listen, консоль $admin_listen"
    row "Режим"   "$mode"
    row "Владелец" "$(conf trusted_client) ${D}(trusted_client: история продолжений; сменить — TRUSTED_CLIENT=… $self restart)${N}"
    row "Правила" "наборы правил и политика — в консоли ${D}(llm-guard rulesets list -config $run_dir/config.yaml)${N}"
    section "СЕРТИФИКАТ"
    row "IP"         "$ip"
    row "CA"         "$ca_name"
    row "Сейчас"     "$cert_state"
    row "Обновление" "за 72 ч до конца срока, повтор 5 мин → 1 ч"

    section "ПОДКЛЮЧЕНИЕ  ${D}(на машине клиента)${N}"
    say "    ${B}1. Скачать MITM CA и задать прокси${N}"
    step "curl -fsS https://$ip/ca.pem -o ~/llm-guard-ca.pem"
    step "export HTTPS_PROXY='$proxy_url'"
    say ""
    say "    ${B}2a. Codex${N}"
    step "export CODEX_CA_CERTIFICATE=~/llm-guard-ca.pem"
    step "codex"
    say ""
    say "    ${B}2b. Claude Code${N}"
    step "export NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem"
    step "claude"

    section "ПРОВЕРКА"
    cmd "source $(printf '%q' "$run_dir/env")"
    cmd "printf 'header = \"Authorization: Bearer %s\"\\n' \"\$LLM_GUARD_ADMIN_KEY\" | curl -K - 'https://$ip/api/v1/status'"
    cmd "curl --proxy '$proxy_url' --cacert ~/llm-guard-ca.pem https://api.openai.com/v1/models"
    say "    ${D}ответ 401 от OpenAI — норма: прокси и CA работают, ключа просто нет${N}"

    section "УПРАВЛЕНИЕ"
    row "Лог"       "$self logs"
    row "Состояние" "$self status"
    row "Стоп"      "$self stop"
    printf '\n  %sДокументация: docs/running.md, docs/clients.md%s\n\n' "$D" "$N"
}

write_unit() {
    valid_run_dir "$run_dir" || fail "RUN_DIR содержит недопустимые символы."
    mkdir -p "$(dirname "$unit_file")"
    cat >"$unit_file" <<EOF
# Создано $self start. Править здесь бессмысленно: файл перезаписывается.
[Unit]
Description=llm-guard public proxy (tls.acme_ip)

[Service]
Type=exec
WorkingDirectory=${run_dir//%/%%}
UMask=0077
ExecStart=/bin/sh -ec '. ./env; exec ./llm-guard -config config.yaml'
Restart=always
RestartSec=5
TimeoutStopSec=20

[Install]
WantedBy=default.target
EOF
}

# Без linger systemd останавливает сервисы пользователя при выходе из сессии.
ensure_linger() {
    [[ $(loginctl show-user "$USER" -p Linger --value 2>/dev/null) == yes ]] && return
    note "Включаю linger, чтобы демон жил после выхода из сессии:"
    loginctl enable-linger "$USER" 2>/dev/null || sudo loginctl enable-linger "$USER" ||
        fail "Не удалось включить linger: демон остановится при выходе."
}

wait_started() {
    local i
    for i in $(seq 1 20); do
        sleep 0.5
        if ! daemon_active; then break; fi
        if port_busy "$1"; then ok "Демон запущен"; return; fi
    done
    systemctl --user status "$unit" --no-pager -n 15 || true
    fail "Демон не поднялся, смотрите: $self logs"
}

cert_status() {
    load_env
    local ip json
    ip=$(conf ip)
    ip=$(url_host "$ip")
    json=$(printf 'header = "Authorization: Bearer %s"\n' "$LLM_GUARD_ADMIN_KEY" |
        curl -fsS --max-time 10 -K - "https://$ip/api/v1/status" 2>/dev/null) ||
        { note "Консоль https://$ip/ не ответила"; return; }
    section "СЕРТИФИКАТ"
    python3 - "$json" <<'PY'
import json, sys
t = json.loads(sys.argv[1]).get("tls") or {}
rows = [("Готов", "да" if t.get("ready") else "нет"), ("Действует", t.get("not_after", "—")),
        ("Обновление", t.get("renew_at", "—")), ("След. попытка", t.get("next_attempt", "—")),
        ("Неудач", str(t.get("failures", 0)))]
if t.get("last_error"):
    rows.append(("Ошибка", t["last_error"]))
for k, v in rows:
    print(f"    {k:<13} {v}")
PY
}

# Offline regression checks; all command replacements live in this subshell.
selftest() (
    local value work variable script
    B='' D='' C='' G='' Y='' R='' N=''
    unset PUBLIC_IP PROXY_LISTEN ADMIN_LISTEN ACME_EMAIL BYPASS MASK_MODE TRUSTED_CLIENT
    work=$(mktemp -d "${GOTMPDIR:-${TMPDIR:-/tmp}}/public-selftest.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    for value in 0.0.0.0 127.0.0.1 255.255.255.255 ::1 2001:db8::1 ::ffff:192.0.2.1; do
        valid_ip "$value" || fail "valid_ip rejected valid input"
    done
    for value in '' 001.002.003.004 1.2.3.04 256.1.1.1 1.2.3 1.2.3.4444 "1.2.3.4'" $'1.2.3.4\nmode: observe' 'fe80::1%eth0' 'ip: value'; do
        if valid_ip "$value"; then fail "valid_ip accepted invalid input"; fi
    done
    for value in :443 localhost:8080 127.0.0.1:80 '[::1]:443' '[::ffff:192.0.2.1]:65535'; do
        valid_listen "$value" || fail "valid_listen rejected valid input"
    done
    for value in 001.002.003.004:443 1.2.3.04:80 127.0.0.1:00080 :0443 '[::1]:0443' :0 :65536 "localhost':443" $'localhost:443\nmode: observe' example.com:443 '[::1]:-1'; do
        if valid_listen "$value"; then fail "valid_listen accepted invalid input"; fi
    done
    for value in '' ops@example.com ops+acme@example.co.uk; do
        valid_email "$value" || fail "valid_email rejected valid input"
    done
    for value in "ops'@example.com" $'ops@example.com\nmode: observe' 'ops:admin@example.com'; do
        if valid_email "$value"; then fail "valid_email accepted invalid input"; fi
    done
    for value in '' 'relative/path' '/path\' '/path\mid' "/path'" $'/path\nExecStart=bad' $'/path\rbad'; do
        if valid_run_dir "$value"; then fail "valid_run_dir accepted invalid input"; fi
    done
    valid_run_dir '/path with spaces:ok' || fail "valid_run_dir rejected valid input"

    for value in $(locale -a); do
        if LC_ALL=$value valid_email 'é@b.co'; then fail "non-ASCII email accepted under $value"; fi
        LC_ALL=$value valid_email 'ops@example.com' || fail "ASCII email rejected under $value"
        if LC_ALL=$value valid_ipv4 '٣.1.2.3' 2>"$work/ipv4-error"; then
            fail "non-ASCII IPv4 accepted under $value"
        fi
        [[ ! -s $work/ipv4-error ]] || fail "non-ASCII IPv4 produced diagnostics under $value"
        LC_ALL=$value valid_ipv4 '123.1.2.3' || fail "ASCII IPv4 rejected under $value"
        if LC_ALL=$value valid_ip '::٣'; then fail "non-ASCII IPv6 accepted under $value"; fi
        if LC_ALL=$value valid_listen '127.0.0.1:٨٠'; then fail "non-ASCII listen port accepted under $value"; fi
        if LC_ALL=$value valid_trusted_client 'owneré'; then fail "non-ASCII trusted client accepted under $value"; fi
        LC_ALL=$value valid_trusted_client 'owner-1.ok_2' || fail "ASCII trusted client rejected under $value"
    done

    # The fake ss implements the requested filter, with an IPv6 group equal to 443.
    mkdir "$work/bin"
    cat >"$work/bin/ss" <<'SH'
#!/usr/bin/env bash
if [[ $* == '-H -ltn sport = :443' ]]; then
    [[ ${TEST_PORT_BUSY:-0} == 1 ]] && echo 'LISTEN 0 128 0.0.0.0:443 0.0.0.0:*'
    exit 0
fi
if [[ $* == '-H -ltn sport = :22' ]]; then
    echo 'LISTEN 0 128 [2001:db8::443]:22 [::]:*'
    exit 0
fi
printf '%s\n' 'LISTEN 0 128 [2001:db8::443]:22 [::]:*'
SH
    chmod +x "$work/bin/ss"
    export PATH="$work/bin:$PATH" TEST_PORT_BUSY=0
    if port_busy 443; then fail "IPv6 group mistaken for port"; fi
    port_busy 22 || fail "port 22 missing"
    TEST_PORT_BUSY=1
    port_busy 443 || fail "port 443 missing"
    for value in '443 invalid' 0 0443 00080 65536 '٨٠'; do
        if port_busy "$value"; then fail "invalid port accepted"; fi
    done

    cat >"$work/bin/curl" <<'SH'
#!/usr/bin/env bash
if [[ ${*: -1} == https://api.ipify.org ]]; then
    printf '%s' "$TEST_PUBLIC_IP"
    exit 0
fi
printf '%s\n' "$@" >"$TEST_CURL_ARGS"
cat >"$TEST_CURL_INPUT"
printf '{}'
SH
    chmod +x "$work/bin/curl"
    export TEST_CURL_ARGS="$work/args" TEST_CURL_INPUT="$work/input"
    run_dir=$work
    printf '%s\n' 'export LLM_GUARD_ADMIN_KEY=test-secret-0123456789' 'export LLM_GUARD_PROXY_KEY=test-proxy' >"$work/env"
    printf "tls:\n  acme_ip:\n    ip: '127.0.0.1'\n" >"$work/config.yaml"
    cert_status >/dev/null
    if grep -q 'test-secret-0123456789' "$work/args"; then fail "console key leaked to curl argv"; fi
    grep -q 'Authorization: Bearer test-secret-0123456789' "$work/input" || fail "missing stdin authorization"
    grep -qx -- '-K' "$work/args" || fail "missing curl config option"
    printf "tls:\n  acme_ip:\n    ip: '::1'\n" >"$work/config.yaml"
    cert_status >/dev/null
    grep -Fxq 'https://[::1]/api/v1/status' "$work/args" || fail "invalid IPv6 status URL"
    daemon_active() { return 1; }
    ( B=$'\e[1m' D=$'\e[2m' C=$'\e[36m' G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' N=$'\e[0m'; banner ) >"$work/banner"
    if grep -q $'\e' "$work/banner"; then fail "ANSI escape leaked into redirected banner"; fi
    grep 'printf.*curl -K -' "$work/banner" >"$work/status-command"
    grep -Fq '$LLM_GUARD_ADMIN_KEY' "$work/status-command" || fail "banner expanded the console key"
    if grep -q 'test-secret-0123456789' "$work/status-command"; then fail "banner command contains console key"; fi

    bash -O failglob "$work/status-command" >/dev/null || fail "banner URL expanded as a glob"
    grep -Fxq 'https://[::1]/api/v1/status' "$work/args" || fail "banner URL changed"

    # Exercise prepare itself, including untrusted IP discovery, without builds or network.
    run_dir=$work/generated
    bin=$run_dir/llm-guard
    mkdir "$run_dir"
    printf '%s\n' 'export LLM_GUARD_PROJECT_KEY=test-project' \
        'export LLM_GUARD_PROXY_KEY=test-proxy' 'export LLM_GUARD_ADMIN_KEY=test-admin' \
        'export LLM_GUARD_ACCESS_PASSWORD=obsolete' >"$run_dir/env"
    chmod 644 "$run_dir/env"
    go() { printf 'fake binary' >"$bin.new"; }
    getcap() { echo cap_net_bind_service; }
    export TEST_PUBLIC_IP=2001:4860:4860::8888
    export RULESETS_BASE_URL=https://rules.example.com/rules/
    PROXY_LISTEN='[::]:8080' ADMIN_LISTEN='[::]:443' ACME_EMAIL=ops@example.com prepare >/dev/null
    grep -Fq "url: 'https://rules.example.com/rules/core-secrets.yaml'" "$run_dir/config.yaml" || fail "missing rule-set URL"
    (unset RULESETS_BASE_URL; PROXY_LISTEN='[::]:8080' ADMIN_LISTEN='[::]:443' ACME_EMAIL=ops@example.com prepare >/dev/null)
    grep -Fq "url: 'https://rules.example.com/rules/pii-ru.yaml'" "$run_dir/config.yaml" || fail "rule-set URL not kept on restart"
    grep -Fxq "    ip: '2001:4860:4860::8888'" "$run_dir/config.yaml" || fail "IPv6 is not quoted"
    grep -Fxq '  provider_credentials: block' "$run_dir/config.yaml" || fail "missing public credential policy"
    [[ $(stat -c %a "$run_dir/env") == 600 ]] || fail "env permissions are not 600"
    if grep -q LLM_GUARD_ACCESS_ "$run_dir/env"; then fail "legacy secrets not removed"; fi
    cp "$run_dir/config.yaml" "$work/expected.yaml"
    go() { fail "invalid input reached build"; }
    for value in "1.1.1.1'" $'1.1.1.1\nmode: observe' 'ip: value'; do
        if (unset PUBLIC_IP; TEST_PUBLIC_IP=$value prepare) >"$work/rejection" 2>&1; then
            fail "invalid discovery response accepted"
        fi
        grep -q 'Некорректный публичный IP' "$work/rejection" || fail "discovery input rejected too late"
    done
    PUBLIC_IP=1.1.1.1
    for variable in PUBLIC_IP PROXY_LISTEN ADMIN_LISTEN ACME_EMAIL RULESETS_BASE_URL; do
        for value in "bad'" 'bad"' $'bad\nmode: observe' 'bad: value'; do
            if (export "$variable=$value"; prepare) >"$work/rejection" 2>&1; then
                fail "invalid environment input accepted"
            fi
            grep -q 'Некорректный' "$work/rejection" || fail "environment input rejected too late"
        done
    done
    cmp "$run_dir/config.yaml" "$work/expected.yaml" || fail "invalid input changed configuration"
    unit_file=$work/unit
    for value in "/bad'" $'/bad\nExecStart=bad' $'/bad\r' 'relative/dir' '/bad\'; do
        if (run_dir=$value; write_unit) >/dev/null 2>&1; then fail "invalid unit directory accepted"; fi
    done
    [[ ! -e $unit_file ]] || fail "invalid input wrote unit"

    run_dir="$work/a%hb%%c"
    write_unit
    grep -Fxq "WorkingDirectory=$work/a%%hb%%%%c" "$unit_file" || fail "systemd specifiers are not escaped"

    # Revisions must be rejected before git or go can do any work.
    printf '#!/usr/bin/env bash\necho invoked >"$TEST_COMMAND_MARKER"\nexit 99\n' >"$work/bin/git"
    cp "$work/bin/git" "$work/bin/go"
    chmod +x "$work/bin/git" "$work/bin/go"
    export TEST_COMMAND_MARKER=$work/command-marker
    for script in check-engine-module; do
        if "$repo/scripts/$script.sh" --bogus >"$work/rejection" 2>&1; then fail "revision option accepted"; fi
        grep -q 'invalid .*revision' "$work/rejection" || fail "wrong revision error"
    done
    [[ ! -e $TEST_COMMAND_MARKER ]] || fail "invalid revision reached git or go"
    ok "selftest: validation, generated config, ports, curl credentials and revisions"
)

case ${1:-run} in
selftest)
    selftest
    ;;
run)
    daemon_active && fail "Уже запущен демон. Остановите его: $self stop"
    port_busy 443 && fail "Порт 443 уже занят другим процессом."
    prepare
    banner
    cd "$run_dir"
    exec ./llm-guard -config config.yaml
    ;;
start | restart)
    if ! daemon_active && port_busy 443; then
        fail "Порт 443 уже занят — вероятно, запущен $self run. Остановите его (Ctrl+C) и повторите."
    fi
    prepare
    write_unit
    ensure_linger
    systemctl --user daemon-reload
    systemctl --user enable --quiet "$unit"
    systemctl --user restart "$unit"
    wait_started "$(conf listen | sed 's/.*://')"
    banner
    ;;
stop)
    systemctl --user disable --now --quiet "$unit" 2>/dev/null || true
    ok "Демон остановлен и убран из автозапуска"
    ;;
status)
    systemctl --user status "$unit" --no-pager -n 10 || true
    [[ -f $run_dir/config.yaml ]] && daemon_active && cert_status
    ;;
logs)
    exec journalctl --user -u "$unit" -f -n 100 --no-pager
    ;;
info)
    banner
    ;;
-h | --help | help)
    sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"
    ;;
*)
    fail "Неизвестная команда «$1». Справка: $self help"
    ;;
esac
