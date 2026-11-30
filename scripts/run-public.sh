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
#   MASK_STYLE    classic (по умолчанию) или enhanced; выбор сохраняется при перезапуске
#   MASK_DOMAIN   собственная DNS-зона для доменных псевдонимов (по умолчанию example.invalid)
#   RULES_CONSOLE read — правила в консоли только для просмотра (по умолчанию);
#                 write — их можно включать, выключать и редактировать в консоли.
#                 Выбор запоминается: следующие start и restart без переменной его сохраняют.
#   TRUSTED_CLIENT  стабильное имя владельца прокси (по умолчанию owner): к нему привязана
#                 история продолжений (previous_response_id, в том числе внутри
#                 WebSocket-сессии). Один прокси — один владелец; имя сохраняется при перезапуске
# Ключи лежат в $RUN_DIR/env: LLM_GUARD_PROXY_KEY (клиенты прокси) и
# LLM_GUARD_ADMIN_KEY (вход в консоль журнала).
set -euo pipefail
export LC_ALL=${LC_ALL:-C.UTF-8}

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
port_busy()     { ss -ltn | grep -q ":${1}\b"; }

load_env() {
    [[ -f $run_dir/env ]] || fail "Нет $run_dir/env — сначала запустите: $self start"
    # shellcheck source=/dev/null
    . "$run_dir/env"
}

# prepare: секреты, сборка, право на порт 443 и config.yaml.
prepare() {
    local proxy_listen=${PROXY_LISTEN:-0.0.0.0:8080} admin_listen=${ADMIN_LISTEN:-0.0.0.0:443}
    mkdir -p "$run_dir"
    chmod 700 "$run_dir"
    # Секреты создаются один раз и переживают перезапуски. Недостающий ключ
    # дописывается, прежние логин и пароль заменяются ключами.
    (umask 077; touch "$run_dir/env")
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
    load_env

    local ip=${PUBLIC_IP:-$(curl -fsS -4 --max-time 10 https://api.ipify.org || true)}
    [[ -n $ip ]] || fail "Не удалось определить публичный IP, задайте PUBLIC_IP."

    # Бинарник заменяется только при изменении: так сохраняется право на порт 443.
    say "${D}… сборка${N}"
    (cd "$repo" && go build -o "$bin.new" ./cmd/llm-guard) || fail "Сборка не удалась."
    if [[ -f $bin ]] && cmp -s "$bin" "$bin.new"; then
        rm "$bin.new"
    else
        mv "$bin.new" "$bin"
    fi
    if (( $(sysctl -n net.ipv4.ip_unprivileged_port_start) > 443 )) && ! getcap "$bin" | grep -q cap_net_bind_service; then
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

    # Режим правил в консоли запоминается в прежнем config.yaml.
    local rules_console=${RULES_CONSOLE:-}
    if [[ -z $rules_console && -f $run_dir/config.yaml ]]; then
        rules_console=$(conf console)
    fi
    rules_console=${rules_console:-read}
    [[ $rules_console == read || $rules_console == write ]] || fail "RULES_CONSOLE должен быть read или write, а не '$rules_console'."

    local mask_style=${MASK_STYLE:-} mask_domain=${MASK_DOMAIN:-}
    if [[ -f $run_dir/config.yaml ]]; then
        [[ -n $mask_style ]] || mask_style=$(conf mask_style)
        [[ -n $mask_domain ]] || mask_domain=$(conf mask_domain)
    fi
    mask_style=${mask_style:-classic}
    mask_domain=${mask_domain:-example.invalid}
    [[ $mask_style == classic || $mask_style == enhanced ]] || fail "MASK_STYLE должен быть classic или enhanced."
    [[ ${#mask_domain} -le 200 && $mask_domain =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ ]] || fail "Укажите DNS-зону в MASK_DOMAIN."

    # Один владелец на прокси со стабильным именем, как в профиле продакшна:
    # без trusted_client продолжения получают missing_parent (HTTP 422, WebSocket 1008).
    local trusted_client=${TRUSTED_CLIENT:-}
    if [[ -z $trusted_client && -f $run_dir/config.yaml ]]; then
        trusted_client=$(conf trusted_client)
    fi
    trusted_client=${trusted_client:-owner}
    [[ $trusted_client =~ ^[A-Za-z0-9._-]{1,64}$ ]] || fail "TRUSTED_CLIENT — имя из латиницы, цифр, '.', '_' и '-', до 64 символов."

    local directory=https://acme-v02.api.letsencrypt.org/directory
    [[ ${STAGING:-} == 1 ]] && directory=https://acme-staging-v02.api.letsencrypt.org/directory
    cat >"$run_dir/config.yaml" <<EOF
listen: '$proxy_listen'
admin: {listen: '$admin_listen'}
tls:
  acme_ip:
    ip: $ip
    directory: $directory
    email: '${ACME_EMAIL:-}'
intercept: {bypass: [$bypass], sniff_body: true}
mode: mask
mask_style: $mask_style
mask_domain: '$mask_domain'
ca_dir: .llm-guard-ca
trusted_client: '$trusted_client'
journal: {enabled: true, dir: .llm-guard-journal, ttl: 30d, store_originals: true, store_bodies: true}
rules:
  console: $rules_console
EOF
}

# conf KEY: значение из сгенерированного config.yaml, чтобы info и status
# показывали то, с чем сервис реально запущен.
conf() { sed -n "s/^ *$1: *'\{0,1\}\([^'}]*\)'\{0,1\}}\{0,1\}$/\1/p" "$run_dir/config.yaml" | head -1; }

banner() {
    load_env
    [[ -f $run_dir/config.yaml ]] || fail "Нет $run_dir/config.yaml — сначала запустите: $self start"
    local ip proxy_listen admin_listen directory proxy_port proxy_url ca_name cert_file cert_state until mode rules_console
    ip=$(conf ip)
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
    rules_console=$(conf console)
    if [[ $rules_console == write ]]; then
        row "Правила" "${G}write${N}: включение, выключение и редактор в консоли"
    else
        row "Правила" "read: только просмотр ${D}(включить правку: RULES_CONSOLE=write $self restart)${N}"
    fi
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
    cmd "curl -H 'Authorization: Bearer $LLM_GUARD_ADMIN_KEY' https://$ip/api/v1/status"
    cmd "curl --proxy '$proxy_url' --cacert ~/llm-guard-ca.pem https://api.openai.com/v1/models"
    say "    ${D}ответ 401 от OpenAI — норма: прокси и CA работают, ключа просто нет${N}"

    section "УПРАВЛЕНИЕ"
    row "Лог"       "$self logs"
    row "Состояние" "$self status"
    row "Стоп"      "$self stop"
    printf '\n  %sДокументация: docs/running.md, docs/clients.md%s\n\n' "$D" "$N"
}

write_unit() {
    mkdir -p "$(dirname "$unit_file")"
    cat >"$unit_file" <<EOF
# Создано $self start. Править здесь бессмысленно: файл перезаписывается.
[Unit]
Description=llm-guard public proxy (tls.acme_ip)

[Service]
Type=exec
WorkingDirectory=$run_dir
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
    json=$(curl -fsS --max-time 10 -H "Authorization: Bearer $LLM_GUARD_ADMIN_KEY" "https://$ip/api/v1/status" 2>/dev/null) ||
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

case ${1:-run} in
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
