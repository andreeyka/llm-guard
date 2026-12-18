# Подключение клиентов

Агенту нужны две вещи:

1. **Адрес прокси** в `HTTPS_PROXY`. Для публичного сервера в адресе
   указывается ключ прокси: `https://guard:<ключ>@<IP>:8080`. Имя
   пользователя любое, проверяется только ключ.
2. **Доверие к MITM CA сервера.** Прокси расшифровывает запросы к провайдеру,
   чтобы замаскировать секреты, и подписывает соединение своим CA. Без
   доверия к нему агент получит ошибку сертификата. Что это за CA и почему
   его нет в репозитории, объяснено в [Сертификатах](certificates.md).

Ключ и адрес печатает `scripts/run-public.sh info` на сервере.

## Шаг 1. Скачать CA и задать прокси

На машине, где работает агент:

```bash
curl -fsS https://<IP>/ca.pem -o ~/llm-guard-ca.pem
export HTTPS_PROXY='https://guard:<ключ прокси>@<IP>:8080'
```

`~/llm-guard-ca.pem` — куда файл сохранится у вас. Каждый сервер отдаёт
свой CA, поэтому CA скачивается с того сервера, к которому подключаетесь.
Ключ для этого не нужен: это публичный сертификат, а соединение защищено
сертификатом Let's Encrypt.

Для локального прокси скачивать ничего не нужно:

```bash
export HTTPS_PROXY=http://127.0.0.1:8080
# CA: .llm-guard-ca/mitmproxy-ca-cert.pem в каталоге запуска llm-guard
```

## Шаг 2. Агент

### Codex

```bash
export CODEX_CA_CERTIFICATE=~/llm-guard-ca.pem
codex
```

Прокси распознаёт оба бэкенда Codex: API OpenAI (вход по ключу)
и бэкенд ChatGPT (вход через аккаунт).

### Claude Code

```bash
export NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem
claude
```

`NODE_EXTRA_CA_CERTS` **добавляет** CA к системным, а не заменяет их.

### Antigravity (AGY)

```bash
export NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem
export SSL_CERT_FILE=~/ca-bundle.pem   # если используется нативный Go/OpenSSL-клиент
agy
```

Прокси распознаёт все три бэкенда Cloud Code / Antigravity (`cloudcode-pa.googleapis.com`,
`daily-cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.sandbox.googleapis.com`) по путям
`/v1internal:*`, а также Gemini API и Vertex AI. Для Antigravity IDE (Electron/Node.js)
прокси и CA задаются теми же переменными `HTTPS_PROXY` и `NODE_EXTRA_CA_CERTS`
(или настройками `http.proxy` в IDE).

## Постоянная настройка

Глобальный `HTTPS_PROXY` в `~/.bashrc` отправит через прокси вообще всё:
`git`, `npm`, `pip`. Удобнее включать прокси только для агента. Добавьте
в `~/.bashrc` или `~/.zshrc`:

```bash
LLM_GUARD_PROXY='https://guard:<ключ прокси>@<IP>:8080'
alias codex-guard='HTTPS_PROXY=$LLM_GUARD_PROXY CODEX_CA_CERTIFICATE=~/llm-guard-ca.pem codex'
alias claude-guard='HTTPS_PROXY=$LLM_GUARD_PROXY NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem claude'
alias agy-guard='HTTPS_PROXY=$LLM_GUARD_PROXY NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem agy'
```

Затем запускайте `codex-guard` или `claude-guard`, а обычные `codex`
и `claude` по-прежнему ходят напрямую.

Ключ лежит в этом файле открытым текстом. Если это нежелательно,
держите строку `LLM_GUARD_PROXY=…` в отдельном файле с правами 600
и подключайте его через `source`.

## Инструменты агента: git, npm и другие

Команды, которые агент запускает в сессии, наследуют его окружение,
в том числе `HTTPS_PROXY`. Прокси по умолчанию расшифровывает всё, а этим
программам CA llm-guard не задан. Поэтому `git push` или `npm install`
изнутри сессии упадут с ошибкой сертификата.

Решение — пустить такие хосты сквозным туннелем без расшифровки.
На сервере:

```bash
BYPASS='github.com,*.github.com,registry.npmjs.org,pypi.org,files.pythonhosted.org' \
  scripts/run-public.sh restart
```

Хосты из `BYPASS` проходят через прокси как есть: без расшифровки,
маскирования и требований к CA. Поддерживаются шаблоны вида
`*.github.com`.

Ключ прокси при этом всё равно нужен. Публичный прокси пропускает только
`CONNECT` на порт 443 (`egress.ports`) к публичным адресам. Обычный
`http://` через него не пойдёт, внутренние адреса закрыты.

## Проверка

```bash
# сервер доступен, ключ консоли верный: JSON со статусом
curl -H 'Authorization: Bearer <ключ консоли>' https://<IP>/api/v1/status

# прокси и CA работают
curl --proxy "$HTTPS_PROXY" --cacert ~/llm-guard-ca.pem https://api.openai.com/v1/models
```

Ответ `401` от OpenAI на второй команде — норма: туннель и CA работают,
просто не передан ключ API.

После запуска агента его запросы появятся в консоли `https://<IP>/`
(вход по ключу консоли).
Статус `masked` значит, что в запросе что-то нашлось и было заменено,
`clean` — что запрос ушёл без изменений.

## Частые ошибки

| Симптом | Причина и решение |
| --- | --- |
| `407 Proxy Authentication Required` | неверный ключ прокси в `HTTPS_PROXY` |
| `403` или `405` от прокси | запрос не `CONNECT` или порт не из `egress.ports` (по умолчанию только 443) |
| `502` от прокси | адрес назначения внутренний: такие закрыты, исключения — `egress.allow_cidrs` |
| `self-signed certificate in certificate chain`, `unable to get local issuer certificate`, `UnknownIssuer` | агент не доверяет MITM CA: проверьте `CODEX_CA_CERTIFICATE` или `NODE_EXTRA_CA_CERTS` и путь к файлу |
| ошибка сертификата после переустановки сервера | у сервера новый CA: скачайте `ca.pem` заново |
| `git` или `npm` из сессии агента не работают | хост расшифровывается прокси, добавьте его в `BYPASS` |
| соединение с `<IP>:8080` не устанавливается | порт закрыт или не проброшен; проверьте `nc -vz <IP> 8080` |
| клиент не поддерживает `https://` прокси | публичный прокси работает только по HTTPS; такой клиент к нему не подключится |

## Другие клиенты

Схема та же: `HTTPS_PROXY` плюс доверие к CA. Способ задать CA зависит
от среды:

| Среда | Переменная |
| --- | --- |
| Node.js | `NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem` |
| curl | `--cacert ~/llm-guard-ca.pem` |
| Python (`requests`) | `REQUESTS_CA_BUNDLE`; задаёт полный набор CA, а не добавляет |
| OpenSSL, Rust, Go | `SSL_CERT_FILE`; тоже заменяет системный набор |

Если переменная заменяет системный набор, соберите общий файл:
`cat /etc/ssl/certs/ca-certificates.crt ~/llm-guard-ca.pem > ~/ca-bundle.pem`.
Проверены на практике только Codex, Claude Code и curl.
