# Выпуск

Как выпустить новую версию модулей `llm-guard`. История выпусков и изменения
по версиям — в [CHANGELOG.md](../CHANGELOG.md).

Ниже `X.Y.Z` — выпускаемая версия, а `E.E.E` и `C.C.C` — версии `engine` и
`console`, от которых она зависит. Теги ставятся после слияния в `main` и
только с согласия владельца на push.

## Модули и теги

| Модуль | Тег | Зависит от | Артефакты |
| --- | --- | --- | --- |
| `github.com/andreeyka/llm-guard/engine` | `engine/vX.Y.Z` | yaml.v3, x/net, x/text | — |
| `github.com/andreeyka/llm-guard/console` | `console/vX.Y.Z` | `engine` | — |
| `github.com/andreeyka/llm-guard/plugins/cliproxy` | `plugins/cliproxy/vX.Y.Z` | `engine`, `console`, CPA SDK v8.1.8 | `.so` и `.dylib` от [release-plugin.yml](../.github/workflows/release-plugin.yml) |
| `llm-guard` (прокси, корень) | `vX.Y.Z` | `engine`, `console` | бинарники от [release-proxy.yml](../.github/workflows/release-proxy.yml) |

- Префикс тега — путь каталога модуля, так Go находит вложенный модуль.
- Версии модулей независимы: модуль без изменений не получает новый тег и
  остаётся на прежней версии (например, `engine/v0.6.0` в выпуске v0.6.1).
- Порядок тегов обязателен и повторяет граф зависимостей:
  `engine` → `console` → `plugins/cliproxy` → корень.
- Версии следуют [SemVer](https://semver.org/lang/ru/). Пока мажорная версия
  `0`, минорная версия может ломать совместимость; такие изменения
  отмечаются в CHANGELOG как **Breaking**.
- Версия модуля не равна wire-схеме консоли (`schema=1`) и схеме событий
  движка (`EventSchema=1`).

Модули ссылаются друг на друга через `require` на опубликованные версии,
без `replace`. **`go.work` остаётся в репозитории**: в рабочей копии модули из
`use` важнее `require`, поэтому разработка собирает соседние каталоги, а
внешний потребитель и сборка с `GOWORK=off` берут опубликованные версии.

## 0. Подготовка

- Изменения влиты в `main`, рабочая копия чистая, `git rev-parse HEAD` —
  выпускаемый коммит.
- Зелёная матрица проверок на этом коммите (всё с `-p 1`):
  - `gofmt -l` пуст; `go vet ./...` и `go test ./...` в `engine`, `console`,
    `plugins/cliproxy`, корне и `third_party/go-mitmproxy`;
  - `go test -tags acceptance ./test/acceptance/` в корне;
  - `go test -race ./...` в каждом модуле;
  - `scripts/check-engine-module.sh` — внешний модуль без `replace`. Скрипт
    запускается **без** `GOPRIVATE`: с ним Go идёт мимо файлового `GOPROXY`
    скрипта прямо в git и подставляет опубликованный `engine` вместо
    проверяемой ревизии (ошибки вида `unknown field … in struct literal`);
  - `plugins/cliproxy/scripts/e2e.sh` на патченном CPA
    ([docs/plugins/cliproxy.md](plugins/cliproxy.md#развёртывание-с-чистого-checkout)).
- `CHANGELOG.md`: раздел `[Unreleased]` переименован в `[X.Y.Z] - ГГГГ-ММ-ДД`,
  в нём перечислены теги модулей.
- Репозиторий `github.com/andreeyka/llm-guard` приватный: `proxy.golang.org` и
  `sum.golang.org` его не видят. Владелец и каждый потребитель задают:

  ```sh
  export GOPRIVATE=github.com/andreeyka/*   # мимо proxy и sumdb, прямо в git
  gh auth setup-git                          # Go ходит в https://github.com/…, нужен доступ по HTTPS
  # или SSH: git config --global url."git@github.com:".insteadOf https://github.com/
  ```

  Без `GOPRIVATE` `go mod tidy` падает на `verifying go.mod: … sum.golang.org`;
  `go list -m` при этом ещё проходит, потому что не сверяет контрольные суммы.
- Все шаги выполняются одним Go — тем же, что в workflow выпуска
  (`export GOTOOLCHAIN=go1.26.10`). `console` объявляет `go 1.26.0`, и без
  этого в нём может работать более старый системный Go.
- Выпуск идёт в ветке `release/vX.Y.Z` от выпускаемого коммита; в `main` она
  возвращается через PR (см. [Вливание в main](#5-вливание-в-main)). Прямой
  push в `main` не делается.

## 1. `engine/vX.Y.Z`

Только если `engine` изменился с прошлого тега.

```sh
rev=$(git rev-parse HEAD)
scripts/check-engine-module.sh "$rev"
git tag -a engine/vX.Y.Z "$rev" -m "engine vX.Y.Z"
git switch -c release/vX.Y.Z "$rev"
git push origin engine/vX.Y.Z
# проверка: модуль скачивается из git и сверяется
(cd "$(mktemp -d)" && GOWORK=off go mod download -json github.com/andreeyka/llm-guard/engine@vX.Y.Z)
```

## 2. `console/vX.Y.Z`

Коммит публикации меняет только `console/go.mod` и `console/go.sum`:

```sh
cd console
go mod edit -require=github.com/andreeyka/llm-guard/engine@vE.E.E
GOWORK=off go mod tidy
GOWORK=off go build ./... && GOWORK=off go test -p 1 ./...
cd ..
git commit -am "release: console requires engine vE.E.E"
git tag -a console/vX.Y.Z -m "console vX.Y.Z"
git push origin console/vX.Y.Z   # тег уносит с собой коммит; ветка — в конце шага 4
```

Если `engine` не менялся, `go.mod` уже ссылается на нужную версию: тег
ставится на выпускаемый коммит без коммита публикации.

Проверка внешним модулем (с `GOPRIVATE` из шага 0):

```sh
cd "$(mktemp -d)" && printf 'module example.com/consumer\n\ngo 1.26.0\n' > go.mod
GOWORK=off go get 'github.com/andreeyka/llm-guard/console/...@vX.Y.Z'
GOWORK=off go build github.com/andreeyka/llm-guard/console/...
```

`go get` нужен с `/...`: в корне модуля `console` нет пакета, а `go get` одного
модуля не записывает в `go.sum` зависимости его пакетов, и сборка падает на
`missing go.sum entry`.

## 3. `plugins/cliproxy/vX.Y.Z`

```sh
cd plugins/cliproxy
go mod edit -require=github.com/andreeyka/llm-guard/engine@vE.E.E \
            -require=github.com/andreeyka/llm-guard/console@vC.C.C
GOWORK=off go mod tidy
GOWORK=off go build ./... && GOWORK=off go test -p 1 ./...
cd ../..
git commit -am "release: plugin requires console vC.C.C"
git tag -a plugins/cliproxy/vX.Y.Z -m "plugins/cliproxy vX.Y.Z"
git push origin plugins/cliproxy/vX.Y.Z
```

Push тега запускает [release-plugin.yml](../.github/workflows/release-plugin.yml).
Workflow собирает плагин для `linux/amd64`, `darwin/arm64` и `darwin/amd64`
дважды, в двух чистых клонах по разным путям, сравнивает сборки побайтно,
проверяет единственный экспорт `cliproxy_plugin_init` и публикует GitHub
Release с файлами, архивами и SHA-256.

После публикации проверьте артефакт:

```sh
gh release download plugins/cliproxy/vX.Y.Z -p 'llm-guard-vX.Y.Z-linux-amd64.so*' -D /tmp/rel
(cd /tmp/rel && sha256sum -c llm-guard-vX.Y.Z-linux-amd64.so.sha256)
go version -m /tmp/rel/llm-guard-vX.Y.Z-linux-amd64.so | grep -E 'vcs\.(revision|modified)|llm-guard/(engine|console)'
# ожидается: vcs.revision = коммит тега, vcs.modified=false, нужные версии engine и console
```

Сборка воспроизводима, только если она идёт в чистом клоне на коммите тега,
с `GOWORK=off` и выходом вне дерева. Иначе меняется buildinfo:

- сборка до коммита тега или в грязном дереве (в том числе с неотслеживаемым
  `.so` внутри) несёт другой `vcs.revision` или `vcs.modified=true`;
- с `go.work` зависимости `engine` и `console` записаны как `(devel)`;
- в git worktree (`.git` — файл, а не каталог) Go не вшивает `vcs.*` вовсе.

Локальная сборка `scripts/build.sh` другим gcc даёт другой SHA-256 при том же
buildinfo: отличается C-код SQLite. В релиз кладётся сборка CI.

## 4. Прокси (корень)

```sh
go mod edit -require=github.com/andreeyka/llm-guard/engine@vE.E.E \
            -require=github.com/andreeyka/llm-guard/console@vC.C.C
GOWORK=off go mod tidy && GOWORK=off go build ./... && GOWORK=off go vet ./...
GOWORK=off go test -p 1 ./... && GOWORK=off go test -p 1 -tags acceptance ./test/acceptance/
git commit -am "release: proxy requires console vC.C.C"
git tag -a vX.Y.Z -m "llm-guard vX.Y.Z"
git push origin vX.Y.Z release/vX.Y.Z
```

Push тега запускает [release-proxy.yml](../.github/workflows/release-proxy.yml):
воспроизводимая сборка (`GOWORK=off`, `-trimpath`) для `linux/amd64`,
`darwin/arm64` и `darwin/amd64` и GitHub Release с бинарниками и SHA-256.

`replace github.com/lqqyt2423/go-mitmproxy => ./third_party/go-mitmproxy`
остаётся: это транспортный fork внутри приложения, а не соседний модуль.

Путь корневого модуля — `llm-guard`, а не `github.com/andreeyka/llm-guard`,
поэтому тег `vX.Y.Z` версионирует приложение: прокси собирается из checkout
тега (`go build ./cmd/llm-guard`). `go get` и `go install …@vX.Y.Z` для него не
работают: мешают и путь модуля, и `replace` на fork.

Тег в корне не мешает потребителям вложенных модулей. Go проверяет корень как
модуль-кандидат для `github.com/andreeyka/llm-guard/...`, но не находит в нём
их пакетов: каталоги со своим `go.mod` в модуль корня не входят.

## 5. Вливание в main

Ветка `release/vX.Y.Z` вливается в `main` через PR **обычным merge-коммитом**,
не squash и не rebase. В ней коммиты публикации (`go.mod` и `go.sum`) и запись
в `CHANGELOG.md`. Коммиты под тегами должны стать предками `main`: squash или
rebase оставят в `main` копии, а теги — на коммитах вне его истории.

После вливания `go.work` продолжает собирать соседние каталоги. Сборка с
`GOWORK=off` в `console`, `plugins/cliproxy` и корне берёт опубликованные
версии из git и требует `GOPRIVATE`.

## Если что-то пошло не так

Опубликованный тег не переносится и не удаляется: его контрольная сумма уже в
`go.sum` и кешах модулей потребителей. Исправление — следующая patch-версия.
Если тег ещё не отправлен, его можно удалить локально (`git tag -d`).
