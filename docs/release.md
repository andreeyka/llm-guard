# Выпуск модулей v0.1.0

Инструкция подготовлена в S19 и **не выполнялась**: теги ставит и публикует
владелец после слияния в `main` и отдельного согласия на push. Порядок
обязателен: `engine/v0.1.0` → `console/v0.1.0` → `plugins/cliproxy/v0.1.0`.
Тег прокси (корневой модуль `llm-guard`) — отдельное решение владельца.

## Модули и версии

| Модуль | Тег | Зависит от |
|---|---|---|
| `github.com/andreeyka/llm-guard/engine` | `engine/v0.1.0` | только yaml.v3, x/net, x/text |
| `github.com/andreeyka/llm-guard/console` | `console/v0.1.0` | engine v0.1.0 |
| `github.com/andreeyka/llm-guard/plugins/cliproxy` | `plugins/cliproxy/v0.1.0` + артефакт `.so` | engine v0.1.0, console v0.1.0, CPA SDK v8.1.8 |
| `llm-guard` (прокси, корень) | решение владельца | engine v0.1.0, console v0.1.0 |

Префикс тега — путь каталога модуля, так Go находит вложенный модуль. v0 —
поверхность ещё меняется; ломающие изменения v0.x описываются в MIGRATION.md.
Версия модуля не равна wire-схеме консоли (`schema=1`) и схеме событий движка
(`EventSchema=1`).

Сейчас в репозитории `require … v0.0.0` и `replace` на соседние каталоги: внешний
потребитель `replace` зависимого модуля не применяет, поэтому одного тега мало.
В выпуске `require` меняется на опубликованные версии, а `replace` на соседей
удаляется. **`go.work` остаётся**: в рабочей копии модули из `use` важнее
`require`, и разработка продолжает собирать соседние каталоги.

## 0. Перед тегами

- Ветка влита в `main`, рабочая копия чистая, `git rev-parse HEAD` = выпускаемый коммит.
- Зелёные проверки на этом коммите (все с `-p 1`):
  - `gofmt -l` пуст; `go vet ./...` и `go test ./...` в `engine`, `console`,
    `plugins/cliproxy` и корне; `go test -tags acceptance ./test/acceptance/`;
  - `go test -race ./...` в каждом модуле;
  - `scripts/check-engine-module.sh` — внешний модуль без replace;
  - `plugins/cliproxy/scripts/e2e.sh` на хосте 0001–0009
    ([docs/plugins/cliproxy.md](plugins/cliproxy.md#развёртывание-с-чистого-checkout)).
- Репозиторий `github.com/andreeyka/llm-guard` доступен `proxy.golang.org`;
  если он приватный — потребители задают `GOPRIVATE=github.com/andreeyka/*`.

## 1. `engine/v0.1.0`

```sh
rev=$(git rev-parse HEAD)
scripts/check-engine-module.sh "$rev"
git tag -a engine/v0.1.0 "$rev" -m "engine v0.1.0"
git push origin engine/v0.1.0
# проверка: модуль виден через proxy
GOFLAGS=-mod=mod GOWORK=off go list -m github.com/andreeyka/llm-guard/engine@v0.1.0
```

## 2. `console/v0.1.0`

Коммит публикации меняет только `console/go.mod` и `console/go.sum`:

```sh
cd console
go mod edit -require=github.com/andreeyka/llm-guard/engine@v0.1.0 \
            -dropreplace=github.com/andreeyka/llm-guard/engine
GOWORK=off go mod tidy
GOWORK=off go build ./... && GOWORK=off go test -p 1 ./...
cd ..
git commit -am "release: console requires engine v0.1.0"
git tag -a console/v0.1.0 -m "console v0.1.0"
git push origin HEAD console/v0.1.0
```

Проверка внешним модулем: пустой модуль с
`require github.com/andreeyka/llm-guard/console v0.1.0`, `GOWORK=off go build
github.com/andreeyka/llm-guard/console/...`.

## 3. `plugins/cliproxy/v0.1.0`

```sh
cd plugins/cliproxy
go mod edit -require=github.com/andreeyka/llm-guard/engine@v0.1.0 \
            -require=github.com/andreeyka/llm-guard/console@v0.1.0 \
            -dropreplace=github.com/andreeyka/llm-guard/engine \
            -dropreplace=github.com/andreeyka/llm-guard/console
GOWORK=off go mod tidy
GOWORK=off go build ./... && GOWORK=off go test -p 1 ./...
GOWORK=off scripts/build.sh "$PWD/llm-guard-v0.1.0.so"
sha256sum llm-guard-v0.1.0.so > llm-guard-v0.1.0.so.sha256
cd ../..
git commit -am "release: plugin requires engine and console v0.1.0"
git tag -a plugins/cliproxy/v0.1.0 -m "plugins/cliproxy v0.1.0"
git push origin HEAD plugins/cliproxy/v0.1.0
```

Артефакт `.so` прикладывается к выпуску вместе с SHA-256 и точными ссылками:
версия Go (`go version`), CPA `dbe641f` + патчи 0001–0009 (tree `332f5eb`),
коммит тега. ABI плагина проверен на этих версиях; другой Go или хост — новый
прогон стенда. Сборка воспроизводима: тот же коммит и Go дают тот же `.so`.

## 4. Прокси (корень), по решению владельца

```sh
go mod edit -require=github.com/andreeyka/llm-guard/engine@v0.1.0 \
            -require=github.com/andreeyka/llm-guard/console@v0.1.0 \
            -dropreplace=github.com/andreeyka/llm-guard/engine \
            -dropreplace=github.com/andreeyka/llm-guard/console
GOWORK=off go mod tidy && GOWORK=off go build ./... && GOWORK=off go test -p 1 ./...
```

`replace github.com/lqqyt2423/go-mitmproxy => ./third_party/go-mitmproxy`
остаётся: это транспортный fork внутри приложения, а не соседний модуль.

## Проверено в S19 (симуляция)

Шаги 1–4 прогнаны локально без сети и без тегов: копия ветки, файловый
`GOPROXY` с `engine` и `console` v0.1.0 из `git archive`, отдельный
`GOMODCACHE`, `GOWORK=off`. Результат: `console`, `plugins/cliproxy` и корень
собираются от опубликованных версий без `replace`; `build.sh` собрал `.so`
(экспорт только `cliproxy_plugin_init`, `sqlite3_*` — 0). С тем же изменённым
`go.mod` и включённым `go.work` модули по-прежнему берутся из соседних
каталогов. Настоящие `proxy.golang.org` и `sum.golang.org` не проверялись.

## Если что-то пошло не так

Опубликованный тег не переносится и не удаляется: прокси и sumdb его уже
запомнили. Исправление — следующая версия (`v0.1.1`). Если тег ещё не
отправлен, его можно удалить локально (`git tag -d`).
