# Выпуск модулей v0.1.0

Инструкция подготовлена в S19, уточнена шагом 0 выпуска и **выполнена для
v0.1.0 30 ноября 2026** (см. «Выпуск v0.1.0» в конце). Теги ставятся после
слияния в `main` и только с согласия владельца на push. Порядок обязателен:
`engine/v0.1.0` → `console/v0.1.0` → `plugins/cliproxy/v0.1.0`. Тег прокси
`v0.1.0` (корневой модуль `llm-guard`) ставится последним и только по решению
владельца (шаг 4).

## Модули и версии

| Модуль | Тег | Зависит от |
|---|---|---|
| `github.com/andreeyka/llm-guard/engine` | `engine/v0.1.0` | только yaml.v3, x/net, x/text |
| `github.com/andreeyka/llm-guard/console` | `console/v0.1.0` | engine v0.1.0 |
| `github.com/andreeyka/llm-guard/plugins/cliproxy` | `plugins/cliproxy/v0.1.0` + артефакт `.so` | engine v0.1.0, console v0.1.0, CPA SDK v8.1.8 |
| `llm-guard` (прокси, корень) | `v0.1.0`, по решению владельца | engine v0.1.0, console v0.1.0 |

Префикс тега — путь каталога модуля, так Go находит вложенный модуль. v0 —
поверхность ещё меняется.
Версия модуля не равна wire-схеме консоли (`schema=1`) и схеме событий движка
(`EventSchema=1`).

До выпуска модули ссылаются друг на друга через `require … v0.0.0` и `replace`
на соседние каталоги. Внешний потребитель `replace` зависимого модуля не
применяет, поэтому одного тега мало. В выпуске `require` меняется на
опубликованные версии, а `replace` на соседей удаляется. После v0.1.0 так
устроены `console`, `plugins/cliproxy` и корень. **`go.work` остаётся**: в
рабочей копии модули из `use` важнее `require`, и разработка продолжает
собирать соседние каталоги.

## 0. Перед тегами

- Ветка влита в `main`, рабочая копия чистая, `git rev-parse HEAD` = выпускаемый коммит.
- Зелёные проверки на этом коммите (все с `-p 1`):
  - `gofmt -l` пуст; `go vet ./...` и `go test ./...` в `engine`, `console`,
    `plugins/cliproxy` и корне; `go test -tags acceptance ./test/acceptance/`;
  - `go test -race ./...` в каждом модуле;
  - `scripts/check-engine-module.sh` — внешний модуль без replace;
  - `plugins/cliproxy/scripts/e2e.sh` на хосте 0001–0009
    ([docs/plugins/cliproxy.md](plugins/cliproxy.md#развёртывание-с-чистого-checkout)).
- Репозиторий `github.com/andreeyka/llm-guard` приватный: `proxy.golang.org` и
  `sum.golang.org` его не видят. Владелец до шага 1 и каждый потребитель задают:

  ```sh
  export GOPRIVATE=github.com/andreeyka/*   # мимо proxy и sumdb, прямо в git
  gh auth setup-git                          # Go ходит в https://github.com/…, нужен доступ по HTTPS
  # или SSH: git config --global url."git@github.com:".insteadOf https://github.com/
  # или SSH только для текущей оболочки, без глобального конфига:
  # export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.git@github.com:.insteadOf GIT_CONFIG_VALUE_0=https://github.com/
  ```

  Без `GOPRIVATE` `go mod tidy` на шагах 2–3 падает на `verifying go.mod: … sum.golang.org`;
  `go list -m` при этом ещё проходит, потому что не сверяет контрольные суммы.
- Все шаги выполняются одним Go — тем, на котором прогнан стенд (для v0.1.0 —
  1.26.10, например `export GOTOOLCHAIN=go1.26.10`). `console` объявляет
  `go 1.26.0`, и без этого в нём может работать более старый системный Go.
- Выпуск идёт в ветке `release/v0.1.0` от выпускаемого коммита, в `main` — через PR
  (см. «После тегов»). Прямой push в `main` не делается.

## 1. `engine/v0.1.0`

```sh
rev=$(git rev-parse HEAD)
scripts/check-engine-module.sh "$rev"
git tag -a engine/v0.1.0 "$rev" -m "engine v0.1.0"
git switch -c release/v0.1.0 "$rev"
git push origin engine/v0.1.0
# проверка: модуль скачивается из git и сверяется (через proxy его не видно — репозиторий приватный)
(cd "$(mktemp -d)" && GOWORK=off go mod download -json github.com/andreeyka/llm-guard/engine@v0.1.0)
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
git push origin console/v0.1.0   # тег уносит с собой коммит; ветка — в конце шага 3
```

Проверка внешним модулем (с `GOPRIVATE` из шага 0):

```sh
cd "$(mktemp -d)" && printf 'module example.com/consumer\n\ngo 1.26.0\n' > go.mod
GOWORK=off go get 'github.com/andreeyka/llm-guard/console/...@v0.1.0'
GOWORK=off go build github.com/andreeyka/llm-guard/console/...
```

`go get` нужен с `/...`: в корне модуля `console` нет пакета, а `go get` одного
модуля не записывает в `go.sum` зависимости его пакетов, и сборка падает на
`missing go.sum entry`.

## 3. `plugins/cliproxy/v0.1.0`

```sh
cd plugins/cliproxy
go mod edit -require=github.com/andreeyka/llm-guard/engine@v0.1.0 \
            -require=github.com/andreeyka/llm-guard/console@v0.1.0 \
            -dropreplace=github.com/andreeyka/llm-guard/engine \
            -dropreplace=github.com/andreeyka/llm-guard/console
GOWORK=off go mod tidy
GOWORK=off go build ./... && GOWORK=off go test -p 1 ./...
cd ../..
git commit -am "release: plugin requires engine and console v0.1.0"
git tag -a plugins/cliproxy/v0.1.0 -m "plugins/cliproxy v0.1.0"
# артефакт — до push тега: из свежего клона на коммите тега, выход вне дерева
w=$(mktemp -d)
git clone -q --branch plugins/cliproxy/v0.1.0 "$PWD" "$w/src"
(cd "$w/src/plugins/cliproxy" && GOWORK=off scripts/build.sh "$w/llm-guard-v0.1.0.so")
(cd "$w" && sha256sum llm-guard-v0.1.0.so > llm-guard-v0.1.0.so.sha256)
go version -m "$w/llm-guard-v0.1.0.so" | grep -E 'vcs\.(revision|modified)|llm-guard/(engine|console)'
# ожидается: vcs.revision = коммит тега, vcs.modified=false, engine и console v0.1.0
git push origin plugins/cliproxy/v0.1.0 release/v0.1.0
```

Артефакт `.so` прикладывается к GitHub Release тега `plugins/cliproxy/v0.1.0`
вместе с SHA-256 и точными ссылками: версия Go (`go version`), CPA `dbe641f` +
патчи 0001–0009 (tree `332f5eb`), коммит тега. ABI плагина проверен на этих
версиях; другой Go или хост — новый прогон стенда.

Сборка воспроизводима: тот же коммит и Go дают тот же `.so` в любом пути, но
только в чистом клоне на коммите тега, с `GOWORK=off` и выходом вне дерева.
Иначе меняется buildinfo:

- сборка до коммита тега или в грязном дереве (в том числе с неотслеживаемым
  `.so` внутри) несёт другой `vcs.revision` или `vcs.modified=true`;
- с `go.work` зависимости `engine` и `console` записаны как `(devel)`;
- в git worktree (`.git` — файл, а не каталог) Go не вшивает `vcs.*` вовсе.

## 4. Прокси (корень), по решению владельца

```sh
go mod edit -require=github.com/andreeyka/llm-guard/engine@v0.1.0 \
            -require=github.com/andreeyka/llm-guard/console@v0.1.0 \
            -dropreplace=github.com/andreeyka/llm-guard/engine \
            -dropreplace=github.com/andreeyka/llm-guard/console
GOWORK=off go mod tidy && GOWORK=off go build ./... && GOWORK=off go vet ./...
GOWORK=off go test -p 1 ./... && GOWORK=off go test -p 1 -tags acceptance ./test/acceptance/
git commit -am "release: proxy requires engine and console v0.1.0"
git tag -a v0.1.0 -m "llm-guard v0.1.0"
git push origin v0.1.0 release/v0.1.0
```

`replace github.com/lqqyt2423/go-mitmproxy => ./third_party/go-mitmproxy`
остаётся: это транспортный fork внутри приложения, а не соседний модуль.

Путь корневого модуля — `llm-guard`, а не `github.com/andreeyka/llm-guard`,
поэтому тег `v0.1.0` версионирует приложение: прокси собирается из checkout
тега (`go build ./cmd/llm-guard`). `go get` и `go install …@v0.1.0` для него не
работают: мешают и путь модуля, и `replace` на fork. Бинарник из чистого клона
на теге несёт `mod llm-guard v0.1.0` и `vcs.revision` коммита тега.

Тег в корне не мешает потребителям вложенных модулей. Go проверяет корень как
модуль-кандидат для `github.com/andreeyka/llm-guard/...`, но не находит в нём
их пакетов: каталоги со своим `go.mod` в модуль корня не входят. Поэтому Go
берёт `engine/v0.1.0`, `console/v0.1.0` и `plugins/cliproxy/v0.1.0`.

## После тегов: вливание в main

Ветка `release/v0.1.0` вливается в `main` через PR **обычным merge-коммитом**,
не squash и не rebase. В ней коммиты публикации (`go.mod` и `go.sum` модулей
`console`, `plugins/cliproxy` и, если решено, корня) и, если нужно, правки этой
инструкции. Коммиты под тегами должны стать предками `main`: squash или rebase
оставят в `main` копии, а теги — на коммитах вне его истории. Защиты веток в
приватном репозитории на бесплатном плане нет, поэтому прямой push в `main`
технически пройдёт; его не делают.

После вливания `go.work` продолжает собирать соседние каталоги (проверено с
`GOPROXY=off`). Сборка с `GOWORK=off` в `console`, `plugins/cliproxy` и корне
берёт v0.1.0 из git и требует `GOPRIVATE`.

## Проверено в S19 (симуляция)

Шаги 1–4 прогнаны локально без сети и без тегов: копия ветки, файловый
`GOPROXY` с `engine` и `console` v0.1.0 из `git archive`, отдельный
`GOMODCACHE`, `GOWORK=off`. Результат: `console`, `plugins/cliproxy` и корень
собираются от опубликованных версий без `replace`; `build.sh` собрал `.so`
(экспорт только `cliproxy_plugin_init`, `sqlite3_*` — 0). С тем же изменённым
`go.mod` и включённым `go.work` модули по-прежнему берутся из соседних
каталогов. Настоящие `proxy.golang.org` и `sum.golang.org` не проверялись.

## Шаг 0 выпуска (30 ноября 2026, fb60c9e)

Матрица (`gofmt`, `vet`, тесты и `-race` всех модулей, acceptance,
`check-engine-module.sh`) и стенд CPA `dbe641f` + 0001–0009 с `EXPECT=mask`
(14 сценариев) — зелёные. Пробная публикация шла в клоне без `origin`:
приватный путь проверен с `GOPRIVATE` и прямым git (URL подменён на локальный
клон); без `GOPRIVATE` загрузка падает на sumdb. `.so` с тега воспроизводим в
другом клоне.

## Выпуск v0.1.0 (30 ноября 2026)

| Модуль | Тег | Коммит | Контрольная сумма модуля |
|---|---|---|---|
| `engine` | `engine/v0.1.0` | `fb60c9e` (слияние #24) | `h1:xiwZPG1Z7LxM/nV4ALs0HDTdCdmVal5PUb3Mpt43BWQ=` |
| `console` | `console/v0.1.0` | `ec92f20` | `h1:zdNCueAasGcNNqPo/jy4AHzww6A8OovPGjHqACd1pvQ=` |
| `plugins/cliproxy` | `plugins/cliproxy/v0.1.0` | `6778067` | `h1:UMSmeuSxg9u4RTJZJyMAtI6cPsR3hd7+/+G1Upi2i9Y=` |
| корень `llm-guard` (прокси) | `v0.1.0` | `9c12f91` | — (приложение, зависимостью не подключается) |

- `engine` и `console` скачаны через `GOPRIVATE` и git; содержимое модулей
  побайтно совпадает с каталогами на тегах. Внешний модуль собирает
  `console/...` от v0.1.0. `console` и `plugins/cliproxy` с `GOWORK=off` от
  опубликованных версий: tidy, сборка и `go test -p 1` зелёные.
- Артефакт `llm-guard-v0.1.0.so` (GitHub Release `plugins/cliproxy/v0.1.0`):
  SHA-256 `ea063f69373eca96157a370e9519bd36fea2e25806315d2d08e40758272396fc`;
  Go 1.26.10 linux/amd64, `CGO_ENABLED=1`; `vcs.revision=6778067…`,
  `vcs.modified=false`; экспорт только `cliproxy_plugin_init`. Собран дважды в
  свежих клонах по разным путям, хеши совпали.
- Стенд CPA `dbe641f` + 0001–0009 (`EXPECT=mask`, 14 сценариев) прогнан на этом
  же бинарнике: `.so` стенда, собранный из клона тега, совпал с артефактом по
  SHA-256. Утечек нет, исходы сценариев те же, что в шаге 0.
- Корень: тег поставлен по решению владельца отдельным PR после #25. Сборка с
  `GOWORK=off`, `vet`, тесты и acceptance против опубликованных `engine` и
  `console` зелёные. Бинарник из свежего клона на теге несёт
  `mod llm-guard v0.1.0`, `vcs.revision=9c12f91…`, `vcs.modified=false`.
  Потребителя `engine`, `console` и `plugins/cliproxy` проверили дважды: до push
  тега на локальном зеркале и после push на GitHub (`go mod tidy`, сборка,
  `engine@latest`, явные `@v0.1.0`).

## Выпуск v0.1.1 (1 декабря 2026)

Выпуск исправлений по итогам аудита v0.1.0 и независимого ревью (PR #27, merge `631af2a`).

| Модуль | Тег | Коммит | Контрольная сумма модуля |
|---|---|---|---|
| `engine` | `engine/v0.1.1` | `631af2a` (слияние #27) | `h1:PnBYrQJS4o7pmSRzpIEpHXmsy3bLBWLftzog8t6wXYs=` |
| `console` | `console/v0.1.1` | `efac01b` | `h1:2uFXYSmhCjMg+XOqc1XaL+9brRlrtoK8+J24YogVt04=` |
| `plugins/cliproxy` | `plugins/cliproxy/v0.1.1` | `5bbbc0b` | `h1:WrbHZReK5ttzubEE1OMKYwjnsdVNFwZjLq+m2W36UBQ=` |

- `engine`, `console` и `plugins/cliproxy` скачаны через `GOPRIVATE` и git;
  внешний модуль собирает `console/...` от v0.1.1 без `replace`. `console` и
  `plugins/cliproxy` с `GOWORK=off` от опубликованных версий: tidy, сборка и
  `go test -p 1` зелёные.
- Артефакт `llm-guard-v0.1.1.so` (GitHub Release `plugins/cliproxy/v0.1.1`):
  SHA-256 `c73d5ea10bd4b593330d6adb8c834d3b0141d37cb667b22e50b54138626c994d`;
  Go 1.26.10 linux/amd64, `CGO_ENABLED=1`; `vcs.revision=5bbbc0b…`,
  `vcs.modified=false`; экспорт только `cliproxy_plugin_init`, `sqlite3_*`: 0.
  Собран дважды в свежих клонах по разным путям, хеши совпали побайтно.
- Корень (прокси) не тегирован — решение владельца (шаг 4).

## Выпуск v0.1.2 (2 декабря 2026)

Выпуск улучшений журнала метаданных, статусов обменов и опционального сохранения входа в портале (PR #29, merge `443d594`). Модуль `engine` не менялся и остаётся на `engine/v0.1.1`.

| Модуль | Тег | Коммит | Контрольная сумма модуля |
|---|---|---|---|
| `engine` | `engine/v0.1.1` (без изменений) | `631af2a` | `h1:PnBYrQJS4o7pmSRzpIEpHXmsy3bLBWLftzog8t6wXYs=` |
| `console` | `console/v0.1.2` | `443d594` (слияние #29) | `h1:yaG615KRLIqqSJwkjHIgSidylJhBnwR0k4lafApL2pY=` |
| `plugins/cliproxy` | `plugins/cliproxy/v0.1.2` | `dbef753` | `h1:hojG0B8dFkRSukGlbeoQNiFQvaCmPfNBM8DLtrzBKx0=` |

- `console` и `plugins/cliproxy` скачаны через `GOPRIVATE` и git; внешний
  модуль собирает `console/...` от v0.1.2 без `replace`. `console` и
  `plugins/cliproxy` с `GOWORK=off` от опубликованных версий: tidy, сборка и
  `go test -p 1` зелёные.
- Артефакт `llm-guard-v0.1.2.so` (GitHub Release `plugins/cliproxy/v0.1.2`):
  SHA-256 `da9e68ff181b9c5585f73bef1a1a3659aad498211a735024d9759a19d29f8af4`;
  Go 1.26.10 linux/amd64, `CGO_ENABLED=1`; `vcs.revision=dbef753…`,
  `vcs.modified=false`; экспорт только `cliproxy_plugin_init`, `sqlite3_*`: 0.
  Собран дважды в свежих клонах по разным путям, хеши совпали побайтно.
- Корень (прокси) не тегирован — решение владельца (шаг 4); зависимости корня
  обновлены на `engine v0.1.1` и `console v0.1.2`.

## Выпуск v0.2.0 (2 декабря 2026)

Крупный выпуск: движок v3, внешние подписанные rule-set-ы (`.lgr`, Ed25519, strict fail-closed без встроенного fallback; 294 аудированных правила вынесены в `andreeyka/llm-guard-rules`), единый control plane (`console/policystore`, `console/policyctl`, Portal API v2) для обоих хостов и визуальный Web UI v2 без legacy-слоя (PR #33, merge `09dee1a`).

| Модуль | Тег | Коммит | Контрольная сумма модуля |
|---|---|---|---|
| `engine` | `engine/v0.2.0` | `09dee1a` (слияние #33) | `h1:zDSDfTbw/YKx3SPGqk7g/rnSaji6ZQG3H65sMPlxTvc=` |
| `console` | `console/v0.2.0` | `34ed3a4` | `h1:UWnRIRrCGyrpxncJlWM/jIHyeoJah+1r/2PbAJ9qVFE=` |
| `plugins/cliproxy` | `plugins/cliproxy/v0.2.0` | `e4c1412` | `h1:Oso1Xyhl2DN4QgtxAbd8JgcbhLbreIFtohcnMpV/aqE=` |
| корень `llm-guard` (прокси) | `v0.2.0` | `901a06f` | — (приложение, зависимостью не подключается) |

- `engine`, `console` и `plugins/cliproxy` скачаны через `GOPRIVATE` и git до и
  после публикации корневого тега `v0.2.0`; внешний модуль собирает
  `console/...` от v0.2.0 без `replace`. `scripts/check-engine-module.sh` и все
  проверки `GOWORK=off` (tidy, сборка, `vet`, `go test -p 1`, acceptance,
  `third_party/go-mitmproxy`) зелёные.
- Артефакт `llm-guard-v0.2.0.so` (GitHub Release `plugins/cliproxy/v0.2.0`):
  SHA-256 `42a59f37f806da409794478963910d7bf240f72bf0ed66d369815ede5fcb7a07`;
  Go 1.26.10 linux/amd64, `CGO_ENABLED=1`; `vcs.revision=e4c1412…`,
  `vcs.modified=false`; экспорт только `cliproxy_plugin_init`, `sqlite3_*`: 0.
  Собран дважды в свежих клонах по разным путям, хеши совпали побайтно.
- Артефакт `llm-guard-v0.2.0-linux-amd64` (GitHub Release `v0.2.0`):
  SHA-256 `652c547e1177d22945d26cc8dc05f06e5631f7373d1964be3508ea303109345a`;
  Go 1.26.10 linux/amd64, `GOWORK=off`, `-trimpath`; `mod llm-guard v0.2.0`,
  `vcs.revision=901a06f…`, `vcs.modified=false`; `engine v0.2.0`, `console v0.2.0`.
  Собран дважды в свежих клонах по разным путям, хеши совпали побайтно.
- В релизной ветке перед тегом `v0.2.0` добавлен коммит `e3c7f18`: явный
  `Connection: close` при `502` на `CONNECT` в `third_party/go-mitmproxy` (для
  совместимости с Go 1.26.0–1.26.8 при `GOWORK=off`) и удаление ссылки на
  удалённый `bench-masking.sh` из `scripts/run-public.sh selftest`.

## Выпуск v0.3.0 (2 декабря 2026)

Переход на YAML-only rule-sets без внешнего компилятора, `.lgr` и подписей Ed25519 (PR #35, merge `cef36c5`); внешний репозиторий `andreeyka/llm-guard-rules` (`ba25b31`) хранит только YAML-файлы (`rules/*.yaml`, `manifest.yaml`), а валидация и компиляция в память выполняются внутри `llm-guard`. Модуль `engine` не менялся и остаётся на `engine/v0.2.0`.

| Модуль | Тег | Коммит | Контрольная сумма модуля |
|---|---|---|---|
| `engine` | `engine/v0.2.0` (без изменений) | `09dee1a` | `h1:zDSDfTbw/YKx3SPGqk7g/rnSaji6ZQG3H65sMPlxTvc=` |
| `console` | `console/v0.3.0` | `cef36c5` (слияние #35) | `h1:kuvFFSSM/6odQhOCh3Jb9uPkPfLjBT8gl+x7jYx0huc=` |
| `plugins/cliproxy` | `plugins/cliproxy/v0.3.0` | `6b6dd9e` | `h1:PuvTPwk0kh8VPtIM5FvqC/Vw/k6GApIyw67XCzSBs6U=` |
| корень `llm-guard` (прокси) | `v0.3.0` | `1f9f629` | — (приложение, зависимостью не подключается) |

- `console` и `plugins/cliproxy` скачаны через `GOPRIVATE` и git до и после
  публикации корневого тега `v0.3.0`; внешний модуль собирает `console/...` от
  v0.3.0 без `replace`. Все проверки `GOWORK=off` (tidy, сборка, `vet`,
  `go test -p 1`, acceptance) зелёные.
- Артефакт `llm-guard-v0.3.0.so` (GitHub Release `plugins/cliproxy/v0.3.0`):
  SHA-256 `11a07a6cff4393c1f86384aa6b408e69d6b15e385ad30f76a89a39a364de10c1`;
  Go 1.26.10 linux/amd64, `CGO_ENABLED=1`; `vcs.revision=6b6dd9e…`,
  `vcs.modified=false`; экспорт только `cliproxy_plugin_init`, `sqlite3_*`: 0.
  Собран дважды в свежих клонах по разным путям, хеши совпали побайтно.
- Артефакт `llm-guard-v0.3.0-linux-amd64` (GitHub Release `v0.3.0`):
  SHA-256 `167419e9f9dd47bdfd6be518e02dadf2b1c3a4a0ce55f5f24fe8a8e87d8a54fc`;
  Go 1.26.10 linux/amd64, `GOWORK=off`, `-trimpath`; `mod llm-guard v0.3.0`,
  `vcs.revision=1f9f629…`, `vcs.modified=false`; `engine v0.2.0`, `console v0.3.0`.
  Собран дважды в свежих клонах по разным путям, хеши совпали побайтно.

## Выпуск v0.4.0 (3 декабря 2026)

Маскирование по правилам вместо глобального стиля (PR #37, merge `f814b4e`): каждое правило маскирует по своему `mask` (`token`, `alias`, `redact`), схема каталога только v4 с YAML `datasets` и правилами `lexicon`; консоль наслаивает `group_masks`/`rule_masks` как действия (с TTL), глобальные `mask_style`/`alias_domain` удалены (замена — `bootstrap.group_masks`, например `{'*': alias}`); новые операции `rules.group_mask`, `rules.mask`, `rules.detail`, `rules.playground`. Изменились все три модуля.

| Модуль | Тег | Коммит | Контрольная сумма модуля |
|---|---|---|---|
| `engine` | `engine/v0.4.0` | `f814b4e` (слияние #37) | `h1:vAwnnDEKorO8i1mTmcXxNjQ3QbaAOcEYm89yK3qtNfw=` |
| `console` | `console/v0.4.0` | `d7d799d` | `h1:a0fAv2eLTdmp8YWnZZuWSsioXOXa1PBI5Im5mddmOUg=` |
| `plugins/cliproxy` | `plugins/cliproxy/v0.4.0` | `2e9cd4f` | `h1:6AH6CewHncYu6eCsu8DEsfN7EUnwMauIX5K1YzCgFos=` |
| корень `llm-guard` (прокси) | `v0.4.0` | `b8056bb` | — (приложение, зависимостью не подключается) |

- `engine`, `console` и `plugins/cliproxy` скачаны через `GOPRIVATE` и git до и
  после публикации корневого тега `v0.4.0`; внешний модуль собирает
  `console/...` от v0.4.0 без `replace`. `scripts/check-engine-module.sh` и все
  проверки `GOWORK=off` (tidy, сборка, `vet`, `go test -p 1`, acceptance)
  зелёные.
- `scripts/check-engine-module.sh` запускается **без** `GOPRIVATE`: с ним Go
  идёт мимо файлового `GOPROXY` скрипта прямо в git и подставляет
  опубликованный `engine` вместо проверяемой ревизии (ошибки вида
  `unknown field … in struct literal`).
- Плагин (GitHub Release `plugins/cliproxy/v0.4.0`) собран workflow
  `release-plugin.yml` (Go 1.26.10, `GOWORK=off`, двойная сборка в клонах по
  разным путям): `llm-guard-v0.4.0.so` = `llm-guard-v0.4.0-linux-amd64.so`
  SHA-256 `88f46a49eb7e5a13678b74631f34d72c421c3c7d88ac226c99df1a79655297a2`,
  `llm-guard-v0.4.0-darwin-arm64.dylib`
  `88e6dba9b510d88f23576f7194f827cc61cdaccd44d5232f5dcc60723a969bfa`,
  `llm-guard-v0.4.0-darwin-amd64.dylib`
  `dd338beda06c1cc5b1b815e100d545600880fe202f6133b8d9ad4b2b00676365`;
  `vcs.revision=2e9cd4f…`, `vcs.modified=false`, `engine v0.4.0`, `console v0.4.0`.
  Локальная сборка `scripts/build.sh` на `am` (gcc 15.2) дала другой, но тоже
  воспроизводимый `.so` (SHA-256 `8d866814…2b9d4e6`, побайтно совпал в двух
  клонах; экспорт только `cliproxy_plugin_init`, `sqlite3_*`: 0) с
  идентичным buildinfo: разница только в C-коде SQLite от другой версии gcc.
  В отличие от v0.3.0, в релизе лежит сборка CI.
- Артефакт `llm-guard-v0.4.0-linux-amd64` (GitHub Release `v0.4.0`):
  SHA-256 `86696e91f7b8f1e80d1dffe186a80a7d221646ce6efc38a27dba6c4314197fc7`;
  Go 1.26.10 linux/amd64, `GOWORK=off`, `-trimpath`; `mod llm-guard v0.4.0`,
  `vcs.revision=b8056bb…`, `vcs.modified=false`; `engine v0.4.0`, `console v0.4.0`.
  Собран дважды в свежих клонах по разным путям, хеши совпали побайтно.

## Выпуск v0.5.0 (3 декабря 2026)

Защита телеметрии агентов (zero-dep OTLP v1 Protobuf/gRPC, флаг `telemetry: true`, политика `telemetry: mask | drop | block`, тихий sinkhole и статус `dropped`), поддержка Google Antigravity (`v1internal`), JSON-массивы верхнего уровня в `WireFormatJSON`, проброс HTTP/2 Trailers в `go-mitmproxy`, переключение режимов в Playground, упрощённое подключение rule-sets, исправление scoped-исключений и настраиваемые телефонные алиасы (PR #39–#43, merge `b04ace9`). Изменились все три модуля и прокси.

| Модуль | Тег | Коммит | Контрольная сумма модуля |
|---|---|---|---|
| `engine` | `engine/v0.5.0` | `b04ace9` (слияние #43) | `h1:J9rpOUu5/iLC3PB3nm1XZZrIEwES86gDozNBqz1FSqY=` |
| `console` | `console/v0.5.0` | `7c09206` | `h1:zEhwV72HwG8EMR9gS4g+Ht/nuAT0gsylgAWbsp/JLWk=` |
| `plugins/cliproxy` | `plugins/cliproxy/v0.5.0` | `1abc552` | `h1:dECZQeYoHANBNHa8e0cIgdl+F5NJ7x/XglkLiM7jxqg=` |
| корень `llm-guard` (прокси) | `v0.5.0` | `9c54c1d` | — (приложение, зависимостью не подключается) |

- `engine`, `console` и `plugins/cliproxy` скачаны через `GOPRIVATE` и git; внешний
  модуль собирает `console/...` от v0.5.0 без `replace`. `scripts/check-engine-module.sh`
  (без `GOPRIVATE`) и все проверки `GOWORK=off` (tidy, сборка, `vet`, `go test -p 1`,
  acceptance) зелёные.
- Плагин (GitHub Release `plugins/cliproxy/v0.5.0`) собран workflow
  `release-plugin.yml` (Go 1.26.10, `GOWORK=off`, двойная сборка в клонах по
  разным путям): `llm-guard-v0.5.0.so` = `llm-guard-v0.5.0-linux-amd64.so`
  SHA-256 `68cd647d201057ac15d1a69654503ea35e14e05455e0f7454e430d552382c5a1`,
  `llm-guard-v0.5.0-darwin-arm64.dylib`
  `2405c2b457a796645d94b30d47ec7f63becb10eef96dcb061074bba5405b3dac`,
  `llm-guard-v0.5.0-darwin-amd64.dylib`
  `ac63d0de8f72e28b5a2000074badccd04a3af82123eb01a7d971838c5bf05d8e`;
  `vcs.revision=1abc552…`, `vcs.modified=false`, `engine v0.5.0`, `console v0.5.0`.
- Артефакт `llm-guard-v0.5.0-linux-amd64` (GitHub Release `v0.5.0`):
  SHA-256 `fc824f183844909786dfa2687fb080219e617be39c6c8d12b33dec0463dca371`;
  Go 1.26.10 linux/amd64, `GOWORK=off`, `-trimpath`; `mod llm-guard v0.5.0`,
  `vcs.revision=9c54c1d…`, `vcs.modified=false`; `engine v0.5.0`, `console v0.5.0`.
  Собран дважды в свежих клонах по разным путям, хеши совпали побайтно.

## Выпуск v0.6.0 (4 декабря 2026)

Упрощение модели политик без legacy (удалены `PolicyRouter`, `Profiles`, `engine.Mode`, `ForwardObserved`, TTL, ревизии/diff/rollback, `EvaluateDraft`/`EvaluatePrivateCopy`; добавлены `Event.RedactedFindings`, `bootstrap.group_actions`, 3-уровневый резолвер правил и `policystore` `SchemaVersion = 2`), редизайн общей консоли Web UI в палитре Zinc (светлая/тёмная темы, `Обмены`, Master-Detail `Правила`, `Проверка`, `Настройки`, безопасная зона во встроенном CLIProxy MC) и CI-сборка MITM-прокси под macOS Apple Silicon (`darwin/arm64`), macOS Intel (`darwin/amd64`) и Linux (`linux/amd64`) (PR #46, merge `897b95a`). Изменились все три модуля и прокси.

> **Breaking change (`SchemaVersion = 2`):** формат `policy.db` обновлён без обратной совместимости с v1; перед обновлением необходимо удалить старый `policy.db`, чтобы он пересоздался из конфигурации.

> **Breaking change (удалён `bootstrap.mode`):** глобального режима больше нет ни в прокси, ни в плагине. Замена: `observe` → `bootstrap.group_actions: {'*': observe}`, `redact` → `bootstrap.group_masks: {'*': redact}`; `mask` — поведение по умолчанию, ключ просто удалите. Прокси с этим ключом не запускается (неизвестный ключ). Плагин v0.6.0 отказывает во всём трафике с `config_invalid` и не сообщает причину ни в логе, ни в статусе (issue #48). Исправлено в v0.6.1: причина пишется в лог хоста CPA и в поле `config_errors` статуса.

| Модуль | Тег | Коммит | Контрольная сумма модуля |
|---|---|---|---|
| `engine` | `engine/v0.6.0` | `897b95a` (слияние #46) | `h1:3ksrXR7lUwfrJQt9VZ10gO8/eygqoxq8YuYKHsY3V3Y=` |
| `console` | `console/v0.6.0` | `b97030a` | `h1:9fh45MwViOy8TuVQUqGFynWc0xzzIIqyTZ0KLDXgpGs=` |
| `plugins/cliproxy` | `plugins/cliproxy/v0.6.0` | `8e7d2f3` | `h1:iw6ihqnv3b/lzjHEZsnjnxGL7my9RC2YKCxvQlQ/jF8=` |
| корень `llm-guard` (прокси) | `v0.6.0` | `b7c2071` | — (приложение, зависимостью не подключается) |

- `engine`, `console` и `plugins/cliproxy` скачаны через `GOPRIVATE` и git; внешний
  модуль собирает `console/...` от v0.6.0 без `replace`. `scripts/check-engine-module.sh`
  (без `GOPRIVATE`) и все проверки `GOWORK=off` (tidy, сборка, `vet`, `go test -p 1`,
  acceptance) зелёные.
- В релизной ветке перед тегом `v0.6.0` добавлен коммит `c1dfb5f`: workflow
  `.github/workflows/release-proxy.yml` для воспроизводимой сборки и публикации
  бинарников MITM-прокси на `macos-15` (`darwin/arm64`, `darwin/amd64`) и
  `ubuntu-24.04` (`linux/amd64`).
- Плагин (GitHub Release `plugins/cliproxy/v0.6.0`) собран workflow
  `release-plugin.yml` (Go 1.26.10, `GOWORK=off`, двойная сборка в чистых клонах):
  - `llm-guard-v0.6.0-darwin-arm64.dylib` (Apple Silicon) — SHA-256 `c3711f8f228cccabbd8d0ba269ed477ee7f3d65574e7b8217d1351022485c9d3` (`llm-guard_0.6.0_darwin_arm64.zip`: `43a67a07d91fb8d2677f56f0f8dbb690d9c45e10b87407e0eed310beae8b2369`);
  - `llm-guard-v0.6.0-darwin-amd64.dylib` (macOS Intel) — SHA-256 `5ba9d7e113efebe91482974eee1587a8fab3ddbf67971ad10eebeb80a7723972` (`llm-guard_0.6.0_darwin_amd64.zip`: `ef4bccc7d6c31a28aca48a75163bfab15050c3945e1e14eec21200474c95af3c`);
  - `llm-guard-v0.6.0.so` = `llm-guard-v0.6.0-linux-amd64.so` — SHA-256 `581694951bf9069040880c778cee6b94b0f61c1ecdd6184b8e5e99aa5bed3315` (`llm-guard_0.6.0_linux_amd64.zip`: `8118af24e54b3b058863dc1e1bd657d81156dc51d09c7c3110d62a15d7328110`);
  - `vcs.revision=8e7d2f3…`, `vcs.modified=false`, `engine v0.6.0`, `console v0.6.0`, экспорт только `cliproxy_plugin_init`, `sqlite3_*`: 0.
- Прокси (GitHub Release `v0.6.0`) собран workflow `release-proxy.yml`
  (Go 1.26.10, `GOWORK=off`, `-trimpath`, `CGO_ENABLED=1`, двойная сборка в чистых клонах):
  - `llm-guard-v0.6.0-darwin-arm64` (Apple Silicon) — SHA-256 `cbabd23df38493e9f8192d00ac87fa430b7f415712d2e9ce6bc8e25e0afff4a5` (`llm-guard_0.6.0_darwin_arm64.zip`: `17d6e06dafa148ffd89a397dad97ad686804d677426658a60723a7624e77215f`);
  - `llm-guard-v0.6.0-darwin-amd64` (macOS Intel) — SHA-256 `fdd5fb5b19e1a70600c2bb7423a303ea15ee4331a54ba834a92d8b29ee368790` (`llm-guard_0.6.0_darwin_amd64.zip`: `8ddac67c5d477eb4088e56dce7a34c3adca4a821def1c5d77c52177334b856da`);
  - `llm-guard-v0.6.0-linux-amd64` — SHA-256 `3bb166084f2c349837e1d3ef8af0e39ae5d406d0e0eb35ffd3ea71ec4305b4e3` (`llm-guard_0.6.0_linux_amd64.zip`: `8d7ba8805d4bc097fbf8be589326e0bcc64d1c45c82dff5476fe56b46cf20e76`);
  - `mod llm-guard v0.6.0`, `vcs.revision=b7c2071…`, `vcs.modified=false`, `engine v0.6.0`, `console v0.6.0`.

## Выпуск v0.6.1 (7 декабря 2026)

Исправления безопасности и диагностики без новых возможностей (PR #49, merge `8ec4d7b`, и PR #50, merge `4745d9e`):
- загрузка каталога rule-set-ов (`POST rulesets/manifest`) требует права `edit`;
- плагин пишет причину `config_invalid` в лог хоста CPA и в поле статуса `config_errors` (#48);
- в ошибках конфигурации плагина, проверки подписок и загрузки rule-set-ов больше нет настроенных значений: ни токена, по ошибке вставленного в `token_env` или `id`, ни query-строки, фрагмента и имени пользователя в URL, ни значения YAML под явным или собственным тегом и в ссылке на якорь.

Модуль `engine` не менялся и остаётся на `engine/v0.6.0`.

> **Безопасность:** в v0.6.0 и раньше `POST rulesets/manifest` требовал только `read`. Это право по умолчанию получает консоль, делегированная в CPA Management Center (`portal.scopes: [read]`). Читатель мог указать в `token_env` имя любой переменной окружения процесса CPA и свой URL, и плагин отправлял её значение туда как `Authorization: Bearer`. Если такая консоль была доступна недоверенным пользователям, смените секреты из окружения CPA. Если токен когда-либо вставлялся в `token_env` вместо имени переменной, отзовите его: он мог остаться в stderr прокси, в `last_error` кеша rule-set-ов и в списке наборов портала.

| Модуль | Тег | Коммит | Контрольная сумма модуля |
|---|---|---|---|
| `engine` | `engine/v0.6.0` (без изменений) | `897b95a` | `h1:3ksrXR7lUwfrJQt9VZ10gO8/eygqoxq8YuYKHsY3V3Y=` |
| `console` | `console/v0.6.1` | `4745d9e` (слияние #50) | `h1:4YQBqEtHRbeyKmkTHXPAqJr9g1+r8vp4Ag6LcyNnkiU=` |
| `plugins/cliproxy` | `plugins/cliproxy/v0.6.1` | `94716a3` | `h1:k9GWxAxw7KLUrqqWSxTFgaL6lzZO3q7P31jZYiFOjtE=` |
| корень `llm-guard` (прокси) | `v0.6.1` | `8ca3eab` | — (приложение, зависимостью не подключается) |

- `console` и `plugins/cliproxy` скачаны через `GOPRIVATE` и git; внешний модуль собирает
  `console/...` от v0.6.1 без `replace`. `console`, `plugins/cliproxy` и корень с `GOWORK=off`
  от опубликованных версий (tidy, сборка, `vet`, `go test -p 1`, acceptance) зелёные.
- Матрица на `4745d9e` (всё с `-p 1`) зелёная: `gofmt`, `vet` четырёх модулей и fork, тесты,
  acceptance, нагрузочные тесты, `scripts/check-engine-module.sh`, сборка `.so` с единственным
  экспортом, `-race` всех модулей. Корневой пакет `engine` под `-race` прогнан четырьмя
  процессами: целиком его на загруженной машине дважды убивал OOM (гонок не найдено).
- Стенд CPA `dbe641f` + 0001–0009 (`EXPECT=mask`) прогнан с локальным rule-set `core-secrets`
  из `andreeyka/llm-guard-rules` (`316a201`), все проверки зелёные, утечек нет.
  `plugins/cliproxy/scripts/e2e.sh` не подключает rule-sets: без них плагин с v0.2.0 отказывает
  во всём трафике (`no enabled rule-set`), поэтому стенд в исходном виде не проходит.
- Плагин (GitHub Release `plugins/cliproxy/v0.6.1`) собран workflow `release-plugin.yml`
  (Go 1.26.10, `GOWORK=off`, двойная сборка в чистых клонах; все три пары совпали побайтно):
  - `llm-guard-v0.6.1-darwin-arm64.dylib` (Apple Silicon) — SHA-256 `889d94314a170e806e005e0591155350bcfa2eed090afcd30ff74ef6740ed109` (`llm-guard_0.6.1_darwin_arm64.zip`: `07eaec0d7c4c4381c43b6c69b67868b3efe0af79317cb632f4a5cf767aed19de`);
  - `llm-guard-v0.6.1-darwin-amd64.dylib` (macOS Intel) — SHA-256 `fbc3463c528b95aaefef62736e80bb647c6645d6eeec092c0d1e983dd921fb7c` (`llm-guard_0.6.1_darwin_amd64.zip`: `ea5659fa6182e289b55585962aa6e4d413a5443563d4128c337ed00a65cafe78`);
  - `llm-guard-v0.6.1.so` = `llm-guard-v0.6.1-linux-amd64.so` — SHA-256 `f6e431262ac2b92b50b0694ad86ad33b619608eb9998c52343d09aaffd58561e` (`llm-guard_0.6.1_linux_amd64.zip`: `360e9707280f32e7c476dfeecd0468e6a742ea2f338d2f2494f47b23b78da650`);
  - `vcs.revision=94716a3…`, `vcs.modified=false`, `engine v0.6.0`, `console v0.6.1`, экспорт только `cliproxy_plugin_init`, `sqlite3_*`: 0. Локальная сборка из клона тега (gcc 15.2) даёт другой SHA-256 (`66968be1…`) с тем же buildinfo.
- Прокси (GitHub Release `v0.6.1`) собран workflow `release-proxy.yml`
  (Go 1.26.10, `GOWORK=off`, `-trimpath`, `CGO_ENABLED=1`, двойная сборка в чистых клонах;
  `linux/amd64` и `darwin/amd64` совпали побайтно, для `darwin/arm64` workflow предупредил о
  расхождении между путями сборки (метаданные тулчейна), как и в v0.6.0):
  - `llm-guard-v0.6.1-darwin-arm64` (Apple Silicon) — SHA-256 `4d3df683efa7a9b5bd7ff7655d68950b80dcd2d4d0bbdc1417a0f56739fad7ed` (`llm-guard_0.6.1_darwin_arm64.zip`: `2da3bbb8d9264d45805a16c42bffa51d56bc9db5b9fc09772be6ca5a50badf11`);
  - `llm-guard-v0.6.1-darwin-amd64` (macOS Intel) — SHA-256 `aff77c91f43a841310b4667f8798d2058f63e0287533c0dbbb27136ec5b04b76` (`llm-guard_0.6.1_darwin_amd64.zip`: `64ea76d1e243273276ee6b4e992303b7ef074e331b6c89683a6826f31f0a224f`);
  - `llm-guard-v0.6.1-linux-amd64` — SHA-256 `7ed8b4a4dd03a0eb565ac28af57ca1b88347e6997070e72710e0fc621ef8d53c` (`llm-guard_0.6.1_linux_amd64.zip`: `c91a894ac2e861417d42c859a028318aaa196dc866a0c41c880ce5b1cca3deab`);
  - `mod llm-guard v0.6.1`, `vcs.revision=8ca3eab…`, `vcs.modified=false`, `engine v0.6.0`, `console v0.6.1`.

## Если что-то пошло не так

Опубликованный тег не переносится и не удаляется: его контрольная сумма уже в
`go.sum` и кешах модулей потребителей (у публичного репозитория — ещё в proxy и
sumdb). Исправление — следующая версия (`v0.1.1`). Если тег ещё не отправлен,
его можно удалить локально (`git tag -d`).
