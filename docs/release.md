# Release

How to release a new version of the `llm-guard` modules. For the release
history and per-version changes, see [CHANGELOG.md](../CHANGELOG.md).

Below, `X.Y.Z` is the version being released, and `E.E.E` and `C.C.C` are the
`engine` and `console` versions it depends on. Tags are created after the
merge into `main`, and only with the owner's consent to push.

## Modules and tags

| Module | Tag | Depends on | Artifacts |
| --- | --- | --- | --- |
| `github.com/andreeyka/llm-guard/engine` | `engine/vX.Y.Z` | yaml.v3, x/net, x/text | — |
| `github.com/andreeyka/llm-guard/console` | `console/vX.Y.Z` | `engine` | — |
| `github.com/andreeyka/llm-guard/plugins/cliproxy` | `plugins/cliproxy/vX.Y.Z` | `engine`, `console`, CPA SDK v8.1.8 | `.so` and `.dylib` from [release-plugin.yml](../.github/workflows/release-plugin.yml) |
| `llm-guard` (proxy, root) | `vX.Y.Z` | `engine`, `console` | binaries from [release-proxy.yml](../.github/workflows/release-proxy.yml) |

- The tag prefix is the module's directory path; this is how Go finds a nested
  module.
- Module versions are independent: a module with no changes gets no new tag
  and stays on its previous version (for example, `engine/v0.6.0` in release
  v0.6.1).
- The tag order is mandatory and follows the dependency graph:
  `engine` → `console` → `plugins/cliproxy` → root.
- Versions follow [SemVer](https://semver.org/spec/v2.0.0.html). While the
  major version is `0`, a minor version may break compatibility; such changes
  are marked in the CHANGELOG as **Breaking**.
- The module version is not the same as the console wire schema (`schema=1`)
  or the engine event schema (`EventSchema=1`).

Modules reference each other through `require` on published versions, without
`replace`. **`go.work` stays in the repository**: in a working copy, modules
listed in `use` take precedence over `require`, so development builds the
neighboring directories, while an external consumer and a build with
`GOWORK=off` use the published versions.

## 0. Preparation

- The changes are merged into `main`, the working copy is clean, and
  `git rev-parse HEAD` is the commit being released.
- The check matrix is green on this commit (everything with `-p 1`):
  - `gofmt -l` is empty; `go vet ./...` and `go test ./...` pass in `engine`,
    `console`, `plugins/cliproxy`, the root, and `third_party/go-mitmproxy`;
  - `go test -tags acceptance ./test/acceptance/` in the root;
  - `go test -race ./...` in each module;
  - `scripts/check-engine-module.sh`: an external module without `replace`.
    Run the script **without** `GOPRIVATE`: with it, Go bypasses the script's
    file-based `GOPROXY`, goes directly to git, and substitutes the published
    `engine` for the revision under test (errors such as
    `unknown field … in struct literal`);
  - `plugins/cliproxy/scripts/e2e.sh` on the patched CPA
    ([docs/plugins/cliproxy.md](plugins/cliproxy.md#deploying-from-a-clean-checkout)).
- `CHANGELOG.md`: the `[Unreleased]` section is renamed to
  `[X.Y.Z] - YYYY-MM-DD` and lists the module tags.
- The `github.com/andreeyka/llm-guard` repository is private:
  `proxy.golang.org` and `sum.golang.org` cannot see it. The owner and every
  consumer set:

  ```sh
  export GOPRIVATE=github.com/andreeyka/*   # bypass the proxy and sumdb, go straight to git
  gh auth setup-git                          # Go fetches https://github.com/…, HTTPS access is required
  # or SSH: git config --global url."git@github.com:".insteadOf https://github.com/
  ```

  Without `GOPRIVATE`, `go mod tidy` fails with
  `verifying go.mod: … sum.golang.org`; `go list -m` still succeeds because it
  does not verify checksums.
- Run all steps with a single Go version, the same one as in the release
  workflow (`export GOTOOLCHAIN=go1.26.10`). `console` declares `go 1.26.0`,
  and without this setting an older system Go may run in it.
- The release happens on a `release/vX.Y.Z` branch created from the commit
  being released; it returns to `main` through a PR (see
  [Merging into main](#5-merging-into-main)). Do not push directly to `main`.

## 1. `engine/vX.Y.Z`

Only if `engine` has changed since the previous tag.

```sh
rev=$(git rev-parse HEAD)
scripts/check-engine-module.sh "$rev"
git tag -a engine/vX.Y.Z "$rev" -m "engine vX.Y.Z"
git switch -c release/vX.Y.Z "$rev"
git push origin engine/vX.Y.Z
# check: the module downloads from git and its checksum verifies
(cd "$(mktemp -d)" && GOWORK=off go mod download -json github.com/andreeyka/llm-guard/engine@vX.Y.Z)
```

## 2. `console/vX.Y.Z`

The publishing commit changes only `console/go.mod` and `console/go.sum`:

```sh
cd console
go mod edit -require=github.com/andreeyka/llm-guard/engine@vE.E.E
GOWORK=off go mod tidy
GOWORK=off go build ./... && GOWORK=off go test -p 1 ./...
cd ..
git commit -am "release: console requires engine vE.E.E"
git tag -a console/vX.Y.Z -m "console vX.Y.Z"
git push origin console/vX.Y.Z   # the tag carries the commit with it; the branch is pushed at the end of step 4
```

If `engine` has not changed, `go.mod` already references the right version:
create the tag on the commit being released, without a publishing commit.

Check with an external module (with `GOPRIVATE` from step 0):

```sh
cd "$(mktemp -d)" && printf 'module example.com/consumer\n\ngo 1.26.0\n' > go.mod
GOWORK=off go get 'github.com/andreeyka/llm-guard/console/...@vX.Y.Z'
GOWORK=off go build github.com/andreeyka/llm-guard/console/...
```

`go get` needs `/...`: the `console` module root has no package, and `go get`
of a module alone does not write its packages' dependencies to `go.sum`, so the
build fails with `missing go.sum entry`.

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

Pushing the tag triggers [release-plugin.yml](../.github/workflows/release-plugin.yml).
The workflow builds the plugin for `linux/amd64`, `darwin/arm64`, and
`darwin/amd64` twice, in two clean clones at different paths, compares the
builds byte for byte, verifies that `cliproxy_plugin_init` is the only export,
and publishes a GitHub Release with the files, archives, and SHA-256 sums.

After publishing, verify the artifact:

```sh
gh release download plugins/cliproxy/vX.Y.Z -p 'llm-guard-vX.Y.Z-linux-amd64.so*' -D /tmp/rel
(cd /tmp/rel && sha256sum -c llm-guard-vX.Y.Z-linux-amd64.so.sha256)
go version -m /tmp/rel/llm-guard-vX.Y.Z-linux-amd64.so | grep -E 'vcs\.(revision|modified)|llm-guard/(engine|console)'
# expected: vcs.revision = the tagged commit, vcs.modified=false, the right engine and console versions
```

The build is reproducible only when it runs in a clean clone at the tagged
commit, with `GOWORK=off` and output outside the tree. Otherwise, the
buildinfo changes:

- a build before the tagged commit or in a dirty tree (including one with an
  untracked `.so` inside) carries a different `vcs.revision` or
  `vcs.modified=true`;
- with `go.work`, the `engine` and `console` dependencies are recorded as
  `(devel)`;
- in a git worktree (where `.git` is a file, not a directory), Go does not
  embed `vcs.*` at all.

A local `scripts/build.sh` build with a different gcc produces a different
SHA-256 with the same buildinfo: the SQLite C code differs. The release ships
the CI build.

## 4. Proxy (root)

```sh
go mod edit -require=github.com/andreeyka/llm-guard/engine@vE.E.E \
            -require=github.com/andreeyka/llm-guard/console@vC.C.C
GOWORK=off go mod tidy && GOWORK=off go build ./... && GOWORK=off go vet ./...
GOWORK=off go test -p 1 ./... && GOWORK=off go test -p 1 -tags acceptance ./test/acceptance/
git commit -am "release: proxy requires console vC.C.C"
git tag -a vX.Y.Z -m "llm-guard vX.Y.Z"
git push origin vX.Y.Z release/vX.Y.Z
```

Pushing the tag triggers [release-proxy.yml](../.github/workflows/release-proxy.yml):
a reproducible build (`GOWORK=off`, `-trimpath`) for `linux/amd64`,
`darwin/arm64`, and `darwin/amd64`, and a GitHub Release with the binaries and
SHA-256 sums.

`replace github.com/lqqyt2423/go-mitmproxy => ./third_party/go-mitmproxy`
stays: it is a transport fork inside the application, not a neighboring
module.

The root module path is `llm-guard`, not `github.com/andreeyka/llm-guard`, so
the `vX.Y.Z` tag versions the application: the proxy is built from a checkout
of the tag (`go build ./cmd/llm-guard`). `go get` and `go install …@vX.Y.Z` do
not work for it: both the module path and the `replace` on the fork get in the
way.

A tag in the root does not affect consumers of the nested modules. Go checks
the root as a candidate module for `github.com/andreeyka/llm-guard/...` but
does not find their packages in it: directories with their own `go.mod` are
not part of the root module.

## 5. Merging into main

Merge the `release/vX.Y.Z` branch into `main` through a PR with a **regular
merge commit**, not squash or rebase. The branch contains the publishing
commits (`go.mod` and `go.sum`) and the `CHANGELOG.md` entry. The tagged
commits must become ancestors of `main`: squash or rebase would leave copies in
`main` and the tags on commits outside its history.

After the merge, `go.work` keeps building the neighboring directories. A build
with `GOWORK=off` in `console`, `plugins/cliproxy`, and the root uses the
published versions from git and requires `GOPRIVATE`.

## If something goes wrong

A published tag is never moved or deleted: its checksum is already in
consumers' `go.sum` files and module caches. The fix is the next patch
version. If the tag has not been pushed yet, you can delete it locally
(`git tag -d`).
