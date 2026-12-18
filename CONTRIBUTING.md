# Contributing

Thank you for helping `llm-guard`. This guide explains how to set up the
environment, check your changes, and prepare a PR. Do not report
vulnerabilities through issues; follow [SECURITY.md](SECURITY.md) instead.

## Contents

- [Environment](#environment)
- [Repository layout](#repository-layout)
- [Checks](#checks)
- [Change principles](#change-principles)
- [Commits and PRs](#commits-and-prs)
- [Documentation](#documentation)

## Environment

- Go **1.26.10**, the same version as in `go.work` and the release workflow.
  You can pin it with `export GOTOOLCHAIN=go1.26.10`.
- `gcc` for cgo: the CLIProxyAPI plugin and the journal use SQLite.
- For access to the private modules and rule-sets:

  ```sh
  export GOPRIVATE=github.com/andreeyka/*
  gh auth setup-git
  export LLM_GUARD_RULES_TOKEN=<GitHub token with read access to llm-guard-rules>
  ```

- Node.js and Playwright, only for the [browser tests of the portal](docs/console/browser-tests.md).

Running the proxy locally is described in the [README](README.md#quick-start)
and in [docs/running.md](docs/running.md#local).

## Repository layout

The repository consists of four Go modules tied together by `go.work`:

| Directory | Module | Contract |
| --- | --- | --- |
| `engine/` | masking engine, pure Go with no cgo and no network | [docs/engine/contract.md](docs/engine/contract.md) |
| `console/` | control plane, journal, portal, and Web UI | [docs/console/contract.md](docs/console/contract.md) |
| `plugins/cliproxy/` | c-shared plugin for CLIProxyAPI | [docs/plugins/cliproxy.md](docs/plugins/cliproxy.md) |
| root | HTTP(S) proxy `cmd/llm-guard` | [docs/configuration.md](docs/configuration.md) |

`third_party/go-mitmproxy` is a modified copy of go-mitmproxy; all differences
from upstream are described in [GUARD-PATCH.md](third_party/go-mitmproxy/GUARD-PATCH.md).

The modules' public API is described in the contracts. A change in behavior
that consumers can observe updates the contract in the same PR.

## Checks

Run the tests in each module separately. The `-p 1` flag limits parallel
builds: the engine and cgo tests are heavy.

```sh
gofmt -l $(git ls-files '*.go')        # empty

for m in engine console plugins/cliproxy . third_party/go-mitmproxy; do
  (cd "$m" && go vet ./... && go test -p 1 ./...)
done

go test -p 1 -tags acceptance ./test/acceptance/   # proxy acceptance tests
scripts/check-engine-module.sh                     # engine builds as an external module
```

Before a release, `go test -race ./...` in each module and the CPA test bench
(`plugins/cliproxy/scripts/e2e.sh`) are also run; the full matrix is in
[docs/release.md](docs/release.md#0-preparation).

New behavior comes with a test. A bug fix comes with a test that fails
without the fix.

## Change principles

- **Fail-closed.** If a request cannot be reliably masked, it is not sent to
  the provider. Any new path that passes traffic through without masking must
  be explicit and disabled by default.
- **Data decisions belong in rules.** What counts as a secret or personal data
  is decided by YAML rules and named registries (checks, boundaries, macros,
  structures), not by special cases in Go parsers.
- **Secrets stay out of logs and errors.** Error messages do not quote
  configured values, tokens, URLs with credentials, or request bodies.
- **A simple model beats compatibility.** While the major version is `0`,
  breaking changes are acceptable if they make the model simpler. Mark them in
  [CHANGELOG.md](CHANGELOG.md) as **Breaking** with migration instructions.

## Commits and PRs

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```text
<type>(<scope>): <what was done, in the imperative mood>
```

- Types: `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `ci`, `style`,
  `chore`, `release`.
- Scopes: `engine`, `console`, `cliproxy`, `proxy`, `guard`, `ui`, `mitm`,
  `rules`, and others named after the package.
- Mark a breaking change with `!` after the scope (`feat(engine)!: …`) and
  describe it in the commit body.

Workflow:

1. Branch off `main`; do not push directly to `main`.
2. Fill in the PR [template](.github/pull_request_template.md): what changed
   and why, how it was tested, and what changes for users.
3. Add notable changes to the `[Unreleased]` section of
   [CHANGELOG.md](CHANGELOG.md).
4. PRs are merged with a merge commit. For `release/vX.Y.Z` release branches
   this is mandatory: tagged commits must remain in the `main` history.

## Documentation

- Documentation and code comments are written in English; the web console UI
  is in Russian. User documentation lives in [docs/](docs/README.md).
- Code comments and Go doc comments follow
  [Go Doc Comments](https://go.dev/doc/comment): every package has a
  `// Package …` comment, and every exported name has a comment that starts
  with that name.
- Markdown is checked in CI ([docs.yml](.github/workflows/docs.yml)):
  `markdownlint-cli2` with the settings from [.markdownlint-cli2.yaml](.markdownlint-cli2.yaml)
  and a relative-link check. Locally:

  ```sh
  npx markdownlint-cli2
  ```

- Add every new document to the index in [docs/README.md](docs/README.md).
