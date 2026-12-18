# Changelog

All notable changes to this project are recorded in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html): while the
major version is `0`, a minor version may break compatibility; such changes
are marked as **Breaking**.

The repository releases four Go modules with separate tags (`engine/vX.Y.Z`,
`console/vX.Y.Z`, `plugins/cliproxy/vX.Y.Z`, and `vX.Y.Z` for the proxy). A
module with no changes stays on its previous version; each release below lists
the tags it created. The release process is described in
[docs/release.md](docs/release.md); binaries and checksums are in
[GitHub Releases](https://github.com/andreeyka/llm-guard/releases).

Versions before 0.6.1 are no longer published as Git tags or GitHub
Releases. Their Go module versions stay available through `proxy.golang.org`.

## [Unreleased]

## [0.6.2] - 2026-12-18

Tags: `engine/v0.6.2`, `console/v0.6.2`, `plugins/cliproxy/v0.6.2`, `v0.6.2`.
No runtime behavior of the proxy, the plugin, or the engine changes.

### Upgrade notes

- `scripts/run-public.sh` needs `RULESETS_BASE_URL` (an HTTPS directory with
  `core-secrets.yaml`, `pii-ru.yaml`, `pii-global.yaml`, `pii-infra-geo.yaml`,
  and `saas-gitleaks.yaml`) on the first start in a new `RUN_DIR`. An existing
  `RUN_DIR` keeps the URLs from its `config.yaml`.
- The example configs subscribe to `https://rules.example.com/…`; replace
  these URLs with your own rule-sets.

### Added

- `LICENSE` (MIT), `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`,
  this changelog, issue and PR templates, `CODEOWNERS`, `.editorconfig`, and a
  Markdown check in CI.
- Doc comments for all packages and exported names in `engine` and `console`.
- `LICENSE` in the `engine`, `console`, and `plugins/cliproxy` module
  directories, so pkg.go.dev shows their documentation.

### Changed

- `docs/release.md` describes the release process for any version; the
  release history moved to this file.
- The README is restructured; the [docs/README.md](docs/README.md) index and
  tables of contents for long documents are added.
- The documentation no longer calls rule-sets signed: signatures were removed
  in 0.3.0.
- Documentation, templates and configuration comments are in English.
- The repository is public: modules are fetched through the Go module proxy
  without `GOPRIVATE`, and vulnerabilities are reported through GitHub private
  vulnerability reporting.
- Example configs, documentation and the console's manifest placeholder use
  example rule-set URLs (`https://rules.example.com/…`) instead of a specific
  repository. `scripts/run-public.sh` takes the rule-set directory from the
  new `RULESETS_BASE_URL` variable and keeps it on restart.

### Fixed

- Two tables in the engine and console contracts lost a column because of an
  unescaped `|`.
- `NOTICE` pointed to a nonexistent path for `preact-htm.js`.

### Removed

- Git tags and GitHub Releases of versions before 0.6.1.
- Working specs and plans (`docs/specs/`, `docs/superpowers/`): they remain in
  the git history.

## [0.6.1] - 2026-12-07

Tags: `console/v0.6.1`, `plugins/cliproxy/v0.6.1`, `v0.6.1`; `engine` stays on
`v0.6.0`.

### Security

- Loading the rule-set catalog (`POST rulesets/manifest`) requires the `edit`
  permission. In v0.6.0 and earlier, `read` was enough, and that permission is
  granted by default to the console delegated to CPA Management Center
  (`portal.scopes: [read]`). A reader could put the name of any environment
  variable of the CPA process in `token_env` together with their own URL, and
  the plugin sent that variable's value there as `Authorization: Bearer`. If
  such a console was accessible to untrusted users, rotate the secrets from
  the CPA environment.
- Errors from plugin configuration, subscription validation, and rule-set
  loading no longer contain configured values: not a token pasted into
  `token_env` or `id` by mistake, not the query string, fragment, or user name
  in a URL, and not a YAML value under an explicit tag or in an anchor
  reference. If a token was ever pasted into `token_env` instead of a variable
  name, revoke it: it may remain in the proxy's stderr, in the `last_error` of
  the rule-set cache, and in the portal's rule-set list.

### Fixed

- The plugin writes the `config_invalid` reason to the CPA host log and to the
  `config_errors` status field.

## 0.6.0 - 2026-12-04

Tags: `engine/v0.6.0`, `console/v0.6.0`, `plugins/cliproxy/v0.6.0`, `v0.6.0`.

### Breaking

- The `policy.db` format is upgraded to `SchemaVersion = 2` with no backward
  compatibility with v1. Before upgrading, delete the old `policy.db` so it is
  recreated from the configuration.
- `bootstrap.mode` is removed; there is no global mode anymore in either the
  proxy or the plugin. Replacement: `observe` →
  `bootstrap.group_actions: {'*': observe}`, `redact` →
  `bootstrap.group_masks: {'*': redact}`; `mask` is the default behavior, so
  remove the key. The proxy does not start with this key, and the plugin
  rejects all traffic with `config_invalid`.
- Removed `PolicyRouter`, `Profiles`, `engine.Mode`, `ForwardObserved`, TTL,
  policy revisions, diff, and rollback, `EvaluateDraft`, and
  `EvaluatePrivateCopy`.

### Added

- `Event.RedactedFindings`, `bootstrap.group_actions`, and a three-level
  resolver for rule actions.
- A new console Web UI in the Zinc palette with light and dark themes: the
  **Flows** (`Обмены`), **Rules** (`Правила`, master-detail), **Playground**
  (`Проверка`), and **Settings** (`Настройки`) tabs, and a safe zone in the
  embedded CLIProxy MC.
- The `release-proxy.yml` workflow: a reproducible proxy build for
  `darwin/arm64`, `darwin/amd64`, and `linux/amd64`.

### Known issues

- A plugin with `config_invalid` reports the reason neither in the log nor in
  the status; fixed in 0.6.1.

## 0.5.0 - 2026-12-03

Tags: `engine/v0.5.0`, `console/v0.5.0`, `plugins/cliproxy/v0.5.0`, `v0.5.0`.

### Added

- Agent telemetry protection: OTLP v1 Protobuf and gRPC with no external
  dependencies, the `telemetry: true` endpoint flag, the
  `telemetry: mask | drop | block` policy, a silent sinkhole, and the
  `dropped` exchange status.
- Google Antigravity support (`v1internal`).
- Top-level JSON arrays in `WireFormatJSON`.
- HTTP/2 trailer forwarding in `third_party/go-mitmproxy`.
- Mask mode switching in the **Playground** (`Проверка`) tab.

### Changed

- Simplified rule-set subscription setup.

### Fixed

- Scoped exceptions are applied correctly.

## engine 0.4.1 - 2026-12-03

Tag: `engine/v0.4.1`.

### Added

- In `alias` mode, the `phone` generator replaces the whole number and picks a
  different country code. The rule parameter `mask.params.countries` sets the
  country codes and number patterns, and `domestic_code` sets the country code
  for the domestic format. Without a custom list, the French and British
  patterns are used.

## 0.4.0 - 2026-12-03

Tags: `engine/v0.4.0`, `console/v0.4.0`, `plugins/cliproxy/v0.4.0`, `v0.4.0`.

### Breaking

- Each rule masks according to its own `mask` (`token`, `alias`, `redact`);
  the global `mask_style` and `alias_domain` are removed. Replacement:
  `bootstrap.group_masks`, for example `{'*': alias}`.
- Catalog schema v4 only.

### Added

- YAML `datasets` and `lexicon` rules.
- The console layers `group_masks` and `rule_masks` the same way as actions.
- Portal API operations `rules.group_mask`, `rules.mask`, `rules.detail`, and
  `rules.playground`.
- The plugin is built by the `release-plugin.yml` workflow for `linux/amd64`,
  `darwin/arm64`, and `darwin/amd64`.

## 0.3.0 - 2026-12-02

Tags: `console/v0.3.0`, `plugins/cliproxy/v0.3.0`, `v0.3.0`; `engine` stays on
`v0.2.0`.

### Breaking

- Rule-sets are YAML only: the external compiler, the `.lgr` format, and
  Ed25519 signatures are removed. A rule-set repository stores YAML files
  (`rules/*.yaml`, `manifest.yaml`), and `llm-guard` validates and compiles
  them in memory itself.

## 0.2.0 - 2026-12-02

Tags: `engine/v0.2.0`, `console/v0.2.0`, `plugins/cliproxy/v0.2.0`, `v0.2.0`.

### Breaking

- There is no built-in rule catalog anymore: rules come from external
  rule-sets, with no fallback (fail-closed). The 294 verified built-in rules
  moved to an external rule-set repository.

### Added

- Engine v3.
- A single control plane for the proxy and the plugin: `console/policystore`,
  `console/policyctl`, Portal API v2.
- Web UI v2.
- The first proxy binary in GitHub Releases (`linux/amd64`).

## 0.1.2 - 2026-12-02

Tags: `console/v0.1.2`, `plugins/cliproxy/v0.1.2`; `engine` stays on
`v0.1.1`.

### Added

- A metadata journal of exchanges and their statuses.
- Optional saved sign-in in the portal.

## 0.1.1 - 2026-12-01

Tags: `engine/v0.1.1`, `console/v0.1.1`, `plugins/cliproxy/v0.1.1`.

### Fixed

- Fixes from the v0.1.0 audit and an independent review.

## 0.1.0 - 2026-11-30

Tags: `engine/v0.1.0`, `console/v0.1.0`, `plugins/cliproxy/v0.1.0`, `v0.1.0`.

### Added

- First release of the modules: the `engine` masking engine, the `console`
  control plane and console, the plugin for CLIProxyAPI v8.1.8
  (`linux/amd64`), and the `llm-guard` HTTP(S) proxy.

[Unreleased]: https://github.com/andreeyka/llm-guard/compare/v0.6.2...HEAD
[0.6.2]: https://github.com/andreeyka/llm-guard/releases/tag/v0.6.2
[0.6.1]: https://github.com/andreeyka/llm-guard/releases/tag/v0.6.1
