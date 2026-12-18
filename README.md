# llm-guard

[![Release](https://img.shields.io/github/v/release/andreeyka/llm-guard)](https://github.com/andreeyka/llm-guard/releases/latest)
[![Docs](https://github.com/andreeyka/llm-guard/actions/workflows/docs.yml/badge.svg)](https://github.com/andreeyka/llm-guard/actions/workflows/docs.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/andreeyka/llm-guard/engine.svg)](https://pkg.go.dev/github.com/andreeyka/llm-guard/engine)
[![Go](https://img.shields.io/badge/go-1.26.10-00ADD8?logo=go)](go.work)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A proxy between an AI agent and the model provider. It finds secrets and
personal data in requests and replaces them with markers before the request
reaches OpenAI, Anthropic, or another provider. In the response, the markers
are replaced back, so the agent works with the original values.

```text
 Codex / Claude Code ──HTTPS_PROXY──► llm-guard ──masked request──► provider
          ▲                              │
          └──── response with original ◄─┘
                  values
```

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Connecting an agent](#connecting-an-agent)
- [Rules: external YAML rule-sets](#rules-external-yaml-rule-sets)
- [Web console](#web-console)
- [Command line](#command-line)
- [CLIProxyAPI plugin](#cliproxyapi-plugin)
- [Architecture](#architecture)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## Features

- **What it detects:** API keys and tokens, passwords, connection strings,
  private keys, email addresses, phone numbers, full names, postal addresses,
  SNILS (Russian individual insurance account number), INN (taxpayer ID
  number), Russian passports, payment cards, infrastructure, and geodata. Rules
  come from external YAML rule-sets; see [below](#rules-external-yaml-rule-sets).
- **What it understands:** OpenAI Chat and Responses, ChatGPT Codex, Anthropic
  Messages, Gemini, Google Antigravity, Azure OpenAI, Vertex AI, DeepSeek,
  Mistral, xAI, and custom endpoints. Agent telemetry (JSON, OTLP Protobuf,
  and gRPC) is masked, dropped, or blocked according to policy.
- **When masking is impossible:** by default the request is rejected with
  HTTP 422 and a reason, and the provider receives not a single byte. This
  applies to known AI endpoints and to compatible paths such as
  `/v1/chat/completions` on any host: an exhausted detector budget, an unknown
  or foreign format, a body that is too large or cannot be decompressed, and
  WebSocket. Passing traffic through without masking must be enabled
  explicitly (`on_unsupported: pass` in the security settings); see
  [Configuration](docs/configuration.md#if-a-request-cannot-be-processed).
- **What you can see:** the web console shows every exchange, the values
  found, and what was sent to the provider, and it manages the policy without
  a restart.
- **Where it runs:** as a standalone HTTP(S) proxy (locally, or on an
  internet-facing server with a Let's Encrypt certificate for its IP address)
  or as a plugin inside [CLIProxyAPI](#cliproxyapi-plugin).

## Quick start

You need at least one YAML rule-set to subscribe to: without rule-sets the
proxy does not start (fail-closed). If the rule-sets are in a private
repository, also set a read token for it in `LLM_GUARD_RULES_TOKEN`.

### Internet-facing server

Use a Linux server with ports 443 and 8080 open. You need neither a domain
nor a certificate: the service obtains a Let's Encrypt certificate for its own
IP address.

```bash
git clone https://github.com/andreeyka/llm-guard.git && cd llm-guard
export RULESETS_BASE_URL=https://rules.example.com/rules   # directory with your YAML rule-sets
export LLM_GUARD_RULES_TOKEN=<read token for your rule-set repository>   # only for a private repository
scripts/run-public.sh start
```

`RULESETS_BASE_URL` must serve `core-secrets.yaml`, `pii-ru.yaml`,
`pii-global.yaml`, `pii-infra-geo.yaml`, and `saas-gitleaks.yaml`; the script
remembers it in the generated config for later restarts.

The script builds the service, starts it as a daemon, and prints the keys and
ready-to-use connection commands. To show them again, run
`scripts/run-public.sh info`. For details, see [Running](docs/running.md).

### On your own machine

You need Go 1.26.10 and `gcc` (the journal uses SQLite through cgo). Prebuilt
binaries for `linux/amd64`, `darwin/arm64`, and `darwin/amd64` are available
in [GitHub Releases](https://github.com/andreeyka/llm-guard/releases).

```bash
export LLM_GUARD_RULES_TOKEN=<read token for your rule-set repository>   # only for a private repository
export LLM_GUARD_PROJECT_KEY=$(openssl rand -base64 32)   # optional; otherwise the key is created in data_dir
go run ./cmd/llm-guard -config config.example.yaml
```

Before the first run, replace the example `rulesets` URLs in
`config.example.yaml` with your own rule-sets.

The proxy listens on `http://127.0.0.1:8080` and the console on
`http://127.0.0.1:9081`. The first run downloads and verifies the rule-sets;
on a cold start without a token or without network access, the proxy does
not start.

The console is always protected by a key, including on loopback. If
`LLM_GUARD_ADMIN_KEY` is not set, the key is derived from the project key (or
generated at random) and stored in `ca_dir/console.key` (mode 0600). The line
`console key (LLM_GUARD_ADMIN_KEY overrides): …` is printed only when this
file is created or changed; after a restart, read the key from the file:
`cat <ca_dir>/console.key`. For details, see
[Configuration, "Journal and console"](docs/configuration.md#journal-and-console).

## Connecting an agent

On the machine where the agent runs, for a public server:

```bash
curl -fsS https://<IP>/ca.pem -o ~/llm-guard-ca.pem
export HTTPS_PROXY='https://guard:<proxy key>@<IP>:8080'
```

Then, for Codex:

```bash
CODEX_CA_CERTIFICATE=~/llm-guard-ca.pem codex
```

Or, for Claude Code:

```bash
NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem claude
```

Both setups are tested with codex-cli 0.171.0 and Claude Code 2.1.330. For
persistent setup, Antigravity, agent tools, and common errors, see
[Connecting clients](docs/clients.md).

## Rules: external YAML rule-sets

The running process has no built-in catalog. Every rule comes from a
**YAML rule-set** (a remote file over HTTPS, authorized with Git credentials,
or a local YAML file or directory) or is created in the console. On load,
`llm-guard` validates the YAML and compiles the rules in memory with the
engine, so a rule-set source holds only YAML files.

- Subscriptions are listed under `rulesets` in the config; for the private
  repository, a GitHub token with read access is passed in the
  `LLM_GUARD_RULES_TOKEN` variable (`token_env`).
- Downloaded rule-sets are cached by content in `data_dir/rulesets/` (with
  ETag), so a restart works without network access.
- **Fail-closed with no fallback:** if there are no enabled rule-sets, or if
  at least one of them fails to load or compile, the proxy does not start and
  the plugin rejects all traffic.
- Updates are checked every `update_interval`, reviewed (diff and conflict
  audit), and applied in the console, with a one-step rollback;
  `auto_apply: true` applies them immediately.

Rules use schema v4: groups (`group`), priority levels (`tier`, `priority`),
a merge policy (`merge`), and shared word lists (`$wordlists`). Overlaps are
resolved deterministically, independent of YAML order; see the
[engine contract](docs/engine/contract.md#rule-schema-v4).

## Web console

The proxy (the mitmproxy host) and the CLIProxyAPI plugin run the same control
plane, `console/policyctl`. The runtime policy is stored in the SQLite database
`data_dir/policy.db`: host security settings, actions and mask modes of rule
groups and rules, custom rules, exceptions, and rule-set subscriptions. The
YAML config only seeds an empty `policy.db` (the `bootstrap` section); after
that, the console owns the policy, and a restart overwrites nothing.

The UI uses the Zinc palette with light and dark themes and has four tabs:

| Tab | Contents |
| --- | --- |
| **Flows** (`Обмены`, `#/flows`) | list of exchanges with filters, opt-in **Reveal values** (`Раскрыть значения`), the conversation by message, and findings with quick add to exceptions |
| **Rules** (`Правила`, `#/rules`) | rule groups and rules with an action (`Маскировать` (Mask), `Наблюдать` (Observe), `Выкл` (Off)) and a mask mode (`Маркер` (Marker), `Псевдоним` (Alias), `Затереть` (Redact)); exceptions, rule-sets, diagnostics, and a regex-free builder for custom rules with a backtest against the journal |
| **Playground** (`Проверка`, `#/playground`) | checks text against the catalog: masked and restored output, and a breakdown of rule conflicts |
| **Settings** (`Настройки`, `#/settings`) | journal and alert status, host security settings, policy backup (YAML export and import) |

For details, see [Configuration, "Runtime policy"](docs/configuration.md#runtime-policy)
and the [console contract](docs/console/contract.md).

## Command line

```bash
llm-guard -config config.yaml                          # start the proxy and the console
llm-guard rulesets list -config config.yaml            # subscriptions and cache state
llm-guard rulesets update -config config.yaml [id]     # check for and apply updates
llm-guard rulesets verify rules/core-secrets.yaml      # validate and compile a YAML rule-set (file or directory)
llm-guard rules audit -file rules/core-secrets.yaml -no-builtins -strict  # conflicts, dead rules, cost
llm-guard rules import-gitleaks -o gitleaks.yaml gitleaks.toml
```

For details, see [Configuration, "Rules and rule-sets"](docs/configuration.md#rules-and-rule-sets).

## CLIProxyAPI plugin

The plugin masks requests inside CLIProxyAPI v8.1.8 with the same engine and
the same control plane as the proxy. Prebuilt `.so` and `.dylib` files are in
GitHub Releases under the tag `plugins/cliproxy/vX.Y.Z`. Build from source only
with the script: it leaves `cliproxy_plugin_init` as the only exported symbol
and verifies this with `nm -D`.

```bash
cd plugins/cliproxy
scripts/build.sh llm-guard.so
install -m 0644 llm-guard.so /srv/cpa/plugins/linux/amd64/llm-guard.so
install -d -m 0700 /srv/llm-guard
```

Then add the `plugins.configs.llm-guard` section to the CPA config (at a
minimum, `data_dir: /srv/llm-guard` and at least one subscription in
`rulesets`). Mandatory protection (a 503 refusal when the plugin is not
loaded) requires the patched CPA: `dbe641f` plus `git am` of patches
0001–0009 ([recipe](docs/plugins/cliproxy.md#deploying-from-a-clean-checkout));
on a stock CPA, an unloaded plugin passes traffic through without masking.
For configuration, the portal, and the test bench, see
[docs/plugins/cliproxy.md](docs/plugins/cliproxy.md).

## Architecture

The repository consists of four Go modules tied together by `go.work`:

| Module | What it is |
| --- | --- |
| `engine/` (`github.com/andreeyka/llm-guard/engine`) | the masking engine: pure Go, no cgo, no network. The public surface is the `engine` package (exchange, stream, history, events, Evaluate, `AuditCatalog`) and the rule model `engine/rules`; the core is private in `engine/internal/` |
| `console/` (`…/console`) | control plane and console: `policyctl`, `policystore` (`policy.db`), `ruleset` (external YAML rule-sets), journal (SQLite), portal, persistent history, Portal API v2, Web UI |
| `plugins/cliproxy/` (`…/plugins/cliproxy`) | c-shared plugin for CLIProxyAPI: the same engine and the same control plane inside CPA |
| root (`llm-guard`) | HTTP(S) proxy: transport, admission by the endpoint catalog, TLS; all masking goes through the engine's public API |

```text
 llm-guard proxy ──┐   console/policyctl        ┌─ engine (Exchange, Stream, Evaluate,
                   ├── policystore (policy.db) ─┤          AuditCatalog)
 CPA plugin ───────┘   ruleset (YAML), journal, └─ engine/rules (rule model)
                       portal (Portal API v2)
```

The packages' public API is described in doc comments (`go doc ./engine`) and
in the contracts: [engine](docs/engine/contract.md),
[console](docs/console/contract.md). To use the engine in your own host:

```bash
go get github.com/andreeyka/llm-guard/engine@latest
```

API reference: [pkg.go.dev/github.com/andreeyka/llm-guard/engine](https://pkg.go.dev/github.com/andreeyka/llm-guard/engine).

## Documentation

Full index: [docs/README.md](docs/README.md).

| Document | Topic |
| --- | --- |
| [Running](docs/running.md) | internet-facing server (daemon or foreground), local mode, upgrades, troubleshooting |
| [Connecting clients](docs/clients.md) | Codex, Claude Code, Antigravity, persistent setup, verification, common errors |
| [Certificates](docs/certificates.md) | MITM CA and server certificate: what they are, where they come from, how they are renewed |
| [Configuration](docs/configuration.md) | all settings, `bootstrap`, rule-sets, the `policy.db` policy, journal, endpoints |
| [CPA plugin](docs/plugins/cliproxy.md) | deployment from a clean checkout, configuration, portal, test bench |
| [Engine contract](docs/engine/contract.md) | public API of `engine` and `engine/rules`, rule schema v4, guarantees, and refusal codes |
| [Console contract](docs/console/contract.md) | Portal API v2, `policyctl`, `policystore`, `ruleset`, L/M/S entry models |
| [Release](docs/release.md) | module tags, publishing order, artifacts |
| [Changelog](CHANGELOG.md) | what changed in each version |

## Contributing

The development environment, checks, commit style, and PR process are
described in [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities
privately, as described in [SECURITY.md](SECURITY.md). Contributors follow the
[code of conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE). Licenses of third-party code (go-mitmproxy, Gitleaks, htm,
Preact, and others) are listed in [NOTICE](NOTICE).
