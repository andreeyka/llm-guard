# llm-guard documentation

An index of documents by task. For a project overview, see the
[README](../README.md); for changes by version, see the
[CHANGELOG](../CHANGELOG.md).

## Operations

For those who run the proxy and connect agents.

| Document | Topic |
| --- | --- |
| [Running](running.md) | internet-facing server (daemon or foreground), local mode, upgrades, timeouts, troubleshooting |
| [Connecting clients](clients.md) | Codex, Claude Code, Antigravity, persistent setup, agent tools, verification, common errors |
| [Certificates](certificates.md) | MITM CA and the Let's Encrypt certificate for an IP address: what they are, where they come from, how they are renewed |
| [Configuration](configuration.md) | all config settings, keys from the environment, `bootstrap`, rule-sets, runtime policy, journal, alerts, endpoints, public mode |
| [CLIProxyAPI plugin](plugins/cliproxy.md) | deployment from a clean checkout, installation, configuration, policy, portal, end-to-end test bench, migration |

## Contracts and architecture

Normative descriptions of the modules' public API. They change in the same PR
as the behavior they describe.

| Document | Topic |
| --- | --- |
| [Engine contract](engine/contract.md) | the `engine` module: exchange lifecycle, policy, rule schema v4, audit, budget, request and response, history, events, refusal codes, `engine/rules` |
| [Console contract](console/contract.md) | the `console` module: `policyctl`, `policystore`, `ruleset`, services, privacy and reveal, Portal API v2, L, M, and S entry models |
| [Persistent history](console/state.md) | continuation store: schema, deltas, keys and rotation, TTL, migration |
| [Journal encryption](console/journal.md) | journal data, keys and rotation, schema migrations, measurements |
| [Model S](console/session-s.md) | console entry from CPA Management Center: listener L and a one-time ticket |
| [go-mitmproxy changes](../third_party/go-mitmproxy/GUARD-PATCH.md) | how the `third_party/go-mitmproxy` copy differs from upstream |

## Development

| Document | Topic |
| --- | --- |
| [Contributing](../CONTRIBUTING.md) | environment, checks, principles, commits, and PRs |
| [Browser tests of the portal](console/browser-tests.md) | isolated L/M/S test bench, Playwright, screens, and routes |
| [Release](release.md) | module tags, publishing order, CI artifacts |
| [Security policy](../SECURITY.md) | how to report a vulnerability and what is in scope |

## Conventions

- Documentation and code comments are written in English; the web console UI
  is in Russian.
- A document answers the reader's question: what this is, how to do it, and
  what can go wrong. Development history and work plans are not kept in
  `docs/`: they live in PRs and the git history.
- Internal stage labels (S7, S12, PX-6, and similar) are not used in new
  text: readers do not know them.
- Links are relative, with anchors to headings. CI checks them and the
  Markdown style; see [CONTRIBUTING](../CONTRIBUTING.md#documentation).
