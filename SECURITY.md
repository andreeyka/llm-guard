# Security policy

`llm-guard` sits between an AI agent and the model provider and is
responsible for keeping secrets and personal data from leaking out. For this
reason, a data leak that bypasses masking, a fail-closed bypass, or disclosure
of secrets in logs and errors counts as a vulnerability, even if no attacker
is needed to trigger it.

## Supported versions

Security fixes are released only for the latest minor version. Modules are
versioned separately (see [docs/release.md](docs/release.md)), so the latest
version of each module in [CHANGELOG.md](CHANGELOG.md) is supported.

| Version | Supported |
| --- | --- |
| 0.6.x | yes |
| < 0.6 | no |

## Reporting a vulnerability

**Do not open issues or PRs that describe a vulnerability**, and do not
publish a proof of concept until a fix is released.

Report privately to the repository owner (`andreeyka` on GitHub):

1. Through a draft GitHub Security Advisory, if you have access: the
   **Security** tab → **Advisories** → **New draft security advisory**.
2. Otherwise, send the owner a direct message asking for a private channel.

In your report, include:

- the affected module and version (`engine`, `console`, `plugins/cliproxy`, or
  the proxy), or a commit;
- the configuration: proxy or plugin mode, subscribed rule-sets, `bootstrap`
  settings, and host security settings;
- steps to reproduce, and the expected and actual behavior;
- an assessment of the impact: what leaks, to whom, and under what conditions.

Do not attach real secrets or personal data; use synthetic values.

## What happens next

- The owner acknowledges receipt, assesses the impact, and agrees with you on
  the timeline for the fix and disclosure.
- The fix is released as a patch version of the affected modules. In
  [CHANGELOG.md](CHANGELOG.md), it is described in the **Security** section:
  who is affected and what to do (for example, which secrets to rotate).
- The reporter is credited in the acknowledgments, unless they object.

## In scope

- A request or part of it reaches the provider unmasked, even though the
  endpoint is known or compatible and the policy requires masking.
- A bypass of the default refusal (fail-closed): an unknown format, an
  exceeded detector budget, a body that cannot be decompressed, or a rule-set
  error results in traffic being passed through.
- Restoring markers in a response discloses values to another client, tenant,
  or session.
- Secrets, tokens, or original values end up in logs, errors, the journal,
  metrics, or Portal API responses without an explicit reveal.
- An authentication bypass for the console, proxy, or portal, or privilege
  escalation (`read` → `edit`).
- Vulnerabilities in the modified copy in `third_party/go-mitmproxy`.

## Out of scope

- Data that no rule of the subscribed rule-sets detects: this is a gap in the
  rules; report it as a regular issue in `andreeyka/llm-guard-rules`, without
  real values.
- Traffic passed through without masking because of an explicit setting
  (`on_unsupported: pass`, the `observe` action, a disabled rule group).
- Vulnerabilities in stock CLIProxyAPI without the patches from
  [docs/plugins/cliproxy.md](docs/plugins/cliproxy.md#deploying-from-a-clean-checkout).
