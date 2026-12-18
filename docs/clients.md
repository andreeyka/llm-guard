# Connecting clients

An agent needs two things:

1. **The proxy address** in `HTTPS_PROXY`. For a public server, the address
   includes the proxy key: `https://guard:<key>@<IP>:8080`. Any user name
   works; only the key is checked.
2. **Trust in the server's MITM CA.** The proxy decrypts requests to the
   provider to mask secrets and signs the connection with its own CA. Without
   trust in that CA, the agent gets a certificate error. For what this CA is
   and why it isn't in the repository, see [Certificates](certificates.md).

Run `scripts/run-public.sh info` on the server to print the key and the
address.

## Step 1. Download the CA and set the proxy

On the machine where the agent runs:

```bash
curl -fsS https://<IP>/ca.pem -o ~/llm-guard-ca.pem
export HTTPS_PROXY='https://guard:<proxy key>@<IP>:8080'
```

`~/llm-guard-ca.pem` is where the file is saved on your machine. Each server
serves its own CA, so download the CA from the server you connect to. No key
is needed for this: it's a public certificate, and the connection is
protected by the Let's Encrypt certificate.

For a local proxy, you don't need to download anything:

```bash
export HTTPS_PROXY=http://127.0.0.1:8080
# CA: .llm-guard-ca/mitmproxy-ca-cert.pem in the llm-guard working directory
```

## Step 2. The agent

### Codex

```bash
export CODEX_CA_CERTIFICATE=~/llm-guard-ca.pem
codex
```

The proxy recognizes both Codex backends: the OpenAI API (API key sign-in)
and the ChatGPT backend (account sign-in).

### Claude Code

```bash
export NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem
claude
```

`NODE_EXTRA_CA_CERTS` **adds** the CA to the system CAs rather than replacing
them.

### Antigravity (AGY)

```bash
export NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem
export SSL_CERT_FILE=~/ca-bundle.pem   # if a native Go/OpenSSL client is used
agy
```

The proxy recognizes all three Cloud Code / Antigravity backends
(`cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, and
`daily-cloudcode-pa.sandbox.googleapis.com`) by their `/v1internal:*` paths,
as well as the Gemini API and Vertex AI. For the Antigravity IDE
(Electron/Node.js), set the proxy and the CA with the same `HTTPS_PROXY` and
`NODE_EXTRA_CA_CERTS` variables (or with the `http.proxy` settings in the
IDE).

## Persistent setup

A global `HTTPS_PROXY` in `~/.bashrc` sends everything through the proxy:
`git`, `npm`, and `pip`. It's more convenient to enable the proxy only for
the agent. Add the following to `~/.bashrc` or `~/.zshrc`:

```bash
LLM_GUARD_PROXY='https://guard:<proxy key>@<IP>:8080'
alias codex-guard='HTTPS_PROXY=$LLM_GUARD_PROXY CODEX_CA_CERTIFICATE=~/llm-guard-ca.pem codex'
alias claude-guard='HTTPS_PROXY=$LLM_GUARD_PROXY NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem claude'
alias agy-guard='HTTPS_PROXY=$LLM_GUARD_PROXY NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem agy'
```

Then run `codex-guard` or `claude-guard`; plain `codex` and `claude` still
connect directly.

The key is stored in this file in plaintext. If that's undesirable, keep the
`LLM_GUARD_PROXY=…` line in a separate file with mode 600 and load it with
`source`.

## Agent tools: git, npm, and others

Commands that the agent runs in a session inherit its environment, including
`HTTPS_PROXY`. By default, the proxy decrypts everything, and these programs
don't have the llm-guard CA configured. So `git push` or `npm install` from
inside the session fails with a certificate error.

The solution is to route such hosts through a pass-through tunnel without
decryption. On the server:

```bash
BYPASS='github.com,*.github.com,registry.npmjs.org,pypi.org,files.pythonhosted.org' \
  scripts/run-public.sh restart
```

Hosts in `BYPASS` pass through the proxy as is: without decryption, masking,
or CA requirements. Patterns such as `*.github.com` are supported.

The proxy key is still required. The public proxy allows only `CONNECT` to
port 443 (`egress.ports`) on public addresses. Plain `http://` doesn't go
through it, and internal addresses are blocked.

## Verification

```bash
# the server is reachable and the console key is correct: JSON with the status
curl -H 'Authorization: Bearer <console key>' https://<IP>/api/v1/status

# the proxy and the CA work
curl --proxy "$HTTPS_PROXY" --cacert ~/llm-guard-ca.pem https://api.openai.com/v1/models
```

A `401` from OpenAI on the second command is expected: the tunnel and the CA
work; the API key just isn't sent.

After you start the agent, its requests appear in the console at
`https://<IP>/` (sign in with the console key). The `masked` status means
that something was found in the request and replaced; `clean` means that the
request went out unchanged.

## Common errors

| Symptom | Cause and fix |
| --- | --- |
| `407 Proxy Authentication Required` | wrong proxy key in `HTTPS_PROXY` |
| `403` or `405` from the proxy | the request isn't `CONNECT`, or the port isn't in `egress.ports` (only 443 by default) |
| `502` from the proxy | the destination address is internal: such addresses are blocked; exceptions go in `egress.allow_cidrs` |
| `self-signed certificate in certificate chain`, `unable to get local issuer certificate`, `UnknownIssuer` | the agent doesn't trust the MITM CA: check `CODEX_CA_CERTIFICATE` or `NODE_EXTRA_CA_CERTS` and the file path |
| certificate error after the server was reinstalled | the server has a new CA: download `ca.pem` again |
| `git` or `npm` from the agent session fail | the proxy decrypts the host; add it to `BYPASS` |
| connection to `<IP>:8080` can't be established | the port is closed or not forwarded; check with `nc -vz <IP> 8080` |
| the client doesn't support an `https://` proxy | the public proxy works only over HTTPS; such a client can't connect to it |

## Other clients

The scheme is the same: `HTTPS_PROXY` plus trust in the CA. How you set the
CA depends on the environment:

| Environment | Variable |
| --- | --- |
| Node.js | `NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem` |
| curl | `--cacert ~/llm-guard-ca.pem` |
| Python (`requests`) | `REQUESTS_CA_BUNDLE`; sets the full CA bundle rather than adding to it |
| OpenSSL, Rust, Go | `SSL_CERT_FILE`; also replaces the system bundle |

If the variable replaces the system bundle, build a combined file:
`cat /etc/ssl/certs/ca-certificates.crt ~/llm-guard-ca.pem > ~/ca-bundle.pem`.
Only Codex, Claude Code, and curl have been tested in practice.
