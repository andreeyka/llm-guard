# Running

There are two scenarios:

- **[Internet-facing server](#internet-facing-server)**: llm-guard runs on a public
  IP, and agents connect to it from any machine. The `scripts/run-public.sh`
  script prepares everything.
- **[Local](#local)**: the proxy listens on `127.0.0.1` for an agent on the
  same machine.

## Internet-facing server

### Requirements

- Linux with systemd, Go 1.26+, `openssl`, and `curl`.
- A public IP. Inbound ports 443 and 8080 are open and, behind NAT, forwarded
  to this server.
- Outbound access to Let's Encrypt and the model providers.
- sudo rights for two actions: granting the binary permission to bind port 443
  and enabling linger for the service. The script asks for the sudo password
  itself.

You don't need port 80, a domain, or an existing certificate. The service
obtains and renews the IP certificate itself; for details, see
[Certificates](certificates.md).

### Running as a service

```bash
export RULESETS_BASE_URL=https://rules.example.com/rules
scripts/run-public.sh start
```

The service survives SSH logout and reboots, and restarts 5 seconds after a
crash. After startup, the script prints everything you need to connect. The
banner is in Russian: it lists the keys (proxy key, and the console key that
you enter on the sign-in screen), the console, proxy, and MITM CA addresses,
the run mode, the certificate status and renewal schedule, and ready-made
connection commands for the client machine:

```text
  llm-guard · публичный режим tls.acme_ip

  КЛЮЧИ
    Прокси      8d1e…
    Консоль     3f9c…  ← вводится на экране входа

  АДРЕСА
    Консоль     https://203.0.113.10/
    Прокси      https://guard:8d1e…@203.0.113.10:8080
    MITM CA     https://203.0.113.10/ca.pem
    Режим       демон (systemd --user, llm-guard-public.service)

  СЕРТИФИКАТ
    Сейчас      есть, действует до Nov 29 10:09:17 2026 GMT
    Обновление  за 72 ч до конца срока, повтор 5 мин → 1 ч

  ПОДКЛЮЧЕНИЕ  (на машине клиента)
    …готовые команды для Codex и Claude Code…
```

### Running in the terminal

```bash
scripts/run-public.sh
```

The service runs while the terminal stays open; press Ctrl+C to stop it. This
is convenient for a first check because you see the log immediately.

On SIGINT/SIGTERM, or when one of the servers fails, the proxy and the console
stop accepting new connections and wait for active requests in parallel, with
a shared 15-second timeout. When the timeout expires, connections are closed
forcibly. The process then waits for the servers to return, cancels background
tasks (history maintenance, rule sources and expirations, the watcher, SIGHUP,
alerts, and ACME) and waits for them to finish, and then closes the engine and
the stores. For systemd, keep `TimeoutStopSec=20` or higher; a long-running
response may be cut off after 15 seconds. If draining fails or exceeds its
budget, the server and the reason are written to a journal warning. A second
Ctrl+C aborts the wait immediately.

### Commands

| Command | What it does |
| --- | --- |
| `run` (default) | build and run in this terminal |
| `start` | build and run as a service |
| `restart` | rebuild and restart the service |
| `stop` | stop the service and remove it from autostart |
| `status` | service and certificate status |
| `logs` | live service log |
| `info` | show the addresses, keys, and connection commands again |
| `help` | help |

The two modes can't run at the same time: if port 443 is in use, the script
refuses to start and tells you why.

### Variables

The `run`, `start`, and `restart` commands read these variables. The script
regenerates `config.yaml` on every start, so set options here instead of
editing the file.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PUBLIC_IP` | via api.ipify.org | IP that goes into the certificate |
| `PROXY_LISTEN` | `0.0.0.0:8080` | proxy address |
| `ADMIN_LISTEN` | `0.0.0.0:443` | journal console address; the port must be 443 |
| `BYPASS` | — | comma-separated hosts that pass through without decryption; see [Clients](clients.md#agent-tools-git-npm-and-others) |
| `STAGING=1` | — | staging Let's Encrypt: relaxed limits, untrusted certificate |
| `ACME_EMAIL` | — | ACME account contact |
| `MASK_MODE` | `token` | initial mask mode for all groups (`token` or `alias`) used to initialize `policy.db`; after that, you switch group and rule modes in the console |
| `RULESETS_BASE_URL` | from the existing `config.yaml` | HTTPS URL of a directory with the YAML rule-sets `core-secrets.yaml`, `pii-ru.yaml`, `pii-global.yaml`, `pii-infra-geo.yaml`, and `saas-gitleaks.yaml` (disabled). Required on the first start |
| `LLM_GUARD_RULES_TOKEN` | — | read token for a private rule-set repository; see [Configuration](configuration.md) |
| `TRUSTED_CLIENT` | `owner` | stable name of the proxy owner (`trusted_client`). Continuation history is bound to it: `previous_response_id`, including inside a Codex WebSocket session. One proxy, one owner; different provider credentials get separate histories anyway. The name persists across restarts |
| `RUN_DIR` | `~/llm-guard-public` | service working directory |

Example:

```bash
MASK_MODE=alias scripts/run-public.sh restart
BYPASS='github.com,*.github.com,registry.npmjs.org' scripts/run-public.sh restart
```

### Keys

Both ports are protected by keys generated on first start
(`openssl rand -hex 32`). They are stored in `~/llm-guard-public/env`:

```bash
export LLM_GUARD_PROJECT_KEY=…   # marker key, Base64
export LLM_GUARD_PROXY_KEY=…     # proxy clients: password in HTTPS_PROXY
export LLM_GUARD_ADMIN_KEY=…     # journal console: sign-in screen or Authorization: Bearer
```

The keys are distinct: a leaked proxy key doesn't open the journal. To rotate
a key, delete its line from the file and run `scripts/run-public.sh restart`;
the script generates a new one. After rotating the proxy key, update
`HTTPS_PROXY` on the clients. Don't change the project key: with a new key,
markers from earlier conversations can no longer be restored.

The console check command in the `info` output uses `source "$RUN_DIR/env"`
(the script expands the path), then passes the header to `curl -K -` through
stdin. The copyable command keeps the name `$LLM_GUARD_ADMIN_KEY`, not its
value, so the console key doesn't end up in curl's argv. The `info` screen
itself still shows the connection keys; don't publish its output.

The public example and the config generated by `run-public.sh` set
`provider_credentials: block`: provider/MCP credentials in request bodies are
blocked. The global default for other configs doesn't change. The script
validates the IP, listener addresses, and email before writing the YAML;
`RUN_DIR` can't contain a single quote, a newline, or a carriage return. A `%`
in the path is escaped when the systemd unit is written; the email must be
ASCII regardless of the locale. The IPv6 URL in the check command is quoted,
including for zsh. To test the script without network, build, or systemd, run
`scripts/run-public.sh selftest`.

### Working directory

```text
~/llm-guard-public/
  env                       keys: project, proxy, console (0600)
  config.yaml               generated by the script on every start
  llm-guard                 binary
  .llm-guard-ca/            this server's MITM CA (including the private key)
  .llm-guard-tls/           Let's Encrypt certificate and ACME account key
  .llm-guard-journal/       exchange journal
```

The directory and the secrets are accessible only to the owner. Moving the
directory to another server also moves the CA, so clients don't have to
download `ca.pem` again.

### Updating

```bash
git pull
scripts/run-public.sh restart
```

The binary is replaced only if the code changed. In that case, `sudo` asks for
the password once to grant permission for port 443. The certificate, CA,
journal, and keys are preserved.

### Monitoring

- `scripts/run-public.sh status`: service state, certificate expiry, next
  renewal attempt, and errors.
- `scripts/run-public.sh logs`: the log. Certificate-related lines start with
  `tls:`.
- Console at `https://<IP>/`: the exchange journal, showing what came in, what
  was found, and what went to the provider. Sign in with the console key.

### Troubleshooting

| Symptom | What to do |
| --- | --- |
| `bind: permission denied` on 443 | no permission for the port: `sudo setcap cap_net_bind_service=+ep ~/llm-guard-public/llm-guard` |
| `Порт 443 уже занят` ("port 443 is already in use") | another instance is running: `ss -ltnp \| grep :443` |
| `tls-alpn-01 validation … on port 443` | Let's Encrypt couldn't reach port 443: check port forwarding and the firewall |
| `rateLimited` | Let's Encrypt rate limit exhausted: wait an hour or test with `STAGING=1` |
| the service didn't start | `scripts/run-public.sh logs` |
| the service disappears after SSH logout | linger isn't enabled: `loginctl enable-linger $USER` |

## Your own certificate instead of Let's Encrypt

If the server has a domain and a certificate, specify the files instead of
`acme_ip`:

```yaml
tls: {cert_file: /etc/letsencrypt/live/guard.example.com/fullchain.pem, key_file: /etc/letsencrypt/live/guard.example.com/privkey.pem}
```

In that case, port 443 isn't required, and a renewed certificate is reloaded
on `SIGHUP` without a restart. The `run-public.sh` script configures only
`acme_ip`; with your own certificate, run the binary with your own config; see
[Configuration](configuration.md#public-mode-tls).

## Local

The proxy listens on loopback over plain HTTP, without keys. This fits when
the agent runs on the same machine.

```bash
export LLM_GUARD_PROJECT_KEY=$(openssl rand -base64 32)
go run ./cmd/llm-guard -config config.example.yaml
```

Replace the example `rulesets` URLs in `config.example.yaml` with your own
rule-sets first.

The project key is required in `mask` mode. Save it: with a new key, markers
from earlier conversations can no longer be restored.

The repository consists of several Go modules: the proxy at the root, the
masking engine in `engine/` (`github.com/andreeyka/llm-guard/engine`, pure Go
without cgo), and the console in `console/`. The root `go.mod` pulls in the
engine through a `replace` to `./engine`, so `go run` and `go build` from the
root work without `go.work`. The `go.work` file combines the modules for
development: `go test ./...` at the root tests the proxy; run the engine tests
from `engine/`.

| What | Address |
| --- | --- |
| Proxy | `http://127.0.0.1:8080` |
| Console | `http://127.0.0.1:9081` |
| MITM CA | `.llm-guard-ca/mitmproxy-ca-cert.pem` in the working directory |

Connect the agent as described in [Clients](clients.md), except that
`HTTPS_PROXY=http://127.0.0.1:8080` and the CA comes from the file.

To open the console of a remote machine, use an SSH tunnel:

```bash
ssh -L 9081:127.0.0.1:9081 user@server
```

Changed files in `rules.d/` and `endpoints.d/` are picked up automatically
within a couple of seconds (`rules.watch`); `kill -HUP <pid>` reloads them
immediately. To check the files before deploying them, run
`llm-guard rules check -config config.yaml`; see
[Configuration](configuration.md#applying-changes-live).

## Proxy timeouts and stream termination

The proxy limits header reads and the CONNECT/TLS handshake wait: 30 seconds
each by default (`ReadHeaderTimeout` and `HandshakeTimeout` in the fork API).
Public mode keeps its own 10-second header read limit. Idle keep-alive
connections, including connections inside CONNECT, are closed after 2 minutes
(`IdleTimeout`). Zero and negative values for these three options select the
defaults above. Active SSE responses and WebSocket sessions aren't subject to
this idle timeout. Access filter refusals with 407, 405, and 403 close the
client connection.

If the engine refuses to start a stream, the client gets a 502 with a JSON
`reason`. If a stream is aborted after the headers are sent, the client gets a
transport error instead of a clean EOF; don't treat the received fragment as a
complete response.

`Proxy.Shutdown(ctx)` stops accepting HTTP/2 connections, sends GOAWAY, and
waits for active requests to complete. When the context expires, the remaining
H2 connections are closed forcibly and the method returns the context error.
`Proxy.Close()` closes H2 connections forcibly. If `Shutdown` returns an
error, the caller must also call `Close` to forcibly close the remaining
HTTP/1.1 requests.

Reading the HTTP request body is also limited by `IdleTimeout`: incoming data
extends the deadline, with no overall limit on upload duration. Updates are
batched at an `IdleTimeout/4` interval, preserving the time of the last read.
Once the full body is read, the deadline is cleared so that it doesn't limit a
long response. In HTTP/2, this deadline applies to the individual stream.
Bypass and raw tunnels, as well as WebSocket sessions, have no idle limit. The
body deadline is set before the filters and the request target check: early
refusals (including 407 and 421) also limit how long the HTTP library keeps
reading the body.
