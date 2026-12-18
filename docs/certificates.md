# Certificates

Public mode uses two independent certificates. They are easy to confuse, but
they serve different purposes.

| | MITM CA | Let's Encrypt certificate |
| --- | --- | --- |
| Protects | the agent's connection to the provider through the proxy | the agent's connection to the proxy itself and to the console |
| Issued by | llm-guard on first start | Let's Encrypt at llm-guard's request |
| Lifetime | long | ~160 hours, renewed automatically |
| Required on the client | yes: download `https://<IP>/ca.pem` | no: all systems trust it |
| Location | `~/llm-guard-public/.llm-guard-ca/` | `~/llm-guard-public/.llm-guard-tls/` |
| In the repository | no | no |

## MITM CA

To mask a secret in a request to `api.openai.com`, the proxy must see the
request in plaintext. So the proxy terminates TLS itself and presents the
agent with a certificate for `api.openai.com` signed by its own CA. The agent
accepts that certificate only if it trusts this CA.

### Why it isn't in the repository

- **Each server has its own CA.** The CA and its private key are created on
  first start. A CA from the repository wouldn't match your server's CA.
- **A CA shared by everyone means a shared key.** The key would have to be
  committed, and anyone with access to the repository could decrypt the
  traffic of everyone who trusts this CA.

### How to get it

The server serves the public part of the CA at `/ca.pem` on the console port.
No key is required: a proxy client only has the proxy key, and the
certificate is public by nature.

```bash
curl -fsS https://<IP>/ca.pem -o ~/llm-guard-ca.pem
```

The Let's Encrypt certificate on the connection guarantees the file's
authenticity. Only the certificate is served; the private key never leaves
the server. Download the file from the server you connect to. After the
server is reinstalled (new CA), download the file again.

The `.llm-guard-ca/` directory contains the private key (`mitmproxy-ca.pem`).
Don't publish or commit it.

## Let's Encrypt for an IP

The proxy and the console are exposed to the internet, so connections to them
are encrypted too: keys and requests travel over them. There is no domain, so
the certificate is issued directly for the IP. The `tls.acme_ip` setting
enables this. If you have a domain and a certificate, set `tls.cert_file` and
`tls.key_file` instead; see [Configuration](configuration.md#public-mode-tls).

### Lifecycle

Let's Encrypt issues IP certificates only under the `shortlived` profile, with
a lifetime of about 160 hours (~6.7 days). So renewal runs continuously,
roughly every 3–4 days, without human involvement.

```text
start ─► valid certificate in cache? ─no─► issue now
              │yes                                   │
              ▼                                      ▼
        wait until NotAfter − renew_before ◄─── success: save, serve
              │                                      ▲
              ▼                                      │
           issue ── failure ─► pause retry_min·2ⁿ (≤ retry_max) ─┘
```

- **Start.** The cached certificate is used if it covers the IP and hasn't
  expired. Otherwise, a new one is issued immediately. Until one exists,
  HTTPS connections fail.
- **Renewal time** is `NotAfter − renew_before`, by default 72 hours before
  expiry. If `renew_before` is greater than or equal to the lifetime, renewal
  starts at the middle of the lifetime.
- **Sleep.** The manager wakes up at least once an hour so it doesn't miss a
  renewal after the machine sleeps or the clock shifts.
- **Failure.** Retries use a pause of 5 min → 10 → 20 → … → 1 h with up to 10%
  jitter. This fits within the Let's Encrypt limit of 5 failed validations
  per hour per IP.
- **While retries are in progress**, the old certificate is served. The
  72-hour margin is enough for about 70 attempts.
- **Expiry.** An expired certificate is no longer served, and attempts to
  issue a new one continue until they succeed.
- **Keys.** A new ECDSA P-256 key is created for each certificate. The ACME
  account key is permanent.

### IP ownership validation

Let's Encrypt validates an IP in only two ways: `http-01` (port 80) or
`tls-alpn-01` (port 443); DNS doesn't work for IPs. llm-guard uses
`tls-alpn-01` (RFC 8738): during validation, the listener on port 443 answers
the `acme-tls/1` protocol with a temporary certificate. So one of the
listeners must be on port 443, and port 80 isn't needed.

### Storage

```text
.llm-guard-tls/
  acme-v02.api.letsencrypt.org/           production Let's Encrypt
    account.key  cert.pem  key.pem
  acme-staging-v02.api.letsencrypt.org/   staging, if you ran with STAGING=1
```

The cache is partitioned by ACME directory, so a staging certificate never
replaces a production one. Files are written atomically, with owner-only
permissions.

### Monitoring

Use `scripts/run-public.sh status` or `GET /api/v1/status` with the console
key (the `tls` field):

```json
{"mode":"acme_ip","ip":"203.0.113.10","ready":true,
 "not_before":"2026-11-22T18:09:18Z","not_after":"2026-11-29T10:09:17Z",
 "renew_at":"2026-11-26T10:09:17Z","next_attempt":"2026-11-26T10:09:17Z",
 "failures":0}
```

On failure, `failures` and `last_error` appear. In the log:

- `tls: issued certificate for … valid until …, renewal at …`: a new
  certificate was issued.
- `tls: loaded certificate …`: loaded from the cache at startup.
- `tls: certificate attempt N failed, retry in …: …`: a failure and its
  reason.

### Settings

```yaml
tls:
  acme_ip:
    ip: 203.0.113.10         # public IP; behind NAT, the external address
    directory: https://acme-v02.api.letsencrypt.org/directory
    profile: shortlived
    email: ''                # optional ACME contact
    cache_dir: .llm-guard-tls
    renew_before: 72h
    retry_min: 5m
    retry_max: 1h
```

Only `ip` is required; the rest are the defaults.

The `run-public.sh` script fills them in itself. You need to set them
manually only when you run without the script; see
[Configuration](configuration.md#public-mode-tls).
