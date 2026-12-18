# Model S: listener L + one-time MC ticket

The current profile after the S5 review: **the first ticket and renewals are
delivered only via postMessage after an origin/source check**. The iframe URL
contains no ticket, including in the fragment; the coordinator canceled the
original fragment delivery. The L/M contract: [contract.md](contract.md).

## Placement and metadata

L and S are a single dedicated HTTPS listener of the plugin, on an origin
different from MC and CPA. M stays on the management routes with the full
key. CPA doesn't accept a limited bearer. The management issuer and the
listener share an internal ticket/session store. S requires neither a new
gateway nor a CPA patch.

In the current CPA, a menu has only path/menu/description. The plugin ID must
be llm-guard; the marker is **the exact description
`llmguard.portal_s.v1`** on the plugin's resource menu. Menu is the
human-readable name, and path is a registered regular GET resource with
public instructions to update MC for old clients. The MC patch intercepts
this menu before the resource iframe; no arbitrary metadata fields are added
to CPA. The profile belongs to llm-guard and uses fixed endpoints:

| HTTP | Endpoint on the configured CPA origin | Access |
| --- | --- | --- |
| GET | /v0/management/llm-guard/portal-s | MC management key |
| POST | /v0/management/llm-guard/ticket | MC management key |
| POST | /v0/management/llm-guard/ticket/revoke | MC management key |

The path prefix of the configured apiBase (for example, /cpa) is kept before
/v0. The path isn't taken from the iframe or the descriptor. MC uses an
in-memory captured API client pinned to the connection revision. After an
explicit click on Open (with an explanation that the saved key will be
removed), rememberPassword is set to false through the existing auth store:
the persisted object is overwritten without the key. A key the user saved
before S isn't declared "never stored"; the bridge itself doesn't read
storage and doesn't write credentials or tickets there. On logout and on a
connection change, stale responses are ignored. The issuer requires plugin
ABI schema >= 6.

GET portal-s returns:

```json
{"schema":1,"instance_id":"stable-instance","listener_url":"https://host:9443/console/","scopes":["read","reveal"]}
```

This is a server/admin-configured allowlisted destination, not a URL from the
iframe. Only an absolute HTTPS URL without credentials/query/fragment and with
a separate origin is allowed. MC shows the destination before the Open portal
S button. Scopes are a unique subset of read/reveal/edit/promote, and read is
mandatory; the server still checks grants and permission dependencies. The
descriptor contains no tokens or keys.

## First sign-in through ready/ticket postMessage

1. MC gets the descriptor and shows the plugin ID llm-guard, the destination,
   and the scopes. Clicking Open loads the clean listener_url into the iframe:
   no ticket in the query/fragment or the DOM src. No ticket is issued until
   the listener is ready.
2. The portal generates a nonce from 32 random bytes (base64url without
   padding) and sends it to the configured parent MC with an exact
   targetOrigin: `{type:"llmguard.console.ready",schema:1,instance_id,nonce}`.
   MC checks event.source===iframe.contentWindow,
   event.origin===listenerOrigin, the schema, the instance, and the nonce
   format. A ready from a sibling frame or from the MC origin is rejected.
   Exactly one ready is accepted per open; a repeat doesn't issue a ticket.
3. MC sends POST ticket with the binding {audience:"llm-guard-console",
   instance_id, origin:listenerOrigin, nonce}. The subject is determined by
   the verified management principal; the issuer checks grants and origin.
   TicketWire contains an opaque 256-bit ticket, ID, binding, and expires_at.
   Only the server counts down the 60 s TTL. MC checks the format of
   expires_at and shows the server timestamp, but doesn't compare it with
   Date.now and doesn't decide validity based on the browser clock.
4. MC forwards `{type:"llmguard.console.ticket", ...TicketWire}` only to the
   verified window with the exact listener targetOrigin. The ticket lives in
   memory, not in view.src, URLs, HTML attributes, storage, telemetry, or
   browser history. The key isn't in the payload. The portal checks
   source===parent, the allowlisted MC origin, and the expected nonce/binding,
   and then calls its own /ticket/exchange.
5. The listener checks the actual Origin/hash/audience/instance/nonce/expiry/
   revocation; consume and session creation are atomic. Server-side expiry is
   a final refusal regardless of the MC clock. SessionWire contains a separate
   256-bit bearer with a 15 min server-side TTL; the UI keeps it only in
   memory. The scoped API goes to the listener with the bearer, never to the
   CPA management routes.

Iframe: referrerPolicy=no-referrer, sandbox allow-scripts/allow-same-origin/
allow-forms; the listener doesn't redirect to another origin. MC doesn't
change src after the ack and never stores a token in it, even temporarily.

## Acknowledgment, errors, and renewal

After the exchange, the portal sends the parent only:

```json
{"type":"llmguard.console.status","schema":1,"instance_id":"stable-instance","nonce":"initial-nonce","status":"ready"}
```

Other allowed statuses: expired, origin_mismatch, exchange_failed. No raw
errors, tickets, bearers, or originals. The portal takes the exact MC
targetOrigin from the server allowlist/config, not from the client URL. MC
accepts the event only if event.source===iframe.contentWindow,
event.origin===listenerOrigin, the schema, the instance, and the current nonce
all match. A sibling iframe and wildcards aren't allowed.

On first sign-in, MC waits 15 s for ready, up to 15 s for issuance, and then
15 s for the ack. On failure, it removes the frame and shows a
listener/TLS/frame-ancestors error. A network failure and a CSP denial from a
cross-origin iframe can't be reliably distinguished, so the message is
honestly generic. Expired and origin_mismatch get separate, clear messages. On
a 401 from issuance, polling and automatic retries stop, and MC uses the
existing unauthorized logout. Server error bodies aren't displayed.

14 minutes after an accepted ready, MC requests a new ticket with a new nonce
and sends `{type:"llmguard.console.ticket", ...TicketWire}` to the same
iframe with the exact listener targetOrigin. S13 accepts a renewal only from
a parent with the configured MC origin, checks the binding and the one-time
nonce, exchanges the ticket, and replies with a status containing the new
nonce. The bearer isn't extended until the replacement succeeds; after the
ack, MC revokes the previous ticket, cascading to the old session. Repeated
ready messages don't shift the MC timer. A renewal requires a new ack within
15 s; on error, the frame stays with a warning, and the pending ticket is
revoked. This UI neither extends nor revokes the active session; the listener
decides further authorization. Credentials aren't retried automatically after
an error. A hidden-tab timer may fire late: the listener must reject an
expired session, and a new ticket only creates a new one.

## Revocation and lifecycle

RevokeRequest: exactly one of ticket_id, session_id, or
all_for_subject=true. A TicketID also revokes the session issued from that
ticket. The server keeps the ticket → session link until the session's end of
life, even after the ticket is consumed and expires; the record can't be
deleted based on the 60 s TTL alone. Revocation, consume, and session
creation are serialized: a revoked ticket can no longer create a new session.

On cleanup/navigation/logout/connection change/error, MC revokes **only the
IDs of this portal**, never all_for_subject. After a successful renewal, the
previous ticket is revoked along with its session. On a failed renewal, only
the pending ticket is revoked; the frame with edits stays. AllForSubject is a
separate, explicit admin action (this patch doesn't add a global button); the
server derives the subject/instance.

Issuance isn't aborted on close: a short 15 s timeout lets MC receive a late
response ID and revoke it immediately through the pinned client without
sending the ticket to the frame. The ID is recorded only after the response
passes validation. If the response is lost or invalid, a blanket revoke
without an ID isn't possible; the server TTL remains the fallback. Revocation
is best effort with a 5 s timeout: the network doesn't allow promising
durable confirmation. Disable/restart/grant changes revoke sessions on the
server. The bounded store purges expired records only after all associated
session obligations have expired.

## S13 responsibilities and limitations

- Implement the menu marker and the three management endpoints above,
  negotiated schema >= 6, a descriptor from trusted config, an issuer with
  grants, and a shared ticket store.
- Implement the bootstrap ready → ticket postMessage → exchange on the
  listener, SessionWire, status/renewal postMessage, and all scoped APIs
  without the management key.
- The listener sets CSP frame-ancestors with the MC origin allowlist,
  no-store/no-referrer, TLS, and its own Origin/CORS policy. The MC
  deployment must allow the listener in CSP frame-src. The S bearer doesn't
  require cookie CSRF protection; the L cookie path does.
- The current patch chooses an iframe; the alternative tab isn't implemented.
- MC snapshot 3866a16 uses /v8/management for the other screens and login.
  CPA dbe641f registers both v8 (server_management_v8.go:13–71, including
  config and plugins) and v0; registerManagementV8Routes is called from
  server_management.go:24. There is no baseline incompatibility on this
  point. Plugin-owned routes are available only under v0
  (pluginhost/management.go), so the bridge pins v0 for its routes. A full
  e2e still requires the S13 listener and browser tests.

## S13 implementation

`console/portal.Broker` issues a 60-second ticket and a 15-minute bearer
session. SHA-256 hashes of the tokens are stored; the table is limited to
1024 grants (configurable with Capacity). The exchange is atomic; a repeated
exchange returns 401. The binding includes the instance, the audience, the
listener's HTTPS origin, and a random 256-bit nonce. The server checks
expiry on exchange and on every request. Revocation by ticket_id deletes the
created session even after the ticket has expired. Quiesce, plugin
replacement, and disabling the broker revoke all grants.

The issuer and the descriptor are available only through CPA's verified
management dispatch. The listener has no issuer; the exchange requires an
exact Origin, JSON, and no query. Cookies don't grant access to S. The UI
checks the postMessage source, origin, schema, instance, binding, and nonce;
the ticket and the bearer stay in memory and never reach URLs, Web Storage,
or status messages. mc_origins sets the postMessage allowlist and CSP
frame-ancestors. A CPA route conflict closes M/S; L stays independent.

### Origin validation and sign-in protection

Broker and MC origins are validated by the shared
`console.ValidBrowserOrigin`: HTTPS, no path, query, fragment, userinfo, or
CSP separators. An HTTP management origin is allowed only for a literal
loopback IP, not `localhost`. The dedicated TLS listener adds HSTS; the
embedded CPA portal doesn't add this header. Failed Bearer checks and ticket
exchanges share the limit with L sign-in: 10 failures per minute per IPv4
address or per IPv6 /64 prefix of the connection, then 429 with Retry-After
until the end of the window. Successful checks don't consume the limit;
forwarded headers are ignored.
