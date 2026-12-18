# Persistent history: schema v4, node codec v3

`console/store.Store` implements `engine.StateStore` for the proxy and CPA. The
host passes a trusted Scope and the key sources, starts maintenance, and
observes its errors. The Engine key interface doesn't change.

## Storage and isolation

The shared `sqlitefile` rejects symlinks and broad DB permissions (`0600` is
required) as well as group/other write access to the parent directory; on
every connection it enables `secure_delete=ON`, `synchronous=FULL`, and
`temp_store=MEMORY`.

SQLite/mattn v1.14.32 was chosen because the project already uses it as the
journal driver. WAL, `synchronous=FULL`, foreign keys, and a 5-second busy
timeout. One writer connection with `BEGIN IMMEDIATE`; a separate read-only
pool (4 connections by default) with `mode=ro`, `query_only=on`, and deferred
read transactions. Load doesn't take the write lock and reads a consistent
snapshot/chain while another connection writes. Multiple processes on one
**local** file are supported, but not on a network filesystem. Opening a
current-schema file is also read-only; the write lock is needed only when
creating the file or for the automatic schema migration 2 → 3 → 4. Two writers
are still serialized; when the busy timeout is exhausted, the operation
returns a safe error.

| Table | Contents |
| --- | --- |
| state_meta | schema version 4, index key check |
| state_scopes | Scope HMAC, encrypted Scope for background maintenance, entry counter |
| state_chains | Scope/ChainID HMAC, expires, epoch, HMAC proof, chain entry counter |
| state_snapshots | Scope/response/chain HMAC, version, epoch, encrypted node, base (base response HMAC or NULL), depth |
| state_renewals | Scope/chain/completed ID HMAC, epoch, HMAC proof |
| state_epochs | epoch → reference count in chains + snapshots + renewals |
| state_epoch_usage | epoch → accumulated count of stored snapshot encryptions |

All row identifiers are HMAC-SHA256 with separate scope, chain, and response
domains. Inputs are length-prefixed, so NUL, separators, and invalid UTF-8
don't create ambiguity. Chain/response indexes include the Scope namespace.
The DB contains no plaintext Tenant, Client, Backend, ChainID, or provider
response/completed IDs. The ChainID is stored inside the encrypted snapshot;
the raw response/completed ID isn't needed at all after the index is
computed. The raw Scope is stored in an encrypted envelope so that background
rotation can reach the scope-dependent key provider.

The schema, key epoch ID, expiry, counters, ciphertext lengths, and the
equality structure of the HMAC indexes are visible. This enables indexed TTL,
quotas, reference counting, and lookup. No size padding is added. Record
equality, volume, and timing are visible; the content of sensitive
identifiers is hidden from anyone reading the disk without the keys.

## Deltas

`Load` returns a snapshot with an untrusted `StateSnapshot.WithBase` hint.
`Publish` verifies the base in the same write transaction: the scope and the
chain must match, the base must be live, and all nine fields of each of its
pairs must be present unchanged in the new snapshot. Then only the new pairs
and a reference to the base are stored; an empty delta is allowed. If the hint
is wrong, or the base is unavailable or corrupted, a standalone node is
stored. DB errors and context cancellation remain errors. Verifying the hint
doesn't suppress errors from mandatory rotation or from the chain metadata
check.

`MaxDeltaDepth` limits the write depth: once the limit is reached, the next
node is standalone. For k turns with m new pairs per turn, a checkpoint
snapshot appears every L=D+1 turns. If q=⌊(k−1)/L⌋, the number of stored pair
instances is m·[k + L·q·(q+1)/2], i.e. approximately m·[k + k²/(2·(D+1))].
This estimate is for a single sequential chain with correct base hints and no
branching; body size also depends on the length of the pair fields and node
headers. For k ≤ D+1 the volume is linear; beyond that, checkpoint snapshots
add O(m·k²/D), so strict linearity for long histories isn't promised.

D=32 was chosen based on measurement: for 1000 turns with 5 pairs each, the
bodies take about 8.60 MB instead of 261 MB. For 10000 such turns, the
estimate is **0.8–0.9 GB of bodies for one chain**; SQLite pages, indexes,
and WAL need additional space. This is an extrapolation, not a measurement of
10000 turns. A small depth bounds the cost of materializing the base. For
very long sessions, raise `MaxDeltaDepth` (for example, to 1024) to get a
smaller volume at the cost of more expensive reads, or lower
`MaxEntriesPerChain` to limit the length of the stored history; when the
limit is exceeded, Publish returns `ErrLimit`, so the continuation must start
in a new chain. Lowering D doesn't prevent reading deep nodes that are
already stored: the read limit is 65536.

A standalone node is read with a simple point query. For a delta, at most two
node queries run: a check for a standalone node and one bounded CTE over the
ancestors; there are no separate queries per ancestor. Both queries and the
chain metadata check run in a single consistent transaction. The AAD binds
base and depth to the node's address and epoch. A corrupted ancestor, a
cycle, a repeated marker, or exceeding the aggregate limits yields
`ErrCorrupt`, not a cache miss. Nodes are deleted only as whole chains, so
there is no recursive FK cascade over base. Rotation encrypts each node
separately, preserving base and depth; the budget still spends one encryption
per node.

## Keys

```go
type StorageKeyProvider interface {
    Current(context.Context, engine.Scope) (store.StorageKey, error)
    Lookup(context.Context, engine.Scope, string) (store.StorageKey, error)
}
type IndexKeyProvider interface {
    IndexKey(context.Context) ([]byte, error)
}
```

The host wires up both sources. A StorageKey is an immutable epoch ID and 32
random bytes of AES key. The provider is safe for concurrent use; returned
slices must not change during copying or the call. IndexKeyProvider returns a
**different**, stable, random 32-byte master key. The marker HMAC, journal
fingerprint, storage encryption, and index master must not use the same
material.

The index master is **unique to each installation**; a shared key is
acceptable only for proxy/CPA processes that use the same DB. The host stores
the index key, the storage key, and the marker key separately: either as
independent sources or via HKDF with different domains. Open can't verify
this separation; S11/S12 must verify it with tests of the key source setup.

The index key and the AES key for scope envelopes are derived separately from
the index master through a domain-separated HMAC-SHA256 KDF. The index master
itself isn't stored. The key check at Open prevents a silent miss when the
same DB is opened with a different master. The index master doesn't change
when storage epochs rotate. Replacing it requires an offline index rebuild as
a separate migration; automatic replacement isn't implemented.

Snapshot AES-256-GCM uses a random 96-bit nonce. For a v3 node, the
associated data contains the domain, codec version, Scope HMAC, chain HMAC,
response HMAC, epoch, base, and depth. Changing the address, the epoch, or
the ciphertext fails verification. All pair fields (including originals,
aliases/groups, and provenance) as well as the raw ChainID are encrypted
**before** SQLite is called. The scope envelope is a different AEAD domain
under a separate derived key.

Chain and renewal proofs are HMAC-SHA256 with a key derived from the storage
epoch through a separate KDF domain. For a chain, the proof covers the
corresponding HMAC indexes, epoch, and expires. There is no nonce here and no
spending of the GCM nonce budget. For snapshots, the store limits each epoch
to **2³⁰ stored encryptions**. `Publish`, `Renew`, and `Rewrap` spend the
shared `state_epoch_usage` counter immediately before encrypting, in the same
transaction as the data. Exceeding it returns `store.ErrRotationRequired` and
rolls back the entire transaction. Repeating an already stored entry in the
current epoch doesn't spend budget; deletion, Prune, and restarts don't
restore it. One epoch ID must always mean the same key; don't use one key
under different IDs or in independent DBs with separate counters.

This is a budget of stored ciphertexts, not of all `AEAD.Seal` calls: on
rollback, the spending is rolled back too. The random nonce was actually used
in that case, but the rolled-back ciphertext isn't returned through the API
and doesn't become an accessible record. In this model, a rollback doesn't add
an observable pair of ciphertexts with the same nonce. The accounting doesn't
protect against restoring an old copy of the DB, tampering with the counters,
or observing the process's internal buffers. Historical spending before the
migration is unknown. For scope envelopes under a stable derived key, the
previous 2³² limit remains the host's responsibility; this change doesn't
rotate their format or key.

Keys and plaintext exist in process memory. Clearing temporary byte buffers
doesn't guarantee destruction of the AES key schedule, strings, or Go GC
copies; no protection against access to process memory is claimed. Errors
don't reveal raw provider/SQL errors or pair contents. The DB is created with
0600; insecure existing files are rejected. The parent directory is trusted,
usually 0700, and the host creates it.

## Completable rotation

On `ErrRotationRequired`, the host must change the history key; Store has no
automatic rotation. Reading existing data keeps working.

1. All processes switch `Current` to the new epoch; the old material remains
   available to `Lookup`. Epoch IDs are immutable; Current is stable so that
   the sweep converges.
2. Any Publish/Renew re-encrypts the old snapshots of **the entire affected
   live chain**, including the parent and siblings, and re-signs the
   metadata/renewals. Even a no-op replay performs a rewrap but **doesn't
   extend the TTL**.
3. `Rewrap(ctx)` processes the remaining live chains, one transaction per
   chain; `Run(ctx)` calls it after Prune. An error in one chain doesn't stop
   processing of the others. Enumeration is paginated, plaintext is processed
   one node at a time without materializing ancestors, and chain size is
   bounded by the settings.
4. `EpochReferences(ctx)` reads the transactional counters. You can remove the
   old key only when all writers have switched and the epoch has no
   references. Expired rows before Prune are counted too. Backups require a
   separate key decision.

The counters are maintained by SQLite triggers on insert/delete/update of the
epoch and on FK cascade; a rollback reverts the counters together with the
data. Entries aren't recounted with `count(*)` on every publication. `Rewrap`
doesn't change the expiry time. It spends the new epoch's budget and works
after the old one is exhausted; the new epoch must have room for an entire
chain. If the old key is missing, live history yields `ErrKeyUnavailable`;
rotation can't recover material that is already lost. Store never deletes
keys on its own.

## TTL, cleanup, semantics

- Publish is an atomic put-if-absent-or-identical. Marker/Original/AliasType/
  Group are compared regardless of order and provenance; the original
  provenance is kept. A conflict is `ErrConflict`. Empty pairs mean a known
  parent without substitutions (S11); a new empty ChainID is generated.
- A new publication extends the whole chain; an identical repeat doesn't
  extend the TTL. Load returns an independent copy and doesn't extend the TTL.
  At the exact expiry boundary, there is no result: `(zero, false, nil)`.
- Renew stores only the original ancestor and the completed ID, not the pairs
  of the unstored child. A repeated completed ID or an already published child
  is a no-op for TTL. A conflict on a live ancestor is forbidden; after
  expiry, the original parent can be restored.
- An active Exchange holds a detached snapshot. Prune deletes rows but not
  this copy; a long request may call Renew after expiry. No Pin/Release API is
  needed.

Global cleanup runs only through Prune/Run, **outside** Publish/Renew
transactions. To reuse an expired address, Publish/Renew perform a separate,
bounded DELETE of only those chains of this Scope that are affected by the
parent/ID or by an explicitly specified ChainID; this isn't a global sweep.
The publication then runs in its own atomic transaction. Corrupted unrelated
rows aren't involved.

**Expired rows are deleted without Lookup and without proof verification.**
Tampering expires into the past can destroy history but can't reveal pairs; it
is treated as expiry. Tampering expires into the future doesn't bypass
authentication: Load of a live entry verifies the proof before returning
data. Disappearance of an entry and a full backup rollback aren't detected
without an external trusted log. Counters are operational data, not
protection against an owner who can rewrite the entire DB, indexes, or
triggers.

Run keeps working after an error and retries at the next interval. The host
must wire up `OnMaintenanceError` for visible diagnostics; the callback must be
fast, must not panic, and must not log sensitive values. Context cancellation
ends Run; Close also stops the loop. On shutdown, the host cancels the
context, waits for Run, and closes the Store. Key sources remain the host's
property.

## Codec, limits, and configuration

Binary codec v3 (reading the old v2 is preserved): big-endian uint32 version,
pair count, length-prefixed ChainID, then nine length-prefixed strings per
pair: Marker, Original, AliasType, Group,
Origin.ExchangeID/OccurrenceID/RuleVersion, RuleID, EntityType. Sizes,
duplicate markers, empty markers/originals, and trailing bytes are checked.
No UTF-8 normalization.

| Options | Default when zero |
| --- | --- |
| Path, TTL, Keys, IndexKeys | required; TTL > 0 |
| MaxPairs | 100000 |
| MaxSnapshotBytes | 32 MiB of encoded plaintext, up to 1 GiB allowed |
| MaxDeltaDepth | min(32, MaxEntriesPerChain); from 1 to min(MaxEntriesPerChain, 65536) |
| MaxEntriesPerChain | 10000 snapshots + renewals |
| MaxEntriesPerScope | 100000 snapshots + renewals **per Scope** |
| Readers | 4 read-only connections |
| CleanupInterval | min(TTL, 1 minute) |
| Clock | time.Now, concurrent-safe, Unix nanoseconds range |

Scope components and raw IDs are limited to 1024 bytes. Exceeding a quota
yields ErrLimit, without evicting live history. One client's quota doesn't
consume another's; the check reads two point counters by index. Expired
unrelated entries free up quota after Prune, so maintenance must be running.

The overall physical disk/WAL/backup budget remains the host's responsibility
(filesystem quota or separate files per trust boundary). `MaxDatabaseBytes`
isn't added: a shared hard ceiling would again create a cross-scope refusal;
SQLite page_count doesn't bound the WAL and isn't a strict guarantee. Host
admission must limit the number of Scopes.

Hosts configure the store; `console/store` has no YAML of its own. The actual
keys:

| Host | Where | Keys | Secrets |
| --- | --- | --- | --- |
| proxy | `config.yaml` | `state.store: sqlite`, `state.path`, `state.session_ttl`, `state.tenant`, `trusted_client` | environment variables; see ["Wiring into the proxy"](#wiring-into-the-proxy-s11) |
| CPA plugin | `plugins.configs.llm-guard` | `history.store: sqlite`, `history.path`, `history.ttl`, `history.epoch`, `history.readers`, `history.max_pairs`, `history.max_snapshot_bytes`, `history.max_entries_per_chain`, `history.max_entries_per_scope` | `data_dir/keys` files; see the [plugin reference](../plugins/cliproxy.md#history-conversation-continuations) |

Secret material belongs in a keyring or secret manager, not in YAML. A shared
file requires a common index master, scope model, and providers able to serve
every Scope in the file. Backend must include the credential namespace; Scope
isn't derived from the keys.

## Migration and host checks

Schemas 2 and 3 migrate automatically to 4 at `Open` in a single immediate
transaction. For schema 2, `state_epoch_usage` is created first, and existing
epochs get a usage of 0. The 3 → 4 step adds `base` and `depth` in O(1),
without rewriting bodies: old v2 nodes remain standalone (`base IS NULL`,
`depth=0`). `state_meta.version` and `PRAGMA user_version` become 4. New
nodes use codec v3; they can reference old v2 nodes. Old binaries reject
schema 4; all processes on the same file must be upgraded at the same time.
Rolling back requires a backup.

Seeding with zero keeps writes possible after the upgrade: for history, the
accepted operating scale is row turnover with TTL and quotas, unlike the
journal, which forces old epochs to be exhausted. This doesn't restore the
previous usage and doesn't prove an upper bound on it: rotate old keys with
an unknown service life during the upgrade.

v1 was a preliminary S10 schema before review. v2 changes the indexes,
counters, codec, and proofs, so Open returns a distinct `ErrVersion` for v1 or
an unknown version **before modifying tables**. Automatic v1 migration isn't
implemented: use a new file or arrange a separate offline import that keeps
the old keys. Don't change the schema number manually. `MaxEntries` is
replaced by `MaxEntriesPerScope`, and `IndexKeys` is now required. The error
doesn't enable fail-open.

A plain `go test ./...` runs a single `storetest.Run` suite directly against
SQLite and the real `engine.NewMemoryStore`: `TestContract/sqlite` and
`TestContract/memory`. Alias/group and provenance are included. The legacy
adapter, the nested Go module, and the nested `go test` run are removed; the
tests run in the project's shared `go.work`. Engine doesn't change here.

`store/testdata/cpa_probe.py CPA_BINARY OUTPUT_DIR` builds **two** native ABI
.so files with this Store, starts a separate CPA, and calls the resource
probes in parallel. Verified on CPA v8.1.8/dbe641f linux/amd64: both .so files
load, and 16 concurrent SQLite Publish/Load checks pass. This is a smoke test
of the store inside CPA, not an end-to-end masking test of the working S12
plugin.

A linker version script is mandatory for c-shared.
`store/testdata/cshared/exports.map` exports only the ABI init and the test
probe; `nm -D --defined-only` confirms **0 sqlite3_* exports**. S12 must
include a similar map in the production build, keeping
`cliproxy_plugin_init` and the required public ABI entry points and removing
the test probe:

```sh
go build -buildmode=c-shared \
  -ldflags '-extldflags=-Wl,--version-script=/absolute/path/exports.map' \
  -o plugin.so ./path/to/plugin
```

A regular build without this flag doesn't hide SQLite. The check of two
independent copies in CPA confirms there are no conflicts on the tested
platform; S12 repeats the smoke test on the final production binary/build.
Other operating systems weren't tested.

## Wiring into the proxy (S11)

The proxy selects the store with the `state.store` setting (default `memory`,
i.e. `engine.MemoryStore`, with `Prune` every min(TTL, 1 minute)); `sqlite`
opens `console/store` at `state.path` with TTL `state.session_ttl` and starts
`Run`; maintenance errors are written to the process log
(`history maintenance failed`). If `Publish` or `Renew` exhausted the budget,
the proxy logs `history key rotation required` with the epoch ID once per
process lifetime, and the plugin increments the diagnostic counter
`history_key_rotation_required` (the history key must be rotated). These
messages are produced before the engine converts the error to
`CodeHistory`, without snapshot values or key material; the process keeps
running.

In the proxy, change `LLM_GUARD_HISTORY_KEY`, add the previous key to
`LLM_GUARD_HISTORY_KEY_PREVIOUS`, and restart all processes. In the plugin,
set a new `history.epoch` and restart the host, keeping the old key files
until Rewrap completes and `EpochReferences` is checked.

The keys are environment variables, 32 bytes each in Base64:

| Variable | Role |
| --- | --- |
| `LLM_GUARD_HISTORY_KEY` | current StorageKey; the epoch ID is `h-` plus 8 bytes of a domain-separated SHA-256 of the key, so the epoch is stable and doesn't reveal the key |
| `LLM_GUARD_HISTORY_KEY_PREVIOUS` | previous StorageKeys, comma-separated, returned only by `Lookup` |
| `LLM_GUARD_HISTORY_INDEX_KEY` | index master; never changes |

All of these keys and the marker key (`LLM_GUARD_PROJECT_KEY`) must differ;
otherwise startup is rejected (`cmd/llm-guard TestHistoryKeysMustDiffer`).

Proxy Scope: Tenant is `state.tenant` (default `default`, not derived from the
marker key); Client is `trusted_client` (without it, the store isn't passed to
the engine and continuations are rejected); Backend is `sha256:` over the
provider's format, scheme, and host and all credential headers, with length
prefixes. The store sees the Backend itself only inside the encrypted Scope
envelope and the HMAC indexes.
