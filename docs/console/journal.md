# Journal encryption

`console/journal` stores schema 5 (ciphertext codec version 3). The capture
policy is unchanged: by default the proxy stores originals, and CPA chooses
`journal.capture`; encryption is enabled for every entry regardless of
capture. Directory permissions 0700 and file permissions 0600 remain.

The shared `sqlitefile` checks for a real `0700` directory and a regular
`0600` DB file and rejects symlinks without calling `Chmod`; all connections,
including readers, use `secure_delete=ON`, `synchronous=FULL`, and
`temp_store=MEMORY`.

## Data and the access boundary

`flows` and `hits` keep the metadata needed for lists and SQL analytics: ID,
time, status, endpoint, revision, counters, sizes, spans, markers/synthetic
replacements, and keyed fingerprints. The bodies in JSON contain only
Available/Truncated/TotalBytes; the Original and Path of findings are empty.
`has_original` reports only whether a value exists.

The `secrets(owner, kind, epoch, data)` table stores AES-256-GCM ciphertext
for:

- all four bodies: OriginalRequest, SentRequest, ReceivedResponse, and
  ClientResponse;
- the Original and Path of each finding;
- the HTTP request path.

Snippets aren't stored separately: they are built from the decrypted bodies
and findings after the reveal check. Full YAML rule versions in `versions` are
also encrypted, because rule examples may contain real values. The
fingerprinter remains an HMAC, and its key isn't used for encryption. Metadata
in the DB isn't hidden; encryption protects values, not the fact of activity
as a whole.

A random 96-bit nonce is generated for each field. The AAD is an unambiguous
JSON array with the `llm-guard/journal` domain, the codec version (3), the
exchange ID, the field kind, and the epoch. For a finding, the kind includes
its ID; for YAML, the identifier includes the rule ID and revision.
Ciphertext can't be moved to another exchange or field. A missing cell, a
wrong tag, and truncated data produce an error; an empty original is never
returned on a key error. Authentication doesn't prevent deletion of an entire
entry or a rollback of the whole DB to an earlier consistent version.

Authorization is the responsibility of the console services. **By default,
Store doesn't decrypt originals** and doesn't call the KeyProvider for reads.
Only after the reveal check does the service explicitly add
`journal.WithOriginals(ctx)`. Without this mark, Flow/Hits/analytics return
metadata, and RuleVersion returns ErrRevealRequired. WithoutOriginals removes
a previously granted mark, for example in views where storing originals is
forbidden. Exchange lists and aggregates remain available without keys once
the Store is open. All bodies, including SentRequest, require `reveal=true`
and the `reveal` scope. The historical `journal.rule_version` also requires
reveal. This is an intentional API change: the previous "safety" check of the
sent body itself required reading a potential original. With no key, the
result is `unavailable` with the message `journal encryption key unavailable`,
not an empty response.

## Keys and rotation

`KeyProvider.Current(ctx)` returns the new epoch for writing, and
`Lookup(ctx,id)` returns the read key for an old one. A key contains an ID and
exactly 32 bytes; the provider must be safe for concurrent calls. A host can
pass its own provider to Open.

Both built-in hosts use independent random files
`journal.key_dir/journal-<epoch>.key`. **The key directory must be outside
journal.dir**, including resolved symlink paths; Open rejects a nested path.
Directory permissions are 0700, and key permissions are 0600. The key sources
for history, indexes, markers, and the journal stay separate.

The default value of `journal.key_dir`:

- proxy: `<ca_dir parent>/.llm-guard-keys/journal`;
- CPA: `data_dir/keys/journal` (an explicit value is resolved relative to
  data_dir);
- direct Open without a provider: the sibling directory `<journal.dir>-keys`.

`journal.key_epoch` defaults to `"1"`; 1–64 characters of `[A-Za-z0-9_-]` are
allowed. This is the configured base epoch; automatic rotation may choose its
successor `auto-<random ID>`, recorded in the DB. ActiveEpoch returns the
actual current epoch. A new file is created atomically with fsync of the file
and the directory, and existing files are never overwritten. A known key isn't
recreated if it's lost, even when it no longer has live entries.

**Store journal backups and key backups separately**, with different access
permissions and separate backup jobs. A snapshot of the whole data_dir or the
parent directory can combine them again: choosing different subdirectories by
itself doesn't prevent that. A DB backup without the keys is useless for
reveal. Encryption doesn't protect against process compromise or simultaneous
theft of the DB and the keys.

Clearing temporary byte buffers during re-encryption is best effort: Go
doesn't guarantee erasure of strings, internal AES schedules, or GC copies.
Encryption at rest doesn't protect against reading process memory, heap/core
dumps, or swap.

### Fingerprint key and schema 5

The same key_dir contains an independent 32-byte HMAC key `fingerprint.key`
with permissions 0600. It is created once and doesn't depend on encryption
epochs. Include it in **key** backups, separately from the DB. If the key is
lost, replaced, a symlink, or has broad permissions, Open refuses; a known
key is never recreated.

Open automatically moves value_salt from schema 4 to fingerprint.key,
preserving fingerprints and verdicts. Only an HMAC check tag remains in meta.
A short transaction and a WAL checkpoint remove the salt from the DB files
without VACUUM. If a reader holds back the checkpoint, Open returns an error
stating that schema 5 is already committed but cleanup isn't finished yet.
Stop the other readers and start again: every Open repeats the checkpoint
until confirmation of successful cleanup is written to meta. Schema 3 first
goes through the epoch counter migration and then this migration. The move
requires write access to key_dir. Before the move, the key is verified to
belong to the journal: one stored cell is decrypted with its original AAD
using an epoch key from secrets, versions, or epoch_usage. A matching epoch
name in someone else's key_dir isn't enough. If there are no stored encrypted
cells, ownership can't be verified cryptographically: the existence and
format of the existing key are checked, and the operator must confirm the
correct key_dir. Verifying a stored epoch lets you upgrade the journal and
choose a new key_epoch at the same time; Open creates it the usual way. If
the journal doesn't mention any epoch, the migration requires an existing key
for the configured epoch (or for its active successor); without it, Open
refuses before moving the salt and creating files. In that case, specify an
existing epoch or explicitly prepare a key for the configured epoch in a
verified key_dir. Old binaries can't open schema 5. Custom KeyProviders must
implement FingerprintKey(context.Context) ([]byte, error); during migration it
must return the previous value_salt, and afterwards the same stable key.

Old schema 3/4 backups still contain the salt. If such a backup may have
leaked, stop the hosts, delete journal.db (with its WAL/SHM) and
fingerprint.key, and then create a new journal; history and verdicts are
lost.

### Moving keys from the original schema 3

Stop all proxy/CPA instances. Move **the whole** previous `journal.dir/keys`
to a new directory outside the journal; don't copy it while keeping the old
instance. For example, for the proxy with a new path:

```sh
install -d -m 700 /secure/llm-guard
# /secure/llm-guard/journal-keys must not exist yet.
mv -- .llm-guard-journal/keys /secure/llm-guard/journal-keys
chmod 700 /secure/llm-guard/journal-keys
chmod 600 /secure/llm-guard/journal-keys/journal-*.key
```

Set `journal.key_dir: /secure/llm-guard/journal-keys`, keeping the previous
key_epoch, and then start the hosts. For CPA, move the keys to
`data_dir/keys/journal` or another configured path inside data_dir but outside
journal.dir. Open refuses while the previous keys directory inside the
journal isn't empty, including temporary key files. You don't need to rewrite
ciphertext to move keys; the new-format counters trigger rotation of the old
epoch, whose previous nonce budget is unknown. Old backups that include the
DB together with the keys also need to be reviewed.

### Random nonce budget

Each AES-GCM cell consumes one random 96-bit nonce. The planned ceiling is
2³² encryptions per key; the implementation automatically changes the key
**no later than 2²⁴ attempts** (256 times earlier). All bodies, findings,
YAML, and Rewrap count, including excess reservations, repeated versions, and
rolled-back transactions. The counter doesn't decrease on TTL cleanup. The
budget is reserved in a separate synchronous=FULL transaction **before**
encryption, so a failed data commit doesn't return the spent nonces.

epoch_usage stores the accumulated usage, and epoch_heads stores the current
successor of the base. Reservations are serialized across processes. FileKeys
creates an independent random key automatically; an external
RotatingKeyProvider can do the same. Without NewEpoch support, writes return
ErrRotationRequired before the budget is exhausted until the host changes
Current. A key with unknown past usage (old schema 3, or a key file from
another or deleted journal) is allowed for reads but is replaced with a fresh
one before the next encryption.

Don't fork a live DB with the same keys into independent writers, and don't
roll back the counters from an old backup while hosts keep running: this
would split the shared usage. To restore, stop all writers and set a **new**
base key_epoch, keeping the previous keys for reads and Rewrap.

To rotate, change `journal.key_epoch` to a new name on all writers and restart
them. New entries are encrypted with the new epoch immediately. Every minute
(or more often when TTL < 1 minute), the Writer deletes expired entries and
re-encrypts up to 128 fields and 128 YAML versions per transaction. This
maintenance also runs under audit_required. Rewrap first reads and decrypts
the candidates, then reserves exactly the number of cells prepared for
re-encryption. Unreadable cells don't consume budget; an empty call doesn't
create a new epoch even when the budget is exhausted. Budget-driven rotation
is triggered by the next write. After the reservation commits, Rewrap updates
only cells that still have the previous epoch and ciphertext: entries replaced
or deleted concurrently are skipped, and the already reserved budget isn't
returned. A corrupted cell isn't overwritten; its healthy neighbors are
rotated, the cursor advances, and the maintenance error is immediately
reported to slog with a safe code and to the console health status:
healthy=false, problems[].code=journal_maintenance_error. The maintenance
error status is cleared only after a full pass without errors, not on an
empty tick after a broken cell; repeated identical errors don't flood the
log. Writer.Close also preserves the maintenance error.

To speed up rotation and check references, stop the hosts first:

```sh
# From the repository root with go.work; first switch the host to epoch 2.
go run ./console/cmd/journal-maintain --dir .llm-guard-journal --key-dir .llm-guard-keys/journal --epoch 2 --action rewrap
go run ./console/cmd/journal-maintain --dir .llm-guard-journal --epoch 2 --action epochs
```

Delete an old key only after **all** writers have moved to the new epoch and
its `EpochReferences` is zero. The counter includes YAML versions too. The CLI
prints JSON with active_epoch, references (reference counts per epoch),
schema_version, and usage (nonce usage per epoch). epochs only reads: it
doesn't migrate the DB, doesn't require keys, and doesn't create them. **Run
inspect and epochs only on a stopped host or on a consistent copy of the
journal; don't run them while the host is running.** The immutable read
doesn't track concurrent SQLite changes and can return an inconsistent result
while the host writes. With the hosts stopped and an empty or missing WAL, an
immutable read is used without creating -wal/-shm. A non-empty WAL is read
together with the existing -shm; if -shm is missing, complete a checkpoint
first so that inspection doesn't create files and doesn't skip entries from
the WAL. Don't start the hosts during offline inspection. rewrap requires an
existing key for the target epoch: switch the host to that key_epoch first.
Don't delete active_epoch even when it has zero references; before deleting
other keys, stop all writers so that no unfinished reservations remain. Open
and the CLI don't delete entries by TTL. Only the host's Writer performs
automatic cleanup, with the first tick no later than min(TTL, 1 min);
embedding hosts without a Writer must call Prune explicitly. The CLI --ttl
flag is removed. Keep the keys for backups until the corresponding backups
are deleted, even if the live DB no longer references them.

## Schema 2 migration

There is no automatic reset or mixed plaintext/ciphertext reading. Open
refuses schema 2. This version takes an explicit **clearing** path; importing
old originals isn't implemented. Stop the proxy and CPA, and then run:

```sh
go run ./console/cmd/journal-maintain --dir .llm-guard-journal --action clear-legacy --confirm-delete-plaintext
```

The command accepts only schema 2, requires exclusive SQLite access, clears
all tables (including verdicts and the fingerprint salt), uses secure_delete,
leaves WAL mode, and runs VACUUM. The next start creates schema 5. The command
doesn't create a plaintext backup. Old backups, filesystem snapshots, and
physical remnants on CoW/SSD must be handled separately: SQLite doesn't
promise hardware erasure. Moving the old file next to the new journal is
neither a migration nor a removal of the plaintext originals.

## Writes and measurements

In WAL mode, the journal uses separate pools: one write connection with BEGIN
IMMEDIATE and up to four read-only connections. Waiting for another writer is
limited by a 5 s busy_timeout. The reader pool opens after migrations, key
checks, and the checkpoint; analytics don't occupy the RecordDurable
connection. RuleAnalytics, Report, and Facets read a single snapshot with a
shared TTL boundary, so a concurrent Prune doesn't split aggregates and
examples. When revealing Flow/Hits/RuleAnalytics and during Rewrap, the key
and the AEAD are cached per epoch only for the duration of one call, with no
long-lived key cache.

The Writer's asynchronous queue and limits are unchanged: encryption runs at
Put in the background. RecordDurable encrypts and commits synchronously. All
connections now use `synchronous=FULL` for durable nonce counters, even for
background writes. A key error is returned in audit_required; a successful
audit without an encrypted commit is impossible. Sizes: 128 KiB per body, up
to 512 findings, and a total finding details budget of 128 KiB, as before
schema 3.

On linux/amd64, Xeon Gold 6448H, Go 1.26.10: AES-GCM + nonce + AAD on 128 KiB
takes 82–88 µs (1.50–1.59 GB/s), 10 allocations, about 141 KB/op. A Put of one
128 KiB body with an SQLite transaction takes 1.31–1.32 ms, about 287 KB/op.
This is a local microbenchmark with an in-memory KeyProvider, not an SLA for
disk or an external KMS.

Synchronous RecordDurable with `synchronous=FULL` and prepare on the same
test bench: 4.59–5.18 ms per 128 KiB, about 418 KB/op (181 allocations). A
significant part of this time is the commit to storage, not AES-GCM.

SQLite gets `temp_store=MEMORY` on every connection (including after a
connection is replaced and in clear-legacy). Temporary sorts don't create
data files in the system /tmp. The DB and the WAL stay in journal.dir; this
isn't a promise of protection against system swap or process memory dumps.

With the durable nonce budget in place, Put performs two FULL commits (the
reservation and the data). A rerun on a shared test bench: AES-GCM 119 µs,
Put 7.00 ms, RecordDurable 7.30 ms per 128 KiB. The earlier results above are
the baseline implementation before usage accounting, not a promise of current
speed.

In the package preview, read permits the catalog comparison, but replaying
stored requests runs only with reveal. The CPA native status also returns
`journal.maintenance_error`.

Schema 3 is automatically upgraded to schema 4: epoch counters are added, and
existing originals are neither decrypted nor rewritten. The AAD version stays
3. Raising the DB version prevents old binaries from writing without nonce
budget accounting; unknown previous usage requires a new epoch for writes.
