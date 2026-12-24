# Local query cache (optional)

Linux only, `--features query-cache`, system libsodium ABI `libsodium.so.23` required at link and run time. No Cargo downloads. Without the feature the module is absent. No adapter, connector, relay or transport enables it. This is a separate API for trusted local application code, not an agent operation.

## Policy and lifecycle

`QueryCache::default()` is ZeroRetention: no entry or key even after a successful read. Only trusted setup after explicit consent may call `configure(Policy::Ephemeral)` or separately opt into `Policy::Extended`. **Design assumptions, not product requirements:** 60 seconds vs 900 seconds, both RAM only; FIFO up to 64 complete responses of 64 KiB each. Larger values bypass storage. TTL uses monotonic process time from load start, not sliding; suspend may pause the clock. Expired entries cannot hit. Reclamation is lazy on queries or `purge_expired()`; call it during idle periods if required. No background fetch, enumeration, full sync, disk store, archive, logging or export.

Use a separate instance per consent boundary. `clear()` flushes all entries; on logout, revocation, narrower permissions or consent withdrawal call `configure(Policy::ZeroRetention)` or drop the instance immediately. Any configuration discards all entries and keys; initialization failure returns false and leaves ZeroRetention.

## Caller contract

`query(key, validate, load)` calls `validate` even on hits. It must check current grants, membership, source availability and a live revision covering the exact result (including edits and deletions). Return `Err` on denial or unavailability: no loader and no stale fallback. Return `Ok(None)` when a reliable revision is unavailable: read live without caching. Otherwise return `Ok(Some(revision))`; the loader must read the same source snapshot or fail and retry validation. Never reuse revisions for different states. No existing provider is assumed to offer this guarantee. The platform remains authoritative.

Construct `CacheKey` from trusted, canonical, case-sensitive values: tenant, user, agent, effective scope including conversation restrictions and non-reused grant generation, connector including source and account, query schema version, and full canonical query (operation, selected identities, window, filters, metadata flags, page size and any other result-affecting parameters). No display names or credentials. Blank or over-64-KiB fields bypass storage. `load` returns `Ok(Vec<u8>)` only for complete authorized responses; use the error channel or bypass this API for partial coverage, provider cursors, attachments and failures. Bytes are opaque; the cache cannot verify these application invariants.

## Protection and checks

Separate random per-instance keys for libsodium `crypto_auth` over length-prefixed key fields plus revision and XChaCha20-Poly1305 over the response with a fresh 24-byte nonce and the keyed index as associated data. Authentication failure evicts and reloads. Only keyed tags, timing, nonces and ciphertext with authentication tags remain in entries. Keys are wiped on drop. This does not protect against a compromised process, memory dumps or swap; transient inputs and returned plaintext are not securely erased.

Run `cargo test --locked --offline --all-features` for synthetic isolation, denial, freshness, tampering, expiry, policy changes and capacity tests; run without `--all-features` for unchanged default behavior.
