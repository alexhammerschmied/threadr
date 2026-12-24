# Developer guide: federated reads

The [agent contract](../AGENTS-API.md) and [scope map](../capabilities.json) describe a target API, not a list of working endpoints. A grant is necessary, not proof that a provider supports an operation.

## Provider capability matrix

| Source or test surface | Identity and reads | Search and history | Files | Reply and delivery |
| --- | --- | --- | --- | --- |
| [Synthetic Google Chat](google_chat.md) | Fixture directory, selected sender, DM and opted-in Space | Time windows, pages and gaps; no full-text search | Metadata and download policy check only; no bytes or Drive access | Text reply approval check only; no dispatch or tracking |
| [Synthetic chat and mail context](context.md) | Confirmed selection, scoped incoming evidence | Literal search, timeline, bounded pages and coverage | Permitted metadata only | Read-only |
| Telegram, Gmail | Not implemented | Not implemented | Not implemented | Not implemented |
| WhatsApp, live Google Chat | Not implemented | Not implemented | Not implemented | Not implemented |
| Outlook, IMAP/SMTP, Teams, Matrix | Evaluation only | Not implemented | Not implemented | Not implemented |

For a synthetic local status display, run `cargo run --offline --example connection_status`. Discovery permission controls visibility; a status label does not grant message access or establish coverage.

These are ThreadR capabilities, not vendor API limits. The Google Chat fixture and context session are separate library surfaces, not an integrated pipeline. [Identity examples](identity.md) use synthetic contacts. The [stdio, HTTPS and relay fixtures](synthetic-connector.md) exchange capability status only. None establishes live silent reads, complete history or end-to-end delivery.

## Cache modes and privacy boundaries

| Mode | Content and lifetime | Availability |
| --- | --- | --- |
| Zero Retention (default) | Process authorized evidence on demand. No result reuse across requests, persistent message or attachment archive, content index, embeddings, content logs or background sync. | Default even with the feature compiled (`Policy::ZeroRetention`). |
| `Policy::Ephemeral` | Complete authorized responses encrypted in RAM; 60 seconds. | Local Rust API after explicit consent. |
| `Policy::Extended` | Same content; 900 seconds. | Separate explicit opt-in. |

Both optional modes retain content across requests and are **not Zero Retention**. The [time-limited query cache](query-cache.md) requires Linux, `libsodium.so.23` and `--features query-cache`. No adapter, connector, relay or agent operation enables it. The durations are prototype choices, not product commitments. Reuse expires from load start on a monotonic clock (suspend may pause it); hits never extend it. Expired entries are reclaimed on queries or explicit `purge_expired()`, not by a timer.

Trusted callers must isolate consent boundaries, bind keys to principal, scope, grant generation, source and exact query, and validate current access, availability and revision even on hits. Deny on failure; without a reliable revision read uncached. Never use cached data as offline fallback or cache attachments, cursors or partial results. On logout, revocation, narrower permissions or consent withdrawal, immediately drop the instance or configure `Policy::ZeroRetention`. Encryption does not protect against a compromised process, dumps or swap.

Zero Retention concerns additional content storage by ThreadR. The synthetic source dataset lives in memory for the fixture lifetime. Callers hold returned values. Session cursors may contain sensitive query and identity metadata, not message bodies; the context cursor's five-minute lifetime is **not** a content TTL. Drop results and cursors promptly. Memory release does not promise secure erasure.

In the design, credentials, protocol state and confirmed links stay with the user-controlled connector. Disclose adapter-specific persistence before connection. Providers retain their own history; agents and model providers may retain supplied evidence. A TLS-terminating relay can read what passes through it. Revocation blocks future authorized access, not copies already shared. No zero-knowledge guarantee.

## Offline demo

From the repository root with Rust 1.96 and Cargo, run the integration tests against generated fixtures:

```sh
cargo test --locked --offline --test google_chat --test context
```

Look for `selection_precedes_scoped_silent_reads_and_preserves_provenance` and `coverage_keeps_empty_gaps_and_failures_distinct_beside_healthy_data` to pass. The first checks selection before reads and where evidence came from. The second shows why an empty result with complete coverage differs from missing history or a failed source. These tests need no account, credentials or network. They do not send a reply.

See the [roadmap](../README.md#roadmap) for proposed integrations. Publishing requires separate approval.
