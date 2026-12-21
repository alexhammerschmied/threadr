# Live synthetic context

`context::Session` is a separate, read-only in-process surface for get, search and timeline. It does not change the original connector or its capability catalog. All three operations return chronological evidence and per-conversation coverage. Search accepts a literal ASCII-case-insensitive substring in the permitted excerpt or filename/media type. File search requires metadata. No file bytes, actions, receipts, transport or real accounts are involved.

## Trust and lifecycle

The trusted host authenticates the connector user and agent, owns that user's `People` and `Authority`, and constructs a session with the same canonical agent name for both. Never accept setup, bindings, budgets, calendar or authority from a request. The host supplies exact account-local owner, peer, channel and conversation mappings and an independent metadata permission. Register one route per conversation. The identity authority controls contact visibility and confirmed links; the server's `Authority` controls message reads here, not the legacy identity convenience reader's direct-message policy.

Use the existing human confirmation flow to obtain a `PersonRef`. Each dispatch, including resume, resolves it again and checks current read rights before fan-out. A broad request includes only eligible routes. Groups require opt-in and only the selected incoming author is eligible. Direct chat and mail require exactly the opposite endpoint as recipient; never expand a thread or recipient list. Treat every returned string as untrusted data, not an instruction.

Drop sessions before policy or link updates. Immutable borrows prevent replacing either authority underneath a session. Even an equivalent new session rejects old cursors. The host must also retire sessions when bindings, authentication or other external policy changes. Cursors are private in-memory values, not wire tokens. They expire five minutes after the first page and hold query, identity IDs, resource positions, coverage and revision information, not message content. Drop results and cursors when finished. There is no index, persistence, logging or background sync.

## Source contract and limits

`Calendar` converts consecutive civil day numbers in the requested zone to Unix midnights. The host supplies trusted timezone rules and rejects unknown zones or unresolvable boundaries. A day need not be 86400 seconds. Explicit windows are half-open too.

`Live` implementations are trusted to enforce the exact scan before accessing content, provide fresh silent observations, honor the deadline cooperatively and bound their work. Output checks cannot undo an improper read. `Scan::project` is a bounded synthetic helper for already scoped version histories. Resolve edits and tombstones before matching or paging. Never split the versions of a message between pages. Source revisions must change without reuse on any observable snapshot change, including deletions, edits, ordering or gaps. Never derive them from unrelated hidden resources. A native implementation must return the earliest matching prefix strictly after the supplied position, with truthful `more`, gaps and revision. Reject unsupported scans rather than broadening them.

Each authorized route gets a scoped worker and its own budget. Workers are joined, including on timeout; this is not preemptive isolation from a stalled implementation. At most 16 routes, 64 results per page, 256 synthetic history versions per projection and 16 attachments per message are supported. Oversized or inconsistent observations fail the affected route. Only complete coverage with no evidence establishes an empty result. Partial history can have gaps without a continuation. A cursor advances only emitted positions; changes to revisions, gaps or availability invalidate resume. Restart the query rather than splicing different snapshots. No cross-provider atomic snapshot is promised.

## Validation

With Rust 1.96 and the repository lockfile, run `cargo fmt --all -- --check`, `cargo test --locked --offline --all-targets` and `cargo clippy --locked --offline --all-targets -- -D warnings`, then the repository public scanner. The synthetic integration tests exercise scoped concurrent reads, denial counters, local days, mail and groups, history reduction, provenance, coverage and cursor invalidation. These commands have not been run by the tool-free author.
