# Live synthetic context

`context::Session` is a separate, read-only in-process surface for get, search and timeline. It does not change the original connector or its capability catalog. All three operations return chronological evidence and per-conversation coverage. Search accepts a literal ASCII-case-insensitive substring in the permitted excerpt or filename/media type. File search requires metadata. No file bytes, actions, receipts, transport or real accounts are involved.

## Trust and lifecycle

The trusted host authenticates the connector user and agent, owns that user's `People` and `Authority`, and constructs a session with the same canonical agent name for both. Never accept setup, bindings, budgets, calendar or authority from a request. The host supplies exact account-local owner, peer, channel and conversation mappings and an independent metadata permission. Register one route per conversation. The identity authority controls contact visibility and confirmed links; the server's `Authority` controls message reads here, not the legacy identity convenience reader's direct-message policy.

Use the existing human confirmation flow to obtain a `PersonRef`. Each dispatch, including resume, first checks the selection epoch, exact link, identity visibility, cursor binding and current route grants in memory. A failed in-memory check or no eligible route stops before any calendar or adapter callback. Only then does the session compute the window. Resume rechecks the resolved window and expiry before contact access. After these checks, `Agent::resolve` refreshes the entire confirmed selection under separate people-read rights. This can call account, capabilities and contact for a linked identity without a message grant, even if the name ultimately fails. Any selected alias may match; all selected contacts must still be visible. This refresh never authorizes a message, excerpt or metadata read. Only eligible routes enter message workers or coverage. A broad request includes only eligible routes. Groups require opt-in and only the selected incoming author is eligible. Direct chat and mail require exactly the opposite endpoint as recipient; never expand a thread or recipient list. Treat every returned string as untrusted data, not an instruction.

Drop sessions before policy or link updates. Immutable borrows prevent replacing either authority underneath a session. Even an equivalent new session rejects old cursors. The host must also retire sessions when bindings, authentication or other external policy changes. Cursors are private in-memory values, not wire tokens. They expire exactly five minutes after the first page is ready to return. Initial dispatch time does not consume that lifetime, and resumes never extend it. Cursors hold query, identity IDs, resource positions, coverage and revision information, not message content. Drop results and cursors when finished. There is no index, persistence, logging or background sync.

## Source contract and limits

`Calendar` converts consecutive civil day numbers in the requested zone to Unix midnights. The host supplies trusted timezone rules and rejects unknown zones or unresolvable boundaries. A day need not be 86400 seconds. Explicit windows are half-open too.

`Live` implementations are trusted to enforce the exact scan before accessing content, provide fresh silent observations, honor the deadline cooperatively and bound their work. These trusted callbacks must be non-panicking and silent even on malformed data: return a typed `Failure`, never print, log or panic with a payload. A join error is not panic isolation: the process panic hook can run before join. No hook is installed or replaced. Output checks cannot undo an improper read. Use `Scan::allows_header` on structured envelopes before opening excerpts or requested metadata; enforce `Scan::check_revision` against the current scoped snapshot before accessing payloads. `Scan::project` is a bounded synthetic helper for already scoped version histories. Resolve edits and tombstones before matching or paging. Never split the versions of a message between pages. Source revisions must change without reuse on any observable snapshot change, including deletions, edits, ordering or gaps. Never derive them from unrelated hidden resources. A native implementation must return the earliest matching prefix strictly after the supplied position, with truthful `more`, gaps and revision. Reject unsupported scans rather than broadening them. A known earliest timestamp excludes a missing prefix, not the readable suffix. `Report::missing_prefix` preserves that range even if the suffix is unavailable. For example, with a ten-second limit and earliest time 10, `[0,30)` reports `[0,10)` missing and `Unavailable(LimitExceeded)` for the unscanned remainder. A provider batch must already be strictly ordered with unique message keys; the merge rejects rather than repairs a broken prefix. `read_segment` can certify an empty scanned prefix with `more` and a strictly advancing exclusive instant inside the window. Finish every tie before advancing. The worker follows at most 16 segments under one deadline and revision before merging; invalid progress or exhaustion fails the route, never silently skips rows. An empty `more` batch without that certificate is invalid.

Each authorized source account gets one scoped worker. Accounts run in parallel. Eligible conversations on an account run in registration order under one absolute deadline measured from fan-out, using the smallest eligible route budget on that account. Denied routes contribute neither work nor budget. Each conversation retains its own report; an exhausted deadline leaves remaining conversations unavailable with a timeout. Workers are joined, including on timeout; late results are discarded, but a slow or stalled callback can delay the whole page. Budgets are cooperative, not a wall-clock response guarantee. At most 16 routes, 64 results per page, 256 synthetic history versions per projection and 16 attachments per message are supported. Oversized or inconsistent observations fail the affected route. Only complete coverage with no evidence establishes an empty result. Partial history can have gaps without a continuation. A cursor advances only emitted positions. It retains the bounded unconsumed prefix of keys and instants, the suffix promise and up to 4096 emitted keys per route, never excerpts or attachment metadata. Resume rejects contradictory prefixes, exhausted routes growing again, repeated keys, global order regressions and changes to revisions, gaps or availability. Exceeding the key bound fails closed; narrow the window. The host cannot detect every lie about an unseen suffix or a changed payload at an unchanged position, so revision enforcement is mandatory. Restart the query rather than splicing different snapshots. No cross-provider atomic snapshot is promised.

## Validation

`Cargo.toml` declares `edition = "2024"` and `rust-version = "1.96"`. The existing CI checks tracked files and scanner behavior, then builds, formats, lints all targets and tests with all features:

```sh
python3 scripts/check-public-tree.py
python3 scripts/check-public-tree.py --self-test
cargo +1.96.0 build --manifest-path Cargo.toml --locked --offline
cargo +1.96.0 fmt --manifest-path Cargo.toml --all -- --check
cargo +1.96.0 clippy --manifest-path Cargo.toml --locked --offline --all-targets --all-features -- -D warnings
cargo +1.96.0 test --manifest-path Cargo.toml --locked --offline --all-features
```

CI does not pass `--all-targets` to the test command. Run this additional local check as well:

```sh
cargo +1.96.0 test --manifest-path Cargo.toml --locked --offline --all-targets --all-features
```

The synthetic tests cover concurrent reads, callback counters, local days, mail and groups, history reduction, provenance, coverage and cursor invalidation. The sibling-room regression checks worker identities, shared deadlines and content calls without elapsed-time thresholds. The controlled-clock test crosses five minutes during initial dispatch, checks immediate resume and the original cutoff, and exercises expiry during calendar conversion without sleeping.

### Ephemeral content regression

Run the controls independently, then the required CI command:

```sh
cargo test --locked --offline --no-default-features --test context persistence::clean -- --exact
cargo test --locked --offline --no-default-features --test context persistence::rejects_persisted_marker -- --exact
cargo test --locked --offline --all-features
```

Each control must run and pass (not zero matches). The parent pipes a fresh synthetic excerpt to an isolated copy of the test binary. The child checks its working directory, HOME and effective temporary directory before processing the marker. It verifies evidence from `Session::get`, `search` and `timeline` using the in-memory adapter, without cache or transport. After successful exit the same checker examines uncaptured stdout/stderr and recursively checks names and raw file bytes under the fresh working directory, HOME and TMPDIR/TMP/TEMP tree before cleanup. The negative control passes only on rejection of the deliberately retained `tmp/nested/residue` file, not on a child or I/O failure.

This targets the Linux CI environment. Directory redirection is not an OS sandbox. Only contiguous, unchanged marker bytes are detected; deleted files, transformed data, memory, external paths and network traffic are outside scope.

### Diagnostics

For the supported typed-error boundary, run the diagnostic regression with output capture disabled:

```sh
cargo +1.96.0 test --manifest-path Cargo.toml --locked --offline --test context late_and_failing_workers_leave_healthy_evidence_and_safe_diagnostics -- --exact --nocapture
```

Require one passing test and no occurrence of `synthetic-diagnostic-canary-71a8-29c3` on either stdout or stderr. The synthetic adapter encounters that harmless malformed field and returns `AdapterError`; the test also checks returned diagnostics and evidence. This does not test or promise isolation from panicking adapters.
