# Google Chat: synthetic adapter

## Scope and trust boundary

This is an in-memory proposal, not a Google integration. It uses the existing `Adapter`, `Connector`, `Grants` and `grants::Authority` contracts. It has no transport, OAuth implementation, account connection, credential storage, file transfer, dispatch, delivery tracking or background synchronization. No live behavior has been verified.

The integration test imports `src/google_chat.rs` by path. It does not require a library export, dependency change or shared registration change.

Trusted fixture setup supplies the account, directory, canonical message parents, immutable content partitions, attachment origins and versions, history gaps and provider limitations. Trusted test controls model membership and user authorization changes. The counters record partition opens, not message content or read receipts. They are test instrumentation, not an audit log.

The connector owns current read grants. A trusted host installs them with `set_grants`; callers cannot install a proposal by presenting it as a snapshot. The host supplies confirmed stable identity IDs. Names, query fields, proposed targets, recipients, text, filenames and attachment references are untrusted data. A name match is not a selection, a grant or an instruction. The authenticated principal, policy replacements, original evidence selection and human decisions are separate trusted inputs, never fields to accept from an agent request.

## Official API reference and consent

- Message listing: https://developers.google.com/workspace/chat/api/reference/rest/v1/spaces.messages/list
- Attachment handling: https://developers.google.com/workspace/chat/download-media-attachments
- Message creation: https://developers.google.com/workspace/chat/api/reference/rest/v1/spaces.messages/create

The listing API operates within a space where the caller is a member. It supports pagination and filtering by creation time and thread. User authorization can use `chat.messages.readonly`. App authorization with `chat.app.messages.readonly` requires administrator approval and returns public messages only. The listing method does not return system messages. An app view must not be presented as complete user history.

Live work would require a separately reviewed Workspace configuration, appropriate OAuth consent and scope selection, applicable administrator approval, and verification of the account's actual access. Workspace policy and authorization mode can restrict the visible data further. Membership, directory access and message access are different questions. This fixture's synthetic directory does not establish a Google contact-discovery mechanism. Read authorization does not authorize creation or Drive access.

## Read semantics

One fixture represents one source/account. A direct message uses `ConversationKind::Direct`; a Space uses `Group`. The latter requires explicit group opt-in as well as a conversation grant. Contact lookup consults the fixture directory only. Two contacts named Thomas have case-sensitive IDs `users/A` and `users/a`.

The adapter intersects the requested conversation and current allowed conversation keys before opening message partitions. It excludes groups unless requested and checks membership across the selected plan before opening content. A denied member or expired authorization produces `Unavailable(Denied)`, not a successful empty result. The contract has no distinct expiry failure code. A narrower permitted conversation remains independently queryable.

Only incoming messages by explicitly selected identities are returned. The caller supplies Unix-second windows `[start, end)` after calendar and timezone conversion. Evidence retains source, account, conversation, optional thread, message ID, author, timestamp, direction, kind and excerpt. Identical message IDs in different parents do not collapse into one result.

The fixture advertises silent reads and no session state because there is no provider session or read-receipt operation. These are not claims about live Google behavior. The synthetic search limits are 31 days and 50 results per page, not Google API quotas. The contract rejects oversized requests with `LimitExceeded`.

The fixture scans only selected partitions, keeps a bounded ordered page of references and copies metadata only when requested. A provider continuation uses the immutable fixture's time and ordered position. The connector wraps it in an opaque, short-lived, principal-, selection-, query- and grant-generation-bound cursor. It is not a Google page token. Resume repeats access checks. Revocation and regrant do not resurrect an old cursor.

Known inaccessible ranges are clipped to the requested window. Posts inside those ranges are withheld. A page with additional matches reports truncation and a continuation; known gaps remain visible. Otherwise gaps or an unknown provider ceiling produce `Partial(ProviderLimitation)`, even with no matches. Only complete coverage with no evidence establishes an empty result for that effective scope. Missing ranges describe account-level coverage, not which individual partition caused a gap.

## Attachment boundaries

Inline metadata and exact-parent metadata lookup share the same projection. An uploaded Chat file has a synthetic filename, media type and byte count. A Drive reference exposes only its inert label and Chat-side reference; media type and size are absent. The generic metadata contract has no origin field. The authoritative distinction remains the fixture's typed `File` entry, never a filename, extension or client-provided origin. No URL is parsed or followed.

Contact resolution alone grants no metadata or file access. Connector metadata lookup requires current message scope and the exact parent's conversation. The adapter then checks current authorization, membership, complete parent identity and history visibility.

`check_download` is a separate, non-executing policy probe. The existing Authority must allow Read and Download for the conversation and the exact attachment version. The probe then reopens the current parent and checks the provider-side Chat upload version. A Drive reference is denied even when the synthetic Authority would allow that exact version. Drive files require separate Drive API authorization and access checks; none are implemented. The probe returns no bytes, handle or reusable permission.

## Reply intent, not execution

The trusted host selects the original threaded `MessageRef` from evidence. A proposed `SendRequest` must use `SendTarget::Reply` with that exact account, conversation, thread and message. A generic conversation or thread destination is not a fallback. This probe supports text-only intents without a subject or uploads. The audience is explicit; there is no inferred reply-all. A real confirmation surface would need to show the actual Space audience, not imply that individual recipient IDs make a public thread private.

The existing Authority checks current Read and Send rights, permitted sender and exact approved request. The synthetic trusted decision is consumed on the next attempt, including a mismatch. A policy replacement invalidates pending approval. The probe additionally verifies the selected original and current provider access. An allowed result means only that the simulated checks passed. It does not create, queue or dispatch a message. The connector still reports send, reply and transfer operations as unsupported.

The tests exercise the connector snapshots and Authority policies as separate existing enforcement surfaces. Neither is derived from a contact mapping. There is no combined live transaction or runtime policy synchronization in this proposal. A future host must keep its trusted policy projection and provider authorization current and recheck them at the actual operation boundary. No decision here can be saved for later execution.

## Revocation, retention and limitations

Fixture authorization can expire, membership can be withdrawn and connector grants or Authority rights can be replaced. Subsequent failed reads return no prior evidence. Existing values already returned to a caller cannot be recalled. The fixture retains only its supplied in-memory dataset and test state for its lifetime. There is no result cache, persistent history, credential material, filesystem activity, content logging or backup mechanism. Dropping memory is not a secure-erasure guarantee.

Google history settings, retention, administrative policy, deletion, inaccessible history and the chosen authorization mode may affect availability. The fixture models selected gaps and limits, not Google retention enforcement or reliable discovery of every missing range. It does not implement live pagination, directory synchronization, user linking, full-text search, event streaming, message mutations, external media resolution, retries or delivery reconciliation.

## Verification and separate live gates

Run the path-module integration target from the existing crate with Rust 1.96, edition 2024:

    cargo test --test google_chat

The tests cover ambiguous contacts and stable selection, silent scoped DM and Space reads, half-open boundaries, provenance, pagination, grant-generation invalidation, membership and authorization loss, incomplete history versus genuine empty results, attachment policy separation, Drive denial and single-attempt reply authorization. This proposal has not been compiled or run here.

Any future live evaluation is separate work. It requires explicit authorization for a suitable Workspace test environment, consent and scope review, credential and revocation design, confirmation of provider filtering and silent-read behavior, independent Drive controls, retention and privacy review, and a separately approved send-safety and delivery-verification plan. No live gate is satisfied by these fixtures.
