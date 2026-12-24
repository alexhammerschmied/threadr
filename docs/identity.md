# Synthetic people and confirmed identities

This is an in-process example, not a live connector, authentication service or wire protocol. It uses synthetic contacts and generated evidence only. It adds no dependencies, network access, external I/O, background work or persistent storage.

## Boundary and grants

The user-controlled host owns one `People` instance per authenticated connector user. It registers only that user's trusted account sources and keeps the owner, adapters and policy inputs private. The host authenticates the user and agent independently of request data before calling `agent`. Strings identify already authenticated principals; they do not prove authentication. Only the borrowed `Agent` surface belongs on the request side. An agent must never be given the host's setup or confirmation entry points.

`set_access` replaces an agent's complete policy. Missing grants deny access. `people.read` requires both the account in `people_read` and the full identity in `identities`. An identity includes the source, account ID and identity ID, all case-sensitive. Identical raw IDs in different accounts are different people unless explicitly associated. The separate `people_write` set grants `people.write` for exact identities, not message access. This example additionally requires current contact visibility for every write target.

`ContactSource` extends the typed adapter with an exact contact-only lookup. The host must bind each source to the correct user and account and maintain stable IDs. The facade checks account and identity scopes before lookup and rejects substituted identities. It does not call broad adapter name search, which has no identity filter. Adapters are trusted to enforce the requested scope before reading and to report current observations; output validation cannot undo an improper adapter read.

## Find, confirm and read

1. `people.search` uses `Agent::search` for exact label matches among visible identities. Labels come from the scoped sources, not request metadata. Hidden contacts contribute no candidates, counts, coverage or errors.
2. `people.resolve` uses `Agent::resolve`. Without a selection it returns unresolved, needs selection or ambiguous. Even one Thomas is not proof. With two visible Thomases, stop and ask the human to choose a full stable identity. Discovery never reads messages.
3. The trusted host independently obtains that choice and calls `confirm_selection`. A single identity needs no link. Multiple identities require an existing exact confirmed association and visibility of every member. A singleton never silently expands into a link. The returned `PersonRef` is opaque. Resolution with that reference accepts a matching alias from any selected source and returns the verified contacts, not an unrestricted adapter person. A stale reference or unrelated name resolves to unresolved.
4. `Agent::context` rechecks the reference, contact visibility, `messages.read` for the requested account and the exact `direct` conversation-to-peer binding before content. A linked account needs its own grants. The query must name one direct conversation and cannot request groups or attachment metadata. The adapter receives one author and one allowed conversation. The existing checked-page contract enforces silent reads, limits and evidence provenance. Only complete pages are returned; partial pages are unsupported. There is no resume, file access, group access, sending or other action surface.

## Local associations and revocation

For `people.link` or `people.unlink`, an agent may only `propose` an operation on distinct, visible IDs with current `people.write`. A proposal changes nothing. The connector shows the operation and full targets from `requested` to the human. On rejection it drops the proposal. On explicit approval it calls `confirm_change` with the independently confirmed operation and complete target set. Never echo a request into approval automatically. The host checks principal generation, current rights, action and exact membership again. Duplicates, substitutions, partial approvals and stale proposals are denied. Associations are exact sets, not transitive merges or grants.

Each policy replacement creates a fresh per-instance, per-user, per-agent generation, even after revoke and restore. Editing a link invalidates references and proposals for agents able to see the entire association. Relinking cannot restore an old reference. Agents lacking a member keep their independent singleton references and receive no signal that a hidden link changed. Drop borrowed sessions before updating policy; the next dispatch uses current authority.

Associations live only in the owning user's memory, never on a relay. Dropping the owner discards its policies and links. References cannot be serialized through this API or reused with another owner. The facade retains no message observations, file contents or provider cursors. The caller is responsible for handling returned evidence. There is no durable identity database, human-interface implementation or timing-side-channel guarantee.

## Optional address books: local evaluation, not provider validation

`ContactSource::supports_exact_contact` gates identity-scoped reads separately from `SourceCapabilities::contacts` (broad name search). Google Contacts supports only the former. The generic `Connector` therefore reports `people.search` and `people.resolve` as unsupported for that adapter even with PeopleRead. The scoped `Agent` can still check authorized IDs.

1. Google Contacts first: `google_contacts::GoogleContacts` models a read-only People API binding with synthetic `PeopleApi::get` by exact resource. No live API, credentials, list or sync. The host supplies already known resource IDs, not an imported directory. Before real use verify read-only consent, account binding, field minimization, merged IDs and revocation behaviour.
2. Apple Contacts: consider a device-local adapter only if limited device permission and exact identifier access can both be enforced. Recheck after permission changes.
3. Microsoft: evaluate delegated contact reads scoped to mailbox and folder, not organization-wide discovery. Verify stable identifiers across moves.
4. CardDAV: evaluate per-server ACLs and single-resource reads. Reject servers requiring collection mirroring; check stale resource URLs and reassignment.
5. Optional CRM: require separate tenant and record grants plus field restrictions. Reject bulk export or shared administrative access.

These are design assumptions and acceptance gates, not verified compatibility. Only the first has a synthetic implementation. Omit the adapter entirely to link channel IDs manually with `propose` and `confirm_change`.

`Agent::address_book` checks a nonempty explicit set against both read allowlists before lookup. Compare exact opaque phone or alias strings (no inferred country, suffix or fuzzy matching). Show the requested hint type and each returned label with `identity.account.source`, account ID and resource ID. `Ambiguous` means a conflict even for identical labels; `NeedsSelection` still requires human review. Neither creates links. Only the requested resources were checked; an error aborts the whole hint check, not a negative match. No raw card, phone list or alias list is retained. Ordinary name resolution uses canonical labels only.

The trusted provider must deny revoked reads itself. A later read can revoke an earlier target. After the last read the host therefore rechecks provider consent for every hint target (including nonmatches) and every link target before returning results or changing links. This synchronous model assumes pure consent checks and serialized permission updates through return or commit. Providers with concurrent changes would need a consistent authorization snapshot with commit fencing; sequential checks alone cannot guarantee that. On permission changes the host must also replace affected agent policies with `set_access` before redispatch, including on restoration, to retire old references. Both direct context and multi-route context recheck the selected identities after message reads before releasing evidence or a cursor. No automatic provider event detection. Previously returned results cannot be recalled.

## Validation

After exporting the module, use Rust 1.96 with the repository lockfile. Run `cargo fmt --all -- --check`, `cargo test --locked --offline --all-targets` and `cargo clippy --locked --offline --all-targets -- -D warnings`, followed by the repository's public scanner. The identity integration tests count contact lookups, message reads and metadata reads, including denied requests, ambiguous names, explicit selection, scoped aliases, exact approvals, resource collisions and stale references. These checks are instructions, not a claim that they have been run.
