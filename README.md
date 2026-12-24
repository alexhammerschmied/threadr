# ThreadR

**Federated access, not another inbox or message database**

Ask what someone sent yesterday without first remembering which channel they used. The design queries authorized sources on demand and returns evidence with its origin and gaps. **Zero Retention** is the default for message content. After explicit consent, trusted local Rust applications can opt into a time-limited cache of complete authorized responses encrypted in RAM. Reuse expires after 60 or 900 seconds; memory cleanup may happen later. Neither cache mode is Zero Retention.

**Today: synthetic prototypes only.** Rust library tests exercise scoped reads. Separate local transport examples expose a synthetic capability check, not message queries. No live provider, production MCP service or client compatibility is claimed.

[Local website preview](docs/index.html) · [Developer guide and provider matrix](docs/access.md) · [Agent contract (draft)](AGENTS-API.md) · [Proposed scopes](capabilities.json)

## Offline demo

From the repository root with Rust 1.96, run `cargo test --locked --offline --test google_chat --test context`. The [demo walkthrough](docs/access.md#offline-demo) explains what the tests verify. No provider account is needed.

## What the agent would get (design example)

Suppose two contacts are named Thomas. The agent asks which one you mean before reading messages. Once you choose, ThreadR queries only the permitted accounts for that person and time window. A result might look like this (illustrative):

| Local time | Source | Evidence |
| --- | --- | --- |
| 09:14 | WhatsApp | Thomas approved the design. |
| 11:32 | Google Chat | Thomas asked for a Friday migration. |
| 14:17 | Email | Thomas sent `products.xlsx`. |

Every item points back to its original account, thread and message. A disconnected mailbox means **email not checked**, not **no email**. The agent summarizes and drafts. ThreadR does not run its own model, build another inbox or silently forward private context to a different audience.

## Target architecture (not an integrated service)

```text
ChatGPT / Claude / Hermes / other agents
             │ MCP: local stdio or authenticated HTTPS
             │ optional remote relay
             ▼
User-controlled connector (device or server)
  permissions → identity resolution → parallel live queries
             │
             ├─ Chat adapters
             ├─ Mail adapters
             └─ Contact sources (optional)
```

The Rust core should accept new adapters without changing the agent interface. Prefer direct access. Matrix is an optional adapter path, not a required backend. Each adapter must disclose its storage requirements and unsupported operations.

## Where the data lives

The optional [local query cache](docs/query-cache.md) is a separate Rust API, disabled by default. It does not change live connector reads.

- **On demand:** query the original services. No additional permanent message or attachment archive, search index, embeddings, background content sync or content logs. Stream files only on request.
- **Under your control:** keep provider credentials, session keys and confirmed identity links on your device or server. Keep operational state minimal and time-limited where possible. Some protocols may require additional state; disclose it before connection.
- **Trust boundaries:** an authorized agent and its model provider may receive content. A relay terminating the application protocol may process plaintext. No zero-knowledge claim. An offline connector cannot answer live requests.

## Optional local connection status

Run `cargo run --offline --example connection_status` for a one-shot synthetic display. Three adapters have discovery grants; the fourth is hidden. No inbox, background polling or transport is involved.

For each configured account, call `Connector::connection_status` with a current snapshot. Hide `None` (no discovery grant or unknown account). Display only a local slot number and the returned fixed label, never account IDs or provider errors. Adapters without a local signal report `Unknown`. The signal is not permission to read content or proof of complete history.

## Roadmap

These deployment milestones are proposals, not available features. Website and documentation publishing require separate approval.

1. Run locally or self-host without a ThreadR account. Prove a person-based Telegram + Gmail query, attachment transfer and one approved reply. Test an ambiguous name and a missing source.
2. Validate WhatsApp history early, then test WhatsApp + Google Chat + email. Evaluate Outlook, IMAP/SMTP, Teams and optional address books separately. Never manufacture history a provider cannot return.
3. Test ChatGPT, Claude and Hermes across iOS, Android, macOS, Windows and Linux. Record actual client limitations. For continuous availability, run the connector on an always-on server you control.
4. Evaluate an optional hosted relay at a target of €5 per person per month. This is a pricing hypothesis, not a live offer. Self-hosting remains independent of the relay.

## Contributing

Use synthetic examples only. Never post real messages, addresses, tokens or private configuration. For each adapter, describe how to revoke access, what persists and how partial results are reported. Include a denied-access test.

## License

Copyright 2026 ThreadR contributors. Original work is licensed under [Apache-2.0](LICENSE). External services and bridges retain their own licenses.
