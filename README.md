# Threadquay

One chronological inbox for people and their agents. See who wrote, where they wrote, and what they sent without switching apps.

**Design stage.** This repository contains the architecture and a draft machine-readable [agent capability map](capabilities.json). There is no runnable client or MCP server yet. No messaging network has been validated.

## First milestone

Receive a document in a test chat. Find it from the unified inbox, download it, then reply with a new attachment. Verify the recipient received exactly one reply in the original conversation. Repeat from macOS, Hermes and ChatGPT independently.

## Planned architecture

```text
SwiftUI on macOS ───────┐
                       ├─ Rust service ─ Matrix homeserver ─ network bridges
Agents via MCP ─────────┘
```

The self-hosted service owns sync, authorization, file transfers and delivery state. It must work while the Mac sleeps. The native app should not require Docker. Bridges and the service may process plaintext; do not assume end-to-end encryption across networks. Agent access discloses authorized data to the selected client and potentially its model provider.

## Roadmap

1. Define stable IDs, provision an isolated test server, validate Google Chat access early and build a single-room Rust sync prototype.
2. Add scoped search, replies, media transfers and policy enforcement. Prove the [agent workflow](AGENTS-API.md) with a read-only identity first.
3. Connect WhatsApp, Telegram and Google Chat. Test individual accounts, groups and reconnect behavior. Evaluate Teams separately for work and personal accounts.
4. Ship the SwiftUI inbox, keyboard navigation, notifications, approval UI and agent connectors. Measure startup, memory and delivery latency.
5. Publish a tested capability matrix, self-hosting guide, recovery procedure and signed beta builds.

## Contributing

Start with an issue describing a reproducible use case. Use synthetic fixtures only. Never include chat exports, personal identifiers, cookies, tokens or private deployment settings. Include a denial case with each new agent capability.

## License

Copyright 2026 Threadquay contributors. Original work is licensed under [Apache-2.0](LICENSE). External services and bridges retain their own licenses.
