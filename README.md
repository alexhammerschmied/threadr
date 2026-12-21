# ThreadR

ThreadR is a proposed thin, self-hosted messaging gateway for agents. Bring your own assistant. No ThreadR app, built-in AI model or second inbox required.

**Design stage.** This repository contains the architecture and a draft machine-readable [agent capability map](capabilities.json). There is no runnable client or MCP server yet. No messaging network has been validated.

## First milestone

Ask ChatGPT to find the last unanswered question in an authorized Telegram test chat. Review the proposed reply and recipient, approve it, then confirm exactly one reply arrived in the original conversation. Repeat with Claude and Hermes, then add document downloads and replies with new attachments.

## Planned architecture

```text
ChatGPT / Claude / Hermes / other agents
                  ↓  Remote MCP over HTTPS
          ThreadR: scopes, routing, approvals
                  ↓  Provider adapters
          Direct APIs or Matrix bridges
```

Connect a messaging account once. Grant each agent separate access to selected conversations. The agent handles reasoning and drafting; ThreadR handles authorized reads, file transfers and reliable delivery. Keep just the state required for credentials, permissions, cursors and retries. Avoid a second permanent message archive. Adapters may have their own storage requirements and may process plaintext. Authorized data may reach the selected model provider.

## Platform targets

Use the same remote service from iOS, Android, macOS, Windows and Linux. No always-on personal computer or platform-specific helper should be necessary. Test each agent and device separately, including mobile approval and file transfer. These are targets, not verified compatibility claims.

## Roadmap

1. Compare a direct Telegram adapter with a Matrix bridge. Choose the simplest viable path for a single-room Rust prototype. Validate Google Chat access early.
2. Add scoped search, replies, media transfers and policy enforcement. Prove the [agent workflow](AGENTS-API.md) with a read-only identity first.
3. Connect WhatsApp, Telegram and Google Chat. Test individual accounts, groups and reconnect behavior. Evaluate Teams separately for work and personal accounts.
4. Publish a tested client capability matrix, self-hosting guide, recovery procedure and server beta. Measure delivery latency and memory use.


## Contributing

Start with an issue describing a reproducible use case. Use synthetic fixtures only. Never include chat exports, personal identifiers, cookies, tokens or private deployment settings. Include a denial case with each new agent capability.

## License

Copyright 2026 ThreadR contributors. Original work is licensed under [Apache-2.0](LICENSE). External services and bridges retain their own licenses.
