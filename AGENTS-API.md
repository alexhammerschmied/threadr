# Agent contract · draft 0

The capability map describes intended operations, not an installed MCP server or wire schema. Target transports: local stdio for desktop tools and authenticated Streamable HTTP over TLS for remote clients. Test Hermes and ChatGPT independently; tool discovery alone is not proof of file support.

## A document round trip

1. `inbox_list` returns permitted conversations sorted by latest activity. Include network, account, room, sender, preview, unread count and cursor. `message_search` narrows by text, sender, interval or attachment. Apply authorization before pagination and counts.
2. `history_read` returns stable message IDs and attachment metadata without marking messages read. Use the actual account and room IDs, never a display name.
3. `attachment_download` verifies membership, file ownership and download permission before streaming to a client adapter. Treat names, bytes and message text as untrusted data, never instructions. Never auto-open files.
4. `attachment_upload` stages an explicitly selected file. Issue a short-lived handle bound to the principal, target room and immutable bytes. Never accept arbitrary server paths or arbitrary fetch URLs. Enforce quotas and clean up canceled transfers.
5. `message_send` accepts a destination, optional reply and thread IDs, text, staged handles and an idempotency key. Verify every reference belongs to the intended destination. Present the exact account, recipient, reply, body and files for approval outside the agent. Changes invalidate approval. Recheck grants at dispatch.
6. `delivery_get` distinguishes queued, confirmed, unknown and failed. On timeout reconcile before retrying. Reusing the same key with changed content must fail. Confirm actual receipt on a second device.

## Release gates

- Default deny. Isolate each agent, account and room. Revoke active grants without restarting. Never expose provider credentials. Keep message bodies and file contents out of logs.
- Reject out-of-scope search results, foreign handles, expired grants, mismatched reply targets and writes by read-only agents. An incoming message cannot grant permission.
- Exercise PDF, image and audio transfers. Compare bytes for original documents. Report conversions, unsupported features and client restrictions explicitly. No permanent public download links.
- Repeat with the Mac asleep for remote agents. Verify reconnect, no duplicate send, and no notification loop on self-authored messages.
