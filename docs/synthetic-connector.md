# Synthetic connector examples

These are user-run, loopback-only fixtures for Python 3.11+ on POSIX. The [direct example](../examples/synthetic_direct.py) and the [optional relay example](../examples/synthetic_relay.py) are independent entry points; neither requires the other. They do not expose an external listener, use provider accounts or credentials, or send real messages. They are not for production, are not deployment instructions, and make no client compatibility claims.

The separate [local management boundary](local-boundary.md) exercises the synthetic capability over stdio with a Linux operator session instead of a launch-time mode. It is not enabled by either example below.

## Build

From the repository root:

```sh
cargo +1.96.0 build --locked --offline --bin threadr-synthetic-connector
```

Set `HELPER` in each shell to the absolute path to `target/debug/threadr-synthetic-connector` under the repository root. The helper must be a reviewed, trusted local executable.

## Direct: stdio or HTTPS

Start the read-only stdio fixture from the repository root:

```sh
python3 examples/synthetic_direct.py --helper "$HELPER"
```

Stdio is the default: one UTF-8 JSON object per line, limited to 16 KiB excluding the terminating newline. An oversized or unterminated frame closes the transport. The mode is fixed at startup: omit `--mode` for the denied fixture or add `--mode allowed` for the positive fixture. The bounded MCP 2025-06-18 subset includes the `synthetic_capabilities` tool. `available` is a successful tool result; `denied` and `unavailable` are tool errors.

To use HTTPS, start a separate process:

```sh
python3 examples/synthetic_direct.py --transport https --helper "$HELPER" \
  --ca ca.pem --cert server.pem --key server.key
```

HTTPS binds `127.0.0.1`. `--port` defaults to `0`; stdout reports only the selected port and a newline. CA trust files contain public certificates, not private keys. The server and client each use a leaf certificate with its own unencrypted synthetic fixture private key. Use a server certificate valid for `127.0.0.1`. The client must trust the server certificate and present a certificate trusted by `--ca`. The client leaf must contain exactly one SAN entry: the DNS name `fixture-client.invalid`. No additional SAN entries are permitted.

Send synchronous JSON to `POST /mcp`, one request per connection. Request headers are limited to 8 KiB and the body to 16 KiB. If sent, `MCP-Protocol-Version` must be `2025-06-18`; do not send an `Origin` header. There is no browser access, streaming (including SSE), session handling, or resumption. Direct HTTPS does not depend on the desktop while its own process is running. If the helper is lost while the direct stdio or HTTPS transport is still running, capability calls return `unavailable` as a tool error. Without a live adapter or server, no old results are served.

## Optional relay

Use local fixture certificates. CA trust files contain public certificates, not private keys. The relay and each peer use a leaf certificate with its own unencrypted synthetic fixture private key. The relay leaf needs IP SAN `127.0.0.1`, and peers must trust it. The relay must trust the peer leaves. Each peer leaf must contain exactly one SAN: a role-qualified DNS name of the form `<role>-<fixture>.synthetic.invalid`, where the role is `connector`, `operator`, or `app` and the fixture is `a` or `b`.

For fixture `a`, use leaves named by their respective SANs: `connector-a.synthetic.invalid`, `operator-a.synthetic.invalid`, and `app-a.synthetic.invalid`. Keep the relay and connector running in separate processes. Set `PORT` to the port printed by the relay; wait for the connector to print `connected` before pairing.

```sh
python3 examples/synthetic_relay.py relay --ca ca.pem --cert relay.pem --key relay.key
python3 examples/synthetic_relay.py connector --ca ca.pem --cert connector.pem --key connector.key --port "$PORT" --helper "$HELPER" --policy allowed
python3 examples/synthetic_relay.py operator --ca ca.pem --cert operator.pem --key operator.key --port "$PORT" pair
python3 examples/synthetic_relay.py app --ca ca.pem --cert app.pem --key app.key --port "$PORT" a
python3 examples/synthetic_relay.py operator --ca ca.pem --cert operator.pem --key operator.key --port "$PORT" revoke
```

The app accepts `a` or `b`. Use `--policy allowed` for the positive fixture or `--policy denied` for the denied fixture. The fixed helper must exit zero and print exactly `available\n` for allowed or `unavailable\n` for denied. Each authenticated synthetic connector is trusted to respond exactly once to each sequential capability query. These bare status responses are not independently correlated to queries by a wire request ID. Pair and revoke explicitly through the operator. If the relay connector's helper fails, the connector disconnects and the app reports `offline`. After a disconnect, restart the connector and explicitly pair it again through the operator; reconnecting alone does not restore pairing.

## Plaintext boundaries

Both processes on the local stdio pipes can read the exchanged bytes. With direct TLS, the client and connector endpoint can read the plaintext. The optional relay terminates TLS and can read this prototype’s synthetic status. This is not zero-knowledge, and revocation cannot recall bytes already emitted.

Provider credentials and confirmed identity links stay on the connector by architecture. The prototype handles neither and cannot demonstrate live provider or identity-link behavior.
