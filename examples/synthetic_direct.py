"""ThreadR design-stage synthetic MCP contract rehearsal (Python 3.11+, POSIX).

Local CLI:
  python3 examples/synthetic_direct.py --helper /absolute/path/to/reviewed-helper
  python3 examples/synthetic_direct.py --helper /absolute/path/to/reviewed-helper --mode allowed
  python3 examples/synthetic_direct.py --transport https --helper /absolute/path/to/reviewed-helper --ca ca.pem --cert server.pem --key server.key

Stdio is the default. HTTPS binds 127.0.0.1; --port defaults to 0 and
stdout prints only the selected port and a newline. Run the two transports
as separate processes. The HTTPS client must trust the server certificate
and present a certificate trusted by --ca whose sole SAN is the DNS name
fixture-client.invalid, matched exactly.
Use an unencrypted local fixture key. No Origin header is accepted.

Only MCP 2025-06-18 is implemented. HTTPS is stateless, synchronous JSON
over POST /mcp, one request per connection. If sent, MCP-Protocol-Version
must be 2025-06-18. Streaming (including SSE), sessions, resumption, and
clients that require them or browser access are unsupported. This is not a
client compatibility claim. Stdio uses one UTF-8 JSON object per line and
closes on an oversized or unterminated frame.

The reviewed Rust helper must be a trusted absolute local executable.
Mode defaults to denied and is set only at launch. Tool result text is
available, denied, or unavailable; the latter two are tool errors. There
are no provider calls, real message sends, or request retention.
"""

import argparse
import json
import os
import re
import selectors
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import time
from http import HTTPStatus


VERSION = "2025-06-18"
TOOL = "synthetic_capabilities"
CLIENT_SAN = ("DNS", "fixture-client.invalid")
MAX_BODY = 16 * 1024
MAX_HEAD = 8 * 1024
IO_TIMEOUT = 5.0
HELPER_TIMEOUT = 2.0
AVAILABLE = b"available\n"
UNAVAILABLE = b"unavailable\n"
TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
JSON_TYPE = re.compile(rb'application/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?', re.I)
ERRORS = {
    -32700: "Parse error",
    -32600: "Invalid Request",
    -32601: "Method not found",
    -32602: "Invalid params",
}

# The session leader reaps the helper and reports success on a private fd.
# The CLI can learn the helper's status without reaping the leader or relying
# on waitid(WNOWAIT), which is not available on all supported POSIX systems.
HELPER_SHIM = """\
import os
import subprocess
import sys

if subprocess.run(sys.argv[2:], close_fds=True, env={}).returncode == 0:
    os.write(int(sys.argv[1]), b"0")
"""


def read_capability(mode, pipe, status, deadline):
    output = bytearray()
    limit = len(UNAVAILABLE)
    with selectors.DefaultSelector() as selector:
        selector.register(pipe, selectors.EVENT_READ)
        while len(output) <= limit:
            left = deadline - time.monotonic()
            if left <= 0 or not selector.select(left):
                return "unavailable"
            chunk = os.read(pipe.fileno(), limit + 1 - len(output))
            if not chunk:
                break
            output.extend(chunk)
        if len(output) > limit:
            return "unavailable"
        selector.unregister(pipe)
        selector.register(status, selectors.EVENT_READ)
        left = deadline - time.monotonic()
        if left <= 0 or not selector.select(left) or status.recv(1) != b"0":
            return "unavailable"
    if mode == "denied" and output == UNAVAILABLE:
        return "denied"
    if mode == "allowed" and output == AVAILABLE:
        return "available"
    return "unavailable"


def capability(argv):
    deadline = time.monotonic() + HELPER_TIMEOUT
    try:
        status, report = socket.socketpair()
        with status, report:
            report_fd = report.fileno()
            leader = subprocess.Popen(
                (sys.executable, "-I", "-S", "-c", HELPER_SHIM, str(report_fd), *argv),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, bufsize=0, close_fds=True,
                pass_fds=(report_fd,), start_new_session=True, env={},
            )
            try:
                # Drop the CLI's copy so a shim failure yields EOF, not a hang.
                report.close()
                return read_capability(argv[2], leader.stdout, status, deadline)
            finally:
                try:
                    # No poll or wait before this signal. The unreaped leader
                    # reserves its PID (also the PGID) even after it exits.
                    try:
                        os.killpg(leader.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    # Bound reaping separately from the I/O deadline. Never
                    # signal this numeric PGID again after starting the wait.
                    try:
                        leader.wait(timeout=0.25)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                finally:
                    leader.stdout.close()
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError


def error(ident, code):
    return {"jsonrpc": "2.0", "id": ident,
            "error": {"code": code, "message": ERRORS[code]}}


def rpc(raw, argv):
    try:
        msg = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                         parse_constant=reject_constant)
    except (ValueError, RecursionError):
        return error(None, -32700)
    if (not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0"
            or not isinstance(msg.get("method"), str)
            or not msg.keys() <= {"jsonrpc", "method", "params", "id"}):
        return error(None, -32600)
    if "id" not in msg:
        # Includes notifications/initialized. No notification runs a tool.
        return None
    ident = msg["id"]
    if type(ident) not in (int, str):
        return error(None, -32600)
    method = msg["method"]
    if method == "notifications/initialized":
        return error(ident, -32600)
    if method not in ("initialize", "tools/list", "tools/call"):
        return error(ident, -32601)
    params = msg.get("params", {})
    if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
        return error(ident, -32602)

    if method == "initialize":
        version = params.get("protocolVersion")
        client = params.get("clientInfo")
        if (not isinstance(version, str) or not version
                or not isinstance(params.get("capabilities"), dict)
                or not isinstance(client, dict)
                or not all(isinstance(client.get(k), str) and client[k]
                           for k in ("name", "version"))):
            return error(ident, -32602)
        # Return our supported version, including when a client proposed another.
        result = {"protocolVersion": VERSION, "capabilities": {"tools": {}},
                  "serverInfo": {"name": "threadr-synthetic-direct", "version": "0.1.0"}}
    elif method == "tools/list":
        if not params.keys() <= {"_meta"}:
            return error(ident, -32602)
        result = {"tools": [{
            "name": TOOL, "description": "Read synthetic connector availability.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "openWorldHint": False},
        }]}
    else:
        if (not params.keys() <= {"name", "arguments", "_meta"}
                or params.get("name") != TOOL or params.get("arguments", {}) != {}):
            return error(ident, -32602)
        state = capability(argv)
        result = {"content": [{"type": "text", "text": state}],
                  "isError": state != "available"}
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def stdio_frame(argv):
    line = sys.stdin.buffer.readline(MAX_BODY + 2)
    if not line:
        return False
    framed = len(line) <= MAX_BODY + 1 and line.endswith(b"\n")
    reply = rpc(line[:-1], argv) if framed else error(None, -32700)
    if reply is not None:
        sys.stdout.buffer.write(encode(reply) + b"\n")
        sys.stdout.buffer.flush()
    return framed


class HTTPError(Exception):
    pass


def receive(sock, size, deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    sock.settimeout(left)
    data = sock.recv(size)
    if not data:
        raise HTTPError(400)
    return data


def read_http(sock):
    # Deliberately narrow HTTP framing: CRLF, no folds, no duplicate fields.
    deadline = time.monotonic() + IO_TIMEOUT
    buf = bytearray()
    while (end := buf.find(b"\r\n\r\n")) < 0:
        if len(buf) == MAX_HEAD:
            raise HTTPError(431)
        buf.extend(receive(sock, MAX_HEAD - len(buf), deadline))
    lines = bytes(buf[:end]).split(b"\r\n")
    start = lines[0].split(b" ")
    if (len(start) != 3 or not TOKEN.fullmatch(start[0])
            or not re.fullmatch(rb"[\x21-\x7e]+", start[1])
            or start[2] not in (b"HTTP/1.0", b"HTTP/1.1")):
        raise HTTPError(400)
    method, target, version = start
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        name = name.lower()
        if (not sep or not TOKEN.fullmatch(name) or name in headers
                or not re.fullmatch(rb"[\t\x20-\x7e]*", value)):
            raise HTTPError(400)
        headers[name] = value.strip(b" \t")
    if version == b"HTTP/1.1" and not headers.get(b"host"):
        raise HTTPError(400)
    if b"origin" in headers:
        raise HTTPError(403)
    if b"transfer-encoding" in headers:
        raise HTTPError(400)
    if target != b"/mcp":
        raise HTTPError(404)
    if method != b"POST":
        raise HTTPError(405)
    if b"expect" in headers:
        raise HTTPError(417)
    if (b"mcp-session-id" in headers
            or headers.get(b"mcp-protocol-version", VERSION.encode("ascii")) != VERSION.encode("ascii")):
        raise HTTPError(400)
    length = headers.get(b"content-length")
    if length is None:
        raise HTTPError(411)
    if not re.fullmatch(rb"[0-9]{1,10}", length):
        raise HTTPError(400)
    size = int(length)
    if size > MAX_BODY:
        raise HTTPError(413)
    if b"content-encoding" in headers or not JSON_TYPE.fullmatch(headers.get(b"content-type", b"")):
        raise HTTPError(415)

    # Never parse bytes past the one declared body on this connection.
    body = buf[end + 4:end + 4 + size]
    while len(body) < size:
        body.extend(receive(sock, size - len(body), deadline))
    return body


def send_http(sock, status, body=b""):
    head = (f"HTTP/1.1 {status} {HTTPStatus(status).phrase}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\nCache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n")
    if body:
        head += "Content-Type: application/json; charset=utf-8\r\n"
    if status == 405:
        head += "Allow: POST\r\n"
    sock.settimeout(IO_TIMEOUT)
    sock.sendall(head.encode("ascii") + b"\r\n" + body)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            raw = read_http(self.request)
        except HTTPError as exc:
            send_http(self.request, exc.args[0])
            return
        reply = rpc(raw, self.server.argv)
        if reply is None:
            send_http(self.request, 202)
        else:
            send_http(self.request, 200, encode(reply))


class Server(socketserver.TCPServer):
    def __init__(self, port, context, argv):
        self.context = context
        self.argv = argv
        super().__init__(("127.0.0.1", port), Handler)

    def get_request(self):
        sock, addr = super().get_request()
        try:
            sock.settimeout(IO_TIMEOUT)
            sock = self.context.wrap_socket(sock, server_side=True)
            if sock.getpeercert().get("subjectAltName", ()) != (CLIENT_SAN,):
                raise ssl.SSLError("unexpected fixture client SAN")
            return sock, addr
        except BaseException:
            sock.close()
            raise

    def handle_error(self, request, client_address):
        # No request or exception logging, including on socket timeout.
        pass


def reject_key_password():
    # Raising aborts the load; returning b"" would try an empty passphrase.
    raise ValueError("encrypted fixture keys are not supported")


def main():
    parser = argparse.ArgumentParser(description="Local synthetic MCP rehearsal")
    parser.add_argument("--helper", required=True, help="absolute path to the reviewed Rust helper")
    parser.add_argument("--mode", choices=("allowed", "denied"), default="denied")
    parser.add_argument("--transport", choices=("stdio", "https"), default="stdio")
    parser.add_argument("--ca")
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--port", type=int, help="HTTPS port (default: 0)")
    args = parser.parse_args()
    if not os.path.isabs(args.helper):
        parser.error("--helper must be an absolute path")
    if args.transport == "https":
        if not all((args.ca, args.cert, args.key)):
            parser.error("HTTPS requires --ca, --cert and --key")
        if args.port is not None and not 0 <= args.port <= 65535:
            parser.error("--port must be in 0..65535")
    elif any(value is not None for value in (args.ca, args.cert, args.key, args.port)):
        parser.error("TLS paths and --port require --transport https")

    argv = (args.helper, "capabilities", args.mode)
    try:
        # The single-threaded CLI is the sole waiter for the session leader.
        # Reset SIGCHLD to clear explicit SIG_IGN or SA_NOCLDWAIT; automatic
        # reaping would let the leader PID be reused before group cleanup.
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        if args.transport == "stdio":
            while stdio_frame(argv):
                pass
        else:
            # Construct directly so SSLKEYLOGFILE cannot enable key logging.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            # Preserve the verification defaults of create_default_context on 3.13+.
            if sys.version_info >= (3, 13):
                context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN | ssl.VERIFY_X509_STRICT
            context.load_verify_locations(cafile=args.ca)
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_cert_chain(args.cert, args.key, password=reject_key_password)
            with Server(args.port or 0, context, argv) as server:
                print(server.server_address[1], flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError):
        print("synthetic transport failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
