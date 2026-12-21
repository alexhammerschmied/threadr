"""Synthetic loopback relay (Python 3.11+, POSIX).

Run this file with one of these argument sets; TLS means --ca CA --cert LEAF --key KEY:
  relay TLS
  connector TLS --port PORT --helper /absolute/rust/helper --policy {allowed,denied}
  operator TLS --port PORT {pair,revoke}
  app TLS --port PORT {a,b}

Relay prints its port; connector prints 'connected' after registration. Restart a
lost connector and pair it again explicitly. Relay needs an IP SAN of 127.0.0.1;
peer leaves need exactly one SAN: DNS <connector|operator|app>-<a|b>.synthetic.invalid.
Fixture private keys must be unencrypted. The fixed helper must exit zero and
print exactly 'available\n' for allowed or 'unavailable\n' for denied. Relay
terminates TLS and can see the synthetic result.
"""

import argparse
import asyncio
import os
import select
import signal
import socket
import ssl
import subprocess
import sys
import time

HOST, LIMIT, TIMEOUT, CAPACITY = "127.0.0.1", 32, 4, 16
READ = {"a": b"read a\n", "b": b"read b\n"}
IDENTITY = {(("DNS", f"{role}-{tenant}.synthetic.invalid"),): (role, tenant)
            for role in ("connector", "operator", "app") for tenant in READ}
QUERY, READY = b"capabilities\n", b"connected\n"
AVAILABLE, UNAVAILABLE = b"available\n", b"unavailable\n"
OK, OFFLINE, DENIED, BUSY, ERROR = b"ok\n", b"offline\n", b"denied\n", b"busy\n", b"error\n"


class Slot:
    def __init__(self):
        self.peer = self.grant = self.pending = None


async def line(reader, timeout=TIMEOUT, first=b""):
    data = first if first == b"\n" else first + await asyncio.wait_for(reader.readline(), timeout)
    if len(data) > LIMIT or not data.endswith(b"\n"):
        raise ValueError("bad frame")
    return data


async def close(writer):
    if not writer.is_closing():
        writer.close()

    async def wait_for_close():
        try:
            await writer.wait_closed()
        except OSError:
            pass  # connection_lost reports failed shutdowns too.

    closed = asyncio.create_task(wait_for_close())
    try:
        # A timeout or caller cancellation must not cancel the stream's close waiter.
        done, _ = await asyncio.wait((closed,), timeout=1)
        if done:
            closed.result()
    finally:
        if not closed.done():
            writer.transport.abort()


def drop(slot, peer):
    if slot.peer is peer:
        slot.peer = slot.grant = None
        if slot.pending is not None and not slot.pending.done():
            slot.pending.set_result(OFFLINE)
        peer.close()


async def monitor(slot, reader, writer):
    if slot.peer is not None:
        writer.write(BUSY)
        return
    slot.peer = writer
    try:
        writer.write(READY)
        while slot.peer is writer:
            first = await reader.readexactly(1)  # Idle between requests; EOF still wakes us.
            pending = slot.pending
            if slot.peer is not writer or pending is None or pending.done():
                return
            response = await line(reader, first=first)
            if response not in (AVAILABLE, UNAVAILABLE) or pending.done():
                return
            pending.set_result(response)
    finally:
        drop(slot, writer)


async def route(slot, writer):
    peer, grant = slot.peer, slot.grant
    if peer is None or peer.is_closing():
        writer.write(OFFLINE)
        return
    if grant is None or slot.pending is not None:
        writer.write(DENIED if grant is None else BUSY)
        return
    pending = slot.pending = asyncio.get_running_loop().create_future()
    try:
        try:
            peer.write(QUERY)
            response = await asyncio.wait_for(pending, TIMEOUT)
        except OSError:  # Includes TimeoutError on Python 3.11+.
            drop(slot, peer)
            response = OFFLINE
        # Same loop as pair/revoke/drop, with no await through write. TLS bytes
        # committed to the writer before revocation may still arrive afterward.
        if slot.peer is not peer or peer.is_closing():
            response = OFFLINE
        elif slot.grant is not grant:
            response = DENIED
        writer.write(response)
    finally:
        slot.pending = None


async def command(slot, role, tenant, reader, writer):
    try:
        request = await line(reader)
    except (OSError, ValueError):
        writer.write(ERROR)
        return
    if role == "app":
        if request == READ[tenant]:
            await route(slot, writer)
        else:
            writer.write(DENIED if request in READ.values() else ERROR)
    elif request == b"revoke\n":
        slot.grant = None  # Keep any pending read occupied until completion or timeout.
        writer.write(OK)
    elif request != b"pair\n":
        writer.write(ERROR)
    elif slot.peer is None or slot.peer.is_closing():
        writer.write(OFFLINE)
    else:
        slot.grant = slot.grant or object()
        writer.write(OK)


async def relay(context):
    loop = asyncio.get_running_loop()
    slots = {tenant: Slot() for tenant in READ}  # One implicit connector label in both slots.
    capacity = asyncio.BoundedSemaphore(CAPACITY)

    async def serve(sock):
        writer = None
        try:
            reader = asyncio.StreamReader(limit=LIMIT)
            protocol = asyncio.StreamReaderProtocol(reader)
            transport, _ = await loop.connect_accepted_socket(
                lambda: protocol, sock, ssl=context, ssl_handshake_timeout=TIMEOUT,
                ssl_shutdown_timeout=1)
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            cert = writer.get_extra_info("ssl_object").getpeercert()
            identity = IDENTITY.get(cert.get("subjectAltName", ()))
            if identity is None:
                return
            role, tenant = identity
            if role == "connector":
                await monitor(slots[tenant], reader, writer)
            else:
                await command(slots[tenant], role, tenant, reader, writer)
            await asyncio.wait_for(writer.drain(), TIMEOUT)
        except (OSError, EOFError, ValueError):
            pass
        finally:
            try:
                if writer is None:
                    sock.close()
                else:
                    await close(writer)
            finally:
                capacity.release()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, 0))
        listener.listen(CAPACITY)
        listener.setblocking(False)
        print(listener.getsockname()[1], flush=True)
        async with asyncio.TaskGroup() as tasks:
            while True:
                await capacity.acquire()  # Bound accepted sockets, including handshakes.
                sock, _ = await loop.sock_accept(listener)
                tasks.create_task(serve(sock))


# Without waitid, a separate session leader can reap the helper and report its
# status while the connector retains the leader's PID. The helper does not
# inherit the leader's status pipe (fd 2).
_HELPER_LEADER = r"""
import os
import subprocess
import sys

try:
    helper = subprocess.Popen(sys.argv[1:], env={}, stderr=subprocess.DEVNULL,
                              close_fds=True)
finally:
    os.close(1)  # Only the helper's group members can now keep stdout open.
if helper.wait() == 0:
    os.write(2, b"\x00")
"""


def helper_succeeded(child, end):
    if child.stderr is not None:
        # This is the supervisor's status pipe, not the helper's stderr.
        # Reading it does not reap the group leader, even if it already exited.
        fd = child.stderr.fileno()
        left = max(0, end - time.monotonic())
        return bool(select.select([fd], [], [], left)[0]) and os.read(fd, 1) == b"\x00"
    while True:
        # Observe exit without reaping, so the group ID cannot be recycled
        # before teardown signals it, even when the leader exited first.
        status = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if status is not None:
            return status.si_code == os.CLD_EXITED and status.si_status == 0
        left = end - time.monotonic()
        if left <= 0:
            return False
        time.sleep(min(left, 0.01))


def capability(args):
    expected = AVAILABLE if args.policy == "allowed" else UNAVAILABLE
    end = time.monotonic() + 2
    argv = [args.helper, "capabilities", args.policy]
    can_peek = callable(getattr(os, "waitid", None)) and all(
        hasattr(os, name) for name in ("P_PID", "WEXITED", "WNOHANG", "WNOWAIT", "CLD_EXITED"))
    if not can_peek:
        argv = [sys.executable, "-I", "-S", "-B", "-c", _HELPER_LEADER, *argv]
    child = subprocess.Popen(argv, env={}, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, start_new_session=True,
                             stderr=subprocess.DEVNULL if can_peek else subprocess.PIPE)
    try:
        fd, data = child.stdout.fileno(), b""
        while len(data) <= len(expected):
            left = end - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                break
            chunk = os.read(fd, len(expected) + 1 - len(data))
            if not chunk:
                if data == expected and helper_succeeded(child, end):
                    return expected
                break
            data += chunk
        raise ValueError("helper failed")
    finally:
        try:
            # Neither status path reaps the leader. Signal while its PID still
            # pins the group ID, even if the leader exited and both pipes closed.
            if child.returncode is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        finally:
            try:
                child.stdout.close()
            finally:
                try:
                    if child.stderr is not None:
                        child.stderr.close()
                finally:
                    child.wait(timeout=1)


async def peer(args, context):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(
        HOST, args.port, ssl=context, server_hostname=HOST, limit=LIMIT,
        ssl_handshake_timeout=TIMEOUT, ssl_shutdown_timeout=1), TIMEOUT)
    try:
        if args.role == "connector":
            if await line(reader) != READY:
                raise ValueError("registration failed")
            print("connected", flush=True)
            while True:
                if await line(reader, first=await reader.readexactly(1)) != QUERY:
                    raise ValueError("bad request")
                writer.write(capability(args))
                await asyncio.wait_for(writer.drain(), TIMEOUT)
        else:
            app = args.role == "app"
            writer.write(READ[args.action] if app else args.action.encode("ascii") + b"\n")
            await asyncio.wait_for(writer.drain(), TIMEOUT)
            response = await line(reader, 2 * TIMEOUT)
            allowed = (AVAILABLE, UNAVAILABLE, OFFLINE, DENIED, BUSY, ERROR) if app else (OK, OFFLINE, ERROR)
            if response not in allowed:
                raise ValueError("bad response")
            print(response[:-1].decode("ascii"), flush=True)
    finally:
        await close(writer)


def reject_encrypted_key():
    raise ValueError("fixture private key must be unencrypted")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("role", choices=("relay", "connector", "app", "operator"))
    parser.add_argument("action", nargs="?")
    for name in ("ca", "cert", "key"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--port", type=int)
    parser.add_argument("--helper")
    parser.add_argument("--policy", choices=("allowed", "denied"))
    args = parser.parse_intermixed_args()
    server = args.role == "relay"
    actions = {"app": tuple(READ), "operator": ("pair", "revoke")}
    if args.action not in actions.get(args.role, (None,)):
        parser.error("invalid action for role")
    if (server and args.port is not None) or (not server and not 0 < (args.port or 0) <= 65535):
        parser.error("relay selects its port; peers require --port")
    if args.role == "connector":
        if not args.policy or not os.path.isabs(args.helper or ""):
            parser.error("connector requires --policy and an absolute --helper")
        # Retain child status until group teardown, even if SIGCHLD was ignored
        # in the process that launched this CLI.
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    elif args.policy is not None or args.helper is not None:
        parser.error("helper and policy are connector-only")
    # Construct directly: create_default_context can enable SSLKEYLOGFILE.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    context.verify_mode = ssl.CERT_REQUIRED
    if not server:
        context.check_hostname = True
        context.hostname_checks_common_name = False
        if sys.version_info >= (3, 13):
            # Match create_default_context's client verification flags.
            context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN | ssl.VERIFY_X509_STRICT
    context.load_verify_locations(cafile=args.ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key, password=reject_encrypted_key)
    asyncio.run(relay(context) if server else peer(args, context))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (OSError, EOFError, ValueError, subprocess.SubprocessError):
        print("error", file=sys.stderr)
        raise SystemExit(1) from None
