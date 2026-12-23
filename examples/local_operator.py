"""Trusted Linux session launcher. The login session owns the operator console."""

import ctypes
from contextlib import contextmanager, ExitStack
from pathlib import Path
import socket
import subprocess
import sys


HERE = Path(__file__).resolve().parent


def spawn(name, channels, **streams):
    fds = tuple(sock.fileno() for sock in channels)
    return subprocess.Popen([sys.executable, '-I', '-B', '-S', HERE / name, *map(str, fds)],
                            pass_fds=fds, close_fds=True, env={}, start_new_session=True,
                            stderr=subprocess.DEVNULL, **streams)


def stop(child):
    if child.poll() is None:
        child.kill()
    child.wait()


@contextmanager
def session(**streams):
    if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:
        raise OSError('process protection unavailable')
    with ExitStack() as stack:
        def pair():
            return tuple(stack.enter_context(s) for s in socket.socketpair(
                socket.AF_UNIX, socket.SOCK_SEQPACKET))

        console, operator = pair()
        client, server = pair()
        manager = spawn('local_manager.py', (operator, server),
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        stack.callback(stop, manager)
        operator.close()
        server.close()
        console.settimeout(5)
        if console.recv(128) != b'ready':
            raise PermissionError
        console.sendall(b'open v1')
        if console.recv(128) != b'opened':
            raise PermissionError
        console.settimeout(None)
        agent = spawn('managed_stdio.py', (client,), **streams)
        stack.callback(stop, agent)
        client.close()
        yield console, agent, manager


def main():
    if sys.stdin.isatty() or sys.stdout.isatty():
        raise SystemExit('MCP requires separate pipes')
    import os
    import re
    import termios
    from select import select
    with open('/dev/tty', 'rb', buffering=0) as keyboard, open('/dev/tty', 'w') as screen:
        os.set_blocking(keyboard.fileno(), False)
        with session() as (console, _, _):
            while review := console.recv(128):
                if (not re.fullmatch(rb'[0-9a-f]{32} v1 capabilities fixture-account', review)
                        or os.tcgetpgrp(keyboard.fileno()) != os.getpgrp()):
                    raise PermissionError
                termios.tcflush(keyboard, termios.TCIFLUSH)
                challenge = 'YES ' + review[:8].decode('ascii')
                print('Check synthetic fixture-account availability? Type ' + challenge + ':',
                      file=screen, flush=True)
                # Any manager activity during a prompt invalidates the decision.
                ready, _, _ = select([keyboard, console], [], [], 30)
                if console in ready or keyboard not in ready:
                    return
                answer = keyboard.read(16)
                if not answer or os.tcgetpgrp(keyboard.fileno()) != os.getpgrp():
                    return
                command = b'approve ' if answer == challenge.encode() + b'\n' else b'refuse '
                console.sendall(command + review)


if __name__ == '__main__':
    main()
