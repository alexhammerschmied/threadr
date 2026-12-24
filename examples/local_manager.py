"""Linux only: one authenticated operator session, one synthetic MCP peer."""

import ctypes
import os
from select import select
import socket
import struct
import sys


CRED = struct.Struct('3i')
REQUEST = b'v1 capabilities fixture-account'


def protect():
    # PR_SET_DUMPABLE: no same-uid ptrace or /proc/<pid>/fd access.
    if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:
        raise OSError('process protection unavailable')


def operator_frame(channel, parent):
    data, control, flags, _ = channel.recvmsg(128, socket.CMSG_SPACE(CRED.size))
    if flags or len(control) != 1 or os.getppid() != parent or parent <= 1:
        raise PermissionError
    level, kind, value = control[0]
    if (level, kind) != (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
        raise PermissionError
    pid, uid, _ = CRED.unpack(value)
    if (pid, uid) != (parent, os.geteuid()) or os.getuid() != uid:
        raise PermissionError
    return data


class SyntheticStore:
    """Volatile synthetic slot. No path, export operation or provider token."""

    def __init__(self):
        self.slots = {b'fixture-account': bytearray(os.urandom(32))}

    def available(self):
        return len(self.slots[b'fixture-account']) == 32

    def clear(self):
        for slot in self.slots.values():
            slot[:] = bytes(len(slot))
        self.slots.clear()


def serve(operator, agent):
    parent = os.getppid()
    operator.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    operator.settimeout(30)
    operator.sendall(b'ready')
    if operator_frame(operator, parent) != b'open v1':
        return
    store = SyntheticStore()
    try:
        operator.sendall(b'opened')
        while True:
            # Idle operator loss or unsolicited decisions terminate the session.
            ready, _, _ = select([operator, agent], [], [], 60)
            if operator in ready or agent not in ready:
                return
            request = agent.recv(128)
            if not request:
                return
            if request != REQUEST:
                agent.sendall(b'denied')
                continue
            # No pending grant survives this iteration, including on refusal.
            review = os.urandom(16).hex().encode() + b' ' + REQUEST
            operator.sendall(review)
            decision = operator_frame(operator, parent)
            allowed = decision == b'approve ' + review and store.available()
            agent.sendall(b'available' if allowed else b'denied')
    finally:
        store.clear()


if __name__ == '__main__':
    try:
        protect()
        with socket.socket(fileno=int(sys.argv[1])) as op, socket.socket(fileno=int(sys.argv[2])) as peer:
            serve(op, peer)
    except (OSError, ValueError, IndexError, struct.error):
        sys.exit(1)
