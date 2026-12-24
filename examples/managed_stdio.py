"""Agent side: no operator descriptor, decision API, store or helper."""

import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import json
from synthetic_direct import MAX_BODY, TOOL, encode, error, reject_constant, rpc, unique_object


def dispatch(raw, capability):
    try:
        msg = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object,
                         parse_constant=reject_constant)
    except (ValueError, RecursionError):
        return error(None, -32700)
    if not isinstance(msg, dict) or msg.get('method') != 'tools/call':
        # Reuse discovery and initialization only. Never invoke a CLI helper.
        return rpc(raw, None)
    ident = msg.get('id')
    if 'id' not in msg:
        return None
    if (type(ident) not in (str, int) or msg.get('jsonrpc') != '2.0'
            or set(msg) != {'jsonrpc', 'id', 'method', 'params'}):
        return error(None, -32600)
    if msg['params'] not in ({'name': TOOL}, {'name': TOOL, 'arguments': {}}):
        return error(ident, -32602)
    state = capability()
    return {'jsonrpc': '2.0', 'id': ident, 'result': {
        'content': [{'type': 'text', 'text': state}], 'isError': state != 'available'}}


def stdio_frame(capability):
    line = sys.stdin.buffer.readline(MAX_BODY + 2)
    if not line:
        return False
    framed = len(line) <= MAX_BODY + 1 and line.endswith(b'\n')
    reply = dispatch(line[:-1], capability) if framed else error(None, -32700)
    if reply is not None:
        sys.stdout.buffer.write(encode(reply) + b'\n')
        sys.stdout.buffer.flush()
    return framed


def run(peer):
    def capability():
        try:
            peer.sendall(b'v1 capabilities fixture-account')
            status = peer.recv(64)
            if status in (b'available', b'denied'):
                return status.decode('ascii')
        except OSError:
            pass
        peer.close()
        return 'unavailable'

    peer.settimeout(35)
    while stdio_frame(capability):
        pass


if __name__ == '__main__':
    with socket.socket(fileno=int(sys.argv[1])) as channel:
        run(channel)
