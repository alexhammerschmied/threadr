"""Offline process tests. No terminal, network, accounts or credentials."""

import json
from pathlib import Path
import socket
import subprocess
import sys
import unittest
from contextlib import contextmanager

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'examples'))
from local_operator import session, spawn, stop


@contextmanager
def manager():
    op, a = socket.socketpair(type=socket.SOCK_SEQPACKET)
    peer, b = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with op, peer, a, b:
        child = spawn('local_manager.py', (a, b), stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL)
        a.close()
        b.close()
        try:
            op.settimeout(3)
            peer.settimeout(3)
            if op.recv(64) != b'ready':
                raise RuntimeError
            yield op, peer, child
        finally:
            stop(child)


class Boundary(unittest.TestCase):
    @contextmanager
    def pending_prompt(self):
        import os
        import pty
        import re
        from select import select
        master, slave = pty.openpty()
        with os.fdopen(master, 'r+b', buffering=0) as tty, os.fdopen(slave, 'rb'):
            # Assign the test PTY as controlling terminal, never as MCP stdin.
            script = ('import os,fcntl,termios,sys; os.setsid(); '
                      'fcntl.ioctl(int(sys.argv[1]),termios.TIOCSCTTY,0); '
                      'os.execv(sys.executable,[sys.executable,"-I","-S","-B",sys.argv[2]])')
            child = subprocess.Popen([sys.executable, '-I', '-S', '-c', script, str(slave),
                                      'examples/local_operator.py'], pass_fds=(slave,),
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={})
            try:
                with child.stdin, child.stdout:
                    child.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"tools/call",'
                                      b'"params":{"name":"synthetic_capabilities"}}\n')
                    child.stdin.flush()
                    prompt = b''
                    while b':' not in prompt:
                        self.assertTrue(select([tty], [], [], 3)[0])
                        prompt += tty.read(128)
                    challenge = re.search(rb'YES [a-f0-9]{8}', prompt).group()
                    yield tty, challenge, child
                self.assertEqual(child.wait(timeout=3), 0)
            finally:
                stop(child)

    def test_console_separate_from_mcp_stdio(self):
        from select import select
        with self.pending_prompt() as (tty, challenge, child):
            tty.write(challenge + b'\n')
            self.assertTrue(select([child.stdout], [], [], 3)[0])
            result = json.loads(child.stdout.readline())['result']
            self.assertEqual(result['content'][0]['text'], 'available')

    def test_unanswered_prompt_closes_session(self):
        import os
        from select import select
        from time import monotonic
        with self.pending_prompt() as (_, _, child):
            start = monotonic()
            self.assertEqual(child.wait(timeout=33), 0)
            self.assertGreaterEqual(monotonic() - start, 29)
            self.assertFalse(child.stdin.closed)
            output = b''
            while True:
                remaining = start + 33 - monotonic()
                self.assertGreater(remaining, 0)
                self.assertTrue(select([child.stdout], [], [], remaining)[0])
                chunk = os.read(child.stdout.fileno(), 4096)
                if not chunk:
                    break
                output += chunk
            if output:
                result = json.loads(output)['result']
                self.assertTrue(result['isError'])
                self.assertEqual(result['content'][0]['text'], 'unavailable')

    def test_agent_cannot_open_session(self):
        with manager() as (op, peer, child):
            peer.sendall(b'open v1')
            peer.settimeout(0.1)
            with self.assertRaises(TimeoutError):
                peer.recv(64)
            op.sendall(b'open v1 extra')
            self.assertEqual(child.wait(timeout=3), 0)
            try:
                self.assertEqual(peer.recv(64), b'')
            except ConnectionResetError:
                pass

    def test_foreign_process_even_with_operator_fd(self):
        for already_open in (False, True):
            with manager() as (op, peer, child):
                frame = b'open v1'
                if already_open:
                    op.sendall(frame)
                    self.assertEqual(op.recv(64), b'opened')
                    peer.sendall(b'v1 capabilities fixture-account')
                    frame = b'approve ' + op.recv(128)
                subprocess.run([sys.executable, '-I', '-S', '-c',
                                'import os,sys; os.write(int(sys.argv[1]),sys.stdin.buffer.read())',
                                str(op.fileno())], input=frame, pass_fds=(op.fileno(),),
                               check=True, timeout=3, env={})
                self.assertNotEqual(child.wait(timeout=3), 0)
                self.assertEqual(peer.recv(64), b'')

    def test_raw_agent_has_no_management_protocol(self):
        with manager() as (op, peer, child):
            op.sendall(b'open v1')
            self.assertEqual(op.recv(64), b'opened')
            for data in (b'open v1', b'approve', b'store.get', b'confirm', b'x' * 4096,
                         b'v1 capabilities fixture-account\x00', b'v1 capabilities other'):
                peer.sendall(data)
                self.assertEqual(peer.recv(128), b'denied')
            peer.sendall(b'v1 capabilities fixture-account')
            review = op.recv(128)
            op.sendall(b'approve ' + review + b'extra')
            self.assertEqual(peer.recv(64), b'denied')
            op.close()
            self.assertEqual(child.wait(timeout=3), 0)

    def test_mcp_serial_decisions_and_loss(self):
        with session(stdin=subprocess.PIPE, stdout=subprocess.PIPE) as (op, agent, admin):
            op.settimeout(3)
            self.assertNotEqual(agent.pid, admin.pid)
            with agent.stdin, agent.stdout:
                def request(params, method='tools/call'):
                    msg = dict(jsonrpc='2.0', id=1, method=method, params=params)
                    agent.stdin.write(json.dumps(msg).encode() + b'\n')
                    agent.stdin.flush()

                def response():
                    return json.loads(agent.stdout.readline())

                request({}, 'tools/list')
                tools = response()['result']['tools']
                self.assertEqual([x['name'] for x in tools], ['synthetic_capabilities'])
                call = {'name': 'synthetic_capabilities'}
                for invalid in ({'name': 'confirm'}, {'name': 'store.read'},
                                dict(call, arguments={'approve': True}), dict(call, uid=0)):
                    request(invalid)
                    self.assertEqual(response()['error']['code'], -32602)
                previous = None
                for action, expected in [('refuse', 'denied'), ('approve', 'available'),
                                         ('replay', 'denied')]:
                    request(call)
                    review = op.recv(128)
                    self.assertRegex(review, rb'^[a-f0-9]{32} v1 capabilities fixture-account$')
                    self.assertNotEqual(review, previous)
                    op.sendall(b'approve ' + previous if action == 'replay'
                               else action.encode() + b' ' + review)
                    previous = review
                    self.assertEqual(response()['result'], {'isError': expected != 'available',
                                     'content': [{'type': 'text', 'text': expected}]})
                request(call)
                self.assertTrue(op.recv(128))
                op.close()
                admin.wait(timeout=3)
                self.assertEqual(response()['result']['content'][0]['text'], 'unavailable')


if __name__ == '__main__':
    unittest.main()
