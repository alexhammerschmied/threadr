import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import select
import signal
import socketserver
import ssl
import subprocess
import sys
import tempfile
import time

HOST, VERSION, LIMIT, TIMEOUT = '127.0.0.1', '2025-06-18', 4096, 3
RPC = {'jsonrpc': '2.0'}
INIT = dict(RPC, id=1, method='initialize', params={
    'protocolVersion': VERSION, 'capabilities': {},
    'clientInfo': {'name': 'fixture-client', 'version': '1'},
})
NOTE = dict(RPC, method='notifications/initialized')
LIST = dict(RPC, id=2, method='tools/list')
INFO = {'protocolVersion': VERSION, 'capabilities': {'tools': {}},
        'serverInfo': {'name': 'fixture-connector', 'version': '1'}}
EMPTY = {'tools': []}
CLIENT_SAN = (('DNS', 'fixture-client.invalid'),)
SCRIPT = str(Path(__file__).resolve())


def require(condition):
    if not condition:
        raise ValueError('fixture check failed')


def encode(value):
    return json.dumps(value, separators=(',', ':'), allow_nan=False).encode('ascii')


def decode(raw):
    return json.loads(raw.decode('utf-8'))


def dispatch(message):
    if message == NOTE:
        return None
    require(isinstance(message, dict) and type(message.get('id')) is int)
    if message == INIT:
        return dict(RPC, id=1, result=INFO)
    require(message == LIST)
    return dict(RPC, id=2, result=EMPTY)


def stdio_server():
    while line := sys.stdin.buffer.readline(LIMIT + 1):
        require(len(line) <= LIMIT and line.endswith(b'\n'))
        result = dispatch(decode(line))
        if result is not None:
            sys.stdout.buffer.write(encode(result) + b'\n')
            sys.stdout.buffer.flush()


def pipe_line(pipe):
    deadline = time.monotonic() + TIMEOUT
    fd, line = pipe.fileno(), bytearray()
    while len(line) < LIMIT:
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([fd], [], [], remaining)[0])
        byte = os.read(fd, 1)
        require(byte)
        if byte == b'\n':
            return bytes(line)
        line.extend(byte)
    raise ValueError('frame limit')


def stdio_call(process, message):
    frame = encode(message) + b'\n'
    require(len(frame) <= LIMIT and process.stdin.write(frame) == len(frame))
    return None if message == NOTE else decode(pipe_line(process.stdout))


def body_size(headers):
    lengths = headers.get_all('Content-Length', [])
    require(len(lengths) == 1 and not headers.get_all('Transfer-Encoding'))
    text = lengths[0]
    require(1 <= len(text) <= 4 and text.isascii() and text.isdecimal())
    size = int(text)
    require(size <= LIMIT)
    return size


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, result=None):
        body = b'' if result is None else encode(result)
        self.close_connection = True
        self.send_response_only(status)
        self.send_header('Connection', 'close')
        self.send_header('Content-Length', str(len(body)))
        if body:
            self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        self.reply(code)

    def do_POST(self):
        if self.path != '/mcp':
            return self.reply(404)
        if self.headers.get_all('Origin') is not None:
            return self.reply(403)
        try:
            require(self.headers.get_all('Content-Type') == ['application/json'])
            size = body_size(self.headers)
            raw = self.rfile.read(size)
            require(len(raw) == size)
            message = decode(raw)
            require(self.headers.get_all('MCP-Protocol-Version') ==
                    (None if message == INIT else [VERSION]))
            result = dispatch(message)
        except (ValueError, RecursionError):
            return self.reply(400)
        self.reply(202 if result is None else 200, result)


class LoopbackServer(socketserver.TCPServer):
    def __init__(self):
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # Pin the rehearsal so a missing certificate fails during connect().
        self.tls.minimum_version = self.tls.maximum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain('server.pem', 'server.key')
        self.tls.load_verify_locations(cafile='ca.pem')
        self.tls.verify_mode = ssl.CERT_REQUIRED
        super().__init__((HOST, 0), Handler)

    def get_request(self):
        raw, peer = super().get_request()
        conn = raw
        try:
            raw.settimeout(TIMEOUT)
            conn = self.tls.wrap_socket(raw, server_side=True)
            if conn.getpeercert().get('subjectAltName') != CLIENT_SAN:
                raise PermissionError('fixture identity required')
            return conn, peer
        except BaseException:
            conn.close()
            raise

    def handle_error(self, request, client_address):
        pass


def https_server():
    with LoopbackServer() as server:
        print(server.server_address[1], flush=True)
        server.serve_forever()


def certificates(root):
    (root / 'openssl.cnf').write_text('''[req]
distinguished_name = dn
[dn]
CN = fixture
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:fixture-client.invalid
''', encoding='ascii')

    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=root, check=True, timeout=15,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, shell=False)

    req = ('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-config', 'openssl.cnf')
    openssl(*req, '-x509', '-days', '1', '-extensions', 'ca', '-subj', '/CN=fixture CA',
            '-keyout', 'ca.key', '-out', 'ca.pem')
    for role, serial in (('server', '2'), ('client', '3')):
        openssl(*req, '-subj', '/CN=fixture ' + role,
                '-keyout', role + '.key', '-out', role + '.csr')
        openssl('x509', '-req', '-in', role + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
                '-set_serial', serial, '-days', '1', '-sha256', '-extfile', 'openssl.cnf',
                '-extensions', role, '-out', role + '.pem')


def client_context(root, identity):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=str(root / 'ca.pem'))
    if identity:
        ctx.load_cert_chain(str(root / 'client.pem'), str(root / 'client.key'))
    return ctx


def https_call(port, context, message):
    headers = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}
    if message != INIT:
        headers['MCP-Protocol-Version'] = VERSION
    conn = http.client.HTTPSConnection(HOST, port, timeout=TIMEOUT, context=context)
    try:
        conn.request('POST', '/mcp', encode(message), headers)
        with conn.getresponse() as response:
            size = body_size(response.headers)
            if message == NOTE:
                require(response.status == 202 and size == 0)
                return None
            require(response.status == 200 and size > 0)
            require(response.headers.get_all('Content-Type') == ['application/json'])
            raw = response.read(size)
            require(len(raw) == size)
            return decode(raw)
    finally:
        conn.close()


def check_missing_identity(port, context):
    conn = http.client.HTTPSConnection(HOST, port, timeout=TIMEOUT, context=context)
    try:
        conn.connect()
    except ssl.SSLError as exc:
        require(exc.reason == 'SSLV3_ALERT_HANDSHAKE_FAILURE')
    else:
        raise ValueError('missing identity accepted')
    finally:
        conn.close()


def require_response(response, expected_id, expected_result):
    require(isinstance(response, dict) and type(response.get('id')) is int)
    require(response == {'jsonrpc': '2.0', 'id': expected_id, 'result': expected_result})


def exchange(call):
    first = call(INIT)
    require_response(first, 1, {
        'protocolVersion': '2025-06-18', 'capabilities': {'tools': {}},
        'serverInfo': {'name': 'fixture-connector', 'version': '1'},
    })
    require(call(NOTE) is None)
    last = call(LIST)
    require_response(last, 2, {'tools': []})
    return {'status': 'complete', 'initialize': first['result'], 'result': last['result']}


def check_exchange_oracles():
    def call(message, target=None, replacement=None):
        response = replacement if message == target else dispatch(message)
        return None if response is None else decode(encode(response))

    def reject(target, replacement):
        try:
            exchange(lambda message: call(message, target, replacement))
        except ValueError:
            return
        raise ValueError('invalid synthetic response accepted')

    require(exchange(call)['status'] == 'complete')
    first, last = dispatch(INIT), dispatch(LIST)
    reject(LIST, dict(last, result={'tools': None}))
    info = first['result']
    changed = dict(info, serverInfo=dict(info['serverInfo'], version='2'))
    reject(INIT, dict(first, result=changed))
    reject(INIT, dict(first, id=True))
    reject(LIST, dict(last, id=2.0))


def reachable_exchange(port, context):
    try:
        return exchange(lambda message: https_call(port, context, message))
    except ConnectionRefusedError:
        return {'status': 'offline', 'reason': 'unavailable'}


@contextlib.contextmanager
def child(role, cwd=None):
    process = subprocess.Popen([sys.executable, '-I', SCRIPT, role], cwd=cwd,
                               stdin=subprocess.PIPE if role == '--stdio' else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    try:
        yield process
    finally:
        try:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=TIMEOUT)
        finally:
            if process.stdin is not None:
                process.stdin.close()
            process.stdout.close()


def run_tests():
    check_exchange_oracles()
    with tempfile.TemporaryDirectory(prefix='mcp-transport-') as name:
        root = Path(name)
        certificates(root)
        verified = client_context(root, identity=True)
        with child('--https', cwd=root) as server:
            port = int(pipe_line(server.stdout))
            require(1 <= port <= 65535)
            with child('--stdio') as desktop:
                os.set_blocking(desktop.stdin.fileno(), False)
                local = exchange(lambda message: stdio_call(desktop, message))
                require(reachable_exchange(port, verified) == local)
                check_missing_identity(port, client_context(root, identity=False))
                desktop.stdin.close()
                require(desktop.wait(timeout=TIMEOUT) == 0 and desktop.stdout.read(1) == b'')
            require(reachable_exchange(port, verified) == local)
        require(reachable_exchange(port, verified) == {'status': 'offline', 'reason': 'unavailable'})


def main():
    args = sys.argv[1:]
    try:
        if not args:
            run_tests()
            print('PASS: stdio, HTTPS, identity refusal, independent lifetimes, offline/unavailable')
        elif args == ['--stdio'] or args == ['--https']:
            signal.alarm(45)
            (stdio_server if args == ['--stdio'] else https_server)()
        else:
            return 2
    except (Exception, KeyboardInterrupt):
        if not args:
            print('FAIL: transport acceptance fixture', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
