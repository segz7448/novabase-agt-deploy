#!/usr/bin/env python3
"""Exercise the running server with local DNS and SMTP fixtures (no external traffic)."""
import email
import os
from pathlib import Path
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

from smoke import HOST, Instance, expect


def wait_for(check, timeout=8):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if check():
            return
        time.sleep(.025)
    raise RuntimeError('timed out waiting for test observation')


def ephemeral_port():
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        return listener.getsockname()[1]


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        if len(packet) < 17:
            return
        i, labels = 12, []
        while packet[i]:
            length = packet[i]
            labels.append(packet[i+1:i+1+length])
            i += length + 1
        i += 1
        qtype = struct.unpack('!H', packet[i:i+2])[0]
        exists = b'.'.join(labels) == b'smtp.novabase.test'
        with self.server.lock:
            broken = self.server.broken
            if broken:
                self.server.break_queries += 1
        hit = exists and qtype == 1 and not broken
        flags = 0x8182 if broken else 0x8180 if exists else 0x8183
        header = packet[:2] + struct.pack('!HHHHH', flags, 1, hit, 0, 0)
        question = packet[12:i+4]
        record = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 1, 4) + socket.inet_aton(HOST) if hit else b''
        sock.sendto(header + question + record, self.client_address)


class SMTP(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        self.wfile.write(b'220 smtp.novabase.test test fixture\r\n')
        recipient = None
        while True:
            line = self.rfile.readline(4096)
            if not line:
                return
            command = line.upper()
            if command.startswith((b'EHLO ', b'HELO ', b'MAIL FROM:')):
                self.wfile.write(b'250 OK\r\n')
            elif command.startswith(b'RCPT TO:'):
                recipient = line.split(b'<', 1)[1].split(b'>', 1)[0].decode()
                with self.server.lock:
                    self.server.attempts[recipient] = self.server.attempts.get(recipient, 0) + 1
                    if recipient in self.server.fail_once:
                        self.server.fail_once.remove(recipient)
                        # Deliberate canary string proves the application does not log raw SMTP status.
                        self.wfile.write(b'451 temporarily down smtp-fixture-sensitive-marker\r\n')
                        continue
                self.wfile.write(b'250 OK\r\n')
            elif command.startswith(b'DATA'):
                self.wfile.write(b'354 send it\r\n')
                lines = []
                while True:
                    item = self.rfile.readline(8192)
                    if item == b'.\r\n':
                        break
                    if not item:
                        return
                    lines.append(item)
                message = email.message_from_bytes(b''.join(lines))
                with self.server.lock:
                    self.server.delivered[recipient] = str(message['Subject'])
                self.wfile.write(b'250 accepted\r\n')
            elif command.startswith(b'QUIT'):
                self.wfile.write(b'221 bye\r\n')
                return
            else:
                self.wfile.write(b'500 invalid command\r\n')


def start_server(cls, handler):
    server = cls((HOST, 0), handler)
    server.lock = threading.Lock()
    return server


def main(binary, expected_auto):
    binary = Path(binary).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='nova-dns-smoke-') as d, \
         start_server(socketserver.ThreadingUDPServer, DNS) as dns, \
         start_server(socketserver.ThreadingTCPServer, SMTP) as smtp:
        root = Path(d)
        dns.broken, dns.break_queries = True, 0
        smtp.attempts, smtp.delivered = {}, {}
        smtp.fail_once = {'verify@example.test', 'reset@example.test'}
        for server in (dns, smtp):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        password = secrets.token_urlsafe(30)
        admin_email = 'test-admin@example.test'
        options = ['--dir', str(root/'data'), '--hooksWatch=false']
        subprocess.run([binary, 'superuser', 'upsert', admin_email, password, *options],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        port = ephemeral_port()
        api = Instance(port)
        log = root/'server.log'
        with log.open('wb') as stream:
            process = subprocess.Popen([binary, 'serve', *options, '--http', f'{HOST}:{port}'],
                                       stdout=stream, stderr=subprocess.STDOUT, env=os.environ.copy())
        try:
            def ready():
                if process.poll() is not None:
                    raise RuntimeError('NovaBase exited before health was ready')
                try:
                    return api.request('GET', '/api/health')['code'] == 200
                except OSError:
                    return False
            wait_for(ready, 20)
            admin = api.auth('_superusers', admin_email, password)
            for address in ('verify@example.test', 'reset@example.test', 'login@example.test'):
                api.request('POST', '/api/collections/users/records',
                            {'email': address, 'password': password, 'passwordConfirm': password}, status=200, token=admin)
            health = lambda: api.request('GET', '/api/health', token=admin)['data']
            expect(health()['dns']['mode'] == expected_auto, 'incorrect default resolver mode')
            expect(not api.request('GET', '/api/health')['data'], 'guest health exposed diagnostics')
            dns_cfg = {'mode':'manual', 'resolvers':[f'{HOST}:{dns.server_address[1]}'], 'timeoutMs':350, 'cacheTtlCapSeconds':1}
            api.request('PATCH', '/api/settings', {
                'dns': dns_cfg,
                'mailAsync': {'queueSize': 16, 'retries': 1},
                'smtp': {'enabled': True, 'host': 'smtp.novabase.test', 'port': smtp.server_address[1]},
            }, token=admin)
            def login(i):
                result = api.request('POST', '/api/collections/users/auth-with-password',
                                     {'identity':'login@example.test','password':password},
                                     extra_headers={'User-Agent':f'NovaBase smoke test {i}'})
                expect(bool(result.get('token')), 'login did not return a token')
            for i in range(6):
                login(i)
                expect(process.poll() is None, 'NovaBase exited during repeated DNS failures')
            wait_for(lambda: health()['smtp']['status'] == 'unreachable' and dns.break_queries >= 4)
            expect(health()['dns']['lastFailureReason'] in ('server_error', 'unavailable', 'timeout'),
                   'DNS failure diagnostics not reported')
            expect(ready(), 'health did not remain green during failure')
            # Change auth-mail DNS recovery behavior only after a failed SMTP login alert was observed.
            with dns.lock:
                dns.broken = False
            api.request('POST', '/api/collections/users/request-verification', {'email':'verify@example.test'}, status=204)
            api.request('POST', '/api/collections/users/request-password-reset', {'email':'reset@example.test'}, status=204)
            def delivered():
                with smtp.lock:
                    return all(address in smtp.delivered for address in ('verify@example.test','reset@example.test'))
            wait_for(delivered, 24)
            with smtp.lock:
                expect(smtp.attempts['verify@example.test'] == 2, 'verification did not retry exactly once')
                expect(smtp.attempts['reset@example.test'] == 2, 'reset did not retry exactly once')
                expect('Verify' in smtp.delivered['verify@example.test'], 'wrong verification message')
                expect('Reset' in smtp.delivered['reset@example.test'], 'wrong reset message')
            report = health()
            expect(report['dns']['lastSuccessfulLookup'] and report['smtp']['status'] == 'reachable', 'recovery diagnostics incorrect')
            login(11)
            expect(ready() and process.poll() is None, 'process did not survive repeated failures')
            expect('smtp-fixture-sensitive-marker' not in log.read_text(errors='replace'), 'raw SMTP reply leaked to log')
            print('PASS outbound DNS: default and manual modes, SMTP hostname, DNS failure, repeated login, verification and reset retries, stable process, and restricted diagnostics')
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
            for server in (dns, smtp):
                server.shutdown()


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else 'system')
