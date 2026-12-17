#!/usr/bin/env python3
"""One-process AGT DNS resilience soak. Uses only loopback test fixtures."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from smoke import HOST, Instance, expect
from outbound_dns_smoke import SMTP, ephemeral_port, start_server, wait_for


class ResolverFixture:
    def __init__(self):
        self.lock = threading.Lock()
        self.mode = 'fail'
        self.counts = dict(udp=0, tcp=0, udp_answered=0, tcp_answered=0)
        fixture = self

        class TCP(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(2)
                try:
                    with self.request.makefile('rb') as reader:
                        size = reader.read(2)
                        if len(size) != 2:
                            return
                        packet = reader.read(int.from_bytes(size, 'big'))
                    answer = fixture.answer(packet, 'tcp')
                    if answer:
                        self.request.sendall(struct.pack('!H', len(answer)) + answer)
                except OSError:
                    return

        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                packet, sock = self.request
                answer = fixture.answer(packet, 'udp')
                if answer:
                    sock.sendto(answer, self.client_address)

        self.tcp = socketserver.ThreadingTCPServer((HOST, 0), TCP)
        self.tcp.daemon_threads = True
        self.port = self.tcp.server_address[1]
        self.udp = socketserver.ThreadingUDPServer((HOST, self.port), UDP)
        self.udp.daemon_threads = True
        for server in (self.tcp, self.udp):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def close(self):
        for server in (self.tcp, self.udp):
            server.shutdown()
            server.server_close()

    def set_mode(self, mode):
        with self.lock:
            self.mode = mode

    def read(self, field):
        with self.lock:
            return self.counts[field]

    def answer(self, packet, protocol):
        if len(packet) < 17:
            return b''
        i, labels = 12, []
        while i < len(packet) and packet[i]:
            length = packet[i]
            i += 1
            if length > 63 or i + length > len(packet):
                return b''
            labels.append(packet[i:i + length])
            i += length
        i += 1
        if i + 4 > len(packet):
            return b''
        exists = b'.'.join(labels).endswith(b'.smtp.novabase.test')
        qtype = struct.unpack('!H', packet[i:i+2])[0]
        with self.lock:
            self.counts[protocol] += 1
            mode = self.mode
            if mode == 'tcp-only' and protocol == 'udp':
                return b''
            hit = exists and qtype == 1 and mode != 'fail'
            if hit:
                self.counts[protocol + '_answered'] += 1
        status = 0x8182 if mode == 'fail' else 0x8180 if exists else 0x8183
        header = packet[:2] + struct.pack('!HHHHH', status, 1, hit, 0, 0)
        record = (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 1, 4) + socket.inet_aton(HOST)) if hit else b''
        return header + packet[12:i+4] + record


def submit_fixture_mail(port, path, email_address, health, *, wait=time.sleep, clock=time.monotonic):
    """Keep the real auth guard in place. A 429 is not an SMTP attempt."""
    opener=build_opener(ProxyHandler({}))
    body=json.dumps({'email':email_address}).encode()
    url=f'http://{HOST}:{port}/api/collections/users/{path}'
    for attempt in range(2):
        try:
            req=Request(url, data=body, headers={'Content-Type':'application/json'}, method='POST')
            with opener.open(req,timeout=6) as response:
                expect(response.status==204,'fixture mail HTTP status was not 204')
            return
        except HTTPError as err:
            with err:
                retry=err.headers.get('Retry-After','')
                if err.code!=429 or attempt!=0 or not retry.isascii() or not retry.isdigit() or not 1<=int(retry)<=600:
                    raise RuntimeError(f'fixture mail request rejected HTTP {err.code}') from None
            deadline=clock()+int(retry)+.05
            print(f'AGT_SOAK_AUTHGUARD respected_retry_after={retry}',flush=True)
            while clock()<deadline:
                health()
                remaining=deadline-clock()
                if remaining>0:wait(min(5,remaining))


def main(binary, seconds, cycle_seconds):
    binary = Path(binary).resolve(strict=True)
    with contextlib.ExitStack() as scope:
        temp = scope.enter_context(tempfile.TemporaryDirectory(prefix='nova-agt-soak-'))
        root = Path(temp)
        primary, secondary = ResolverFixture(), ResolverFixture()
        scope.callback(primary.close)
        scope.callback(secondary.close)
        smtp = scope.enter_context(start_server(socketserver.ThreadingTCPServer, SMTP))
        smtp.daemon_threads = True
        smtp.attempts, smtp.delivered, smtp.fail_once = {}, {}, set()
        threading.Thread(target=smtp.serve_forever, daemon=True).start()
        scope.callback(smtp.shutdown)
        password = secrets.token_urlsafe(30)
        admin_addr = 'soak-admin@example.test'
        login_addr = 'soak-login@example.test'
        args = ['--dir', str(root/'data'), '--hooksWatch=false']
        subprocess.run([binary, 'superuser', 'upsert', admin_addr, password, *args], check=True, capture_output=True)
        api = Instance(ephemeral_port())
        logpath = root/'nova.log'
        with logpath.open('wb') as stream:
            p = subprocess.Popen([binary, 'serve', *args, '--http', f'{HOST}:{api.port}'], stdout=stream, stderr=subprocess.STDOUT,
                                 env=dict(os.environ, NOVABASE_ANDROID='1'))
        def stop():
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=10)
        scope.callback(stop)
        initial_pid = p.pid
        def health(ready=False):
            expect(p.poll() is None and p.pid == initial_pid, 'NovaBase process exited or restarted')
            try:
                result = api.request('GET', '/api/health')
            except OSError:
                if ready:
                    return False
                raise
            expect(result['code'] == 200, 'health went non-green')
            return True
        wait_for(lambda: health(True), 20)
        token = api.auth('_superusers', admin_addr, password)
        admin_health = lambda: api.request('GET', '/api/health', token=token)['data']
        expect(admin_health()['dns']['mode'] == 'android-auto', 'wrong AGT default mode')
        def record(address):
            api.request('POST','/api/collections/users/records',{'email':address,'password':password,'passwordConfirm':password},token=token)
        record(login_addr)
        def login(tag):
            result = api.request('POST','/api/collections/users/auth-with-password',{'identity':login_addr,'password':password},
                                 extra_headers={'User-Agent':f'NovaBase AGT soak {tag}'})
            expect(bool(result.get('token')), 'login did not issue a token')
            health()
        login('seed')
        def set_host(host):
            api.request('PATCH','/api/settings',{
                'dns': {'mode':'manual','resolvers':[f'{HOST}:{primary.port}',f'{HOST}:{secondary.port}'],
                        'timeoutMs':500,'cacheTtlCapSeconds':1},
                'mailAsync': {'queueSize':24,'retries':1},
                'smtp': {'enabled': True, 'host':host, 'port':smtp.server_address[1]},
            }, token=token)
        def mail_flow(path, address, subject):
            record(address)
            with smtp.lock:
                smtp.fail_once.add(address)
            submit_fixture_mail(api.port,path,address,health)
            def got_mail():
                health()
                with smtp.lock:
                    return address in smtp.delivered
            wait_for(got_mail, 25)
            with smtp.lock:
                expect(smtp.attempts[address] == 2, 'SMTP retry count not exactly one')
                expect(subject in smtp.delivered[address], 'unexpected fixture message type')
        began = time.monotonic()
        cycle = 0
        print(f'AGT_SOAK_START pid={initial_pid} requested_seconds={seconds}', flush=True)
        try:
            while time.monotonic()-began < seconds:
                cycle += 1
                next_cycle = time.monotonic()+cycle_seconds
                primary.set_mode('fail'); secondary.set_mode('fail')
                set_host(f'outage-{cycle}.smtp.novabase.test')
                old = primary.read('udp')
                for i in range(6):
                    login(f'outage-{cycle}-{i}')
                wait_for(lambda: primary.read('udp') > old and admin_health()['smtp']['status'] == 'unreachable', 12)
                health()

                recovered = secondary.read('udp_answered')
                primary.set_mode('fail'); secondary.set_mode('ok')
                set_host(f'failover-{cycle}.smtp.novabase.test')
                mail_flow('request-verification',f'soak-verify-{cycle}@example.test','Verify')
                expect(secondary.read('udp_answered') > recovered, 'secondary did not answer during failover')
                expect(admin_health()['smtp']['status'] == 'reachable', 'SMTP did not recover on failover')

                tcp_before = primary.read('tcp_answered')
                udp_before = primary.read('udp')
                primary.set_mode('tcp-only'); secondary.set_mode('fail')
                set_host(f'tcp-{cycle}.smtp.novabase.test')
                mail_flow('request-password-reset',f'soak-reset-{cycle}@example.test','Reset')
                expect(primary.read('udp') > udp_before and primary.read('tcp_answered') > tcp_before,
                       'did not fall back from blocked UDP to TCP')
                expect(admin_health()['smtp']['status'] == 'reachable', 'SMTP did not recover via TCP')
                health()
                print(f'AGT_SOAK_CYCLE {cycle} pid={initial_pid} logins=6 failover=pass tcp=pass verification_retry=pass reset_retry=pass',flush=True)
                while time.monotonic() < next_cycle and time.monotonic()-began < seconds:
                    health()
                    time.sleep(min(5, max(.025, min(next_cycle,began+seconds)-time.monotonic())))
            elapsed = int(time.monotonic()-began)
            health()
            log = logpath.read_text(errors='replace')
            expect(all(m not in log for m in ('smtp-fixture-sensitive-marker',password,'confirm-password-reset/',
                                             'confirm-verification/', 'panic:', 'fatal error:')), 'log safety check failed')
            print(f'AGT_SOAK_PASS seconds={elapsed} cycles={cycle} logins={6*cycle} restarts=0 green_health=true clean_logs=true synthetic_mail_only=true',flush=True)
        except BaseException as exc:
            print(f'AGT_SOAK_FAIL cycle={cycle} type={type(exc).__name__}',flush=True)
            raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--seconds', type=int, default=3660)
    parser.add_argument('--cycle-seconds', type=int, default=132)
    a = parser.parse_args()
    if a.seconds < 10 or a.cycle_seconds < 5:
        parser.error('minimum smoke values are 10s total and 5s per cycle')
    main(a.binary,a.seconds,a.cycle_seconds)
