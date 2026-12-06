#!/usr/bin/env python3
"""
Exhaustive real-world black-box E2E test suite for RustyChains.
Spins up real local SOCKS5 (TCP + UDP ASSOCIATE + auth + IPv4/IPv6/Domain),
SOCKS4/4a, HTTP CONNECT (with/without Basic Auth), HTTPS CONNECT (self-signed TLS),
UDP Echo, HTTP Target (GET/POST/headers/chunked/25MB SHA-256), and dead proxy ports.
"""

import asyncio
import base64
import hashlib
import json
import os
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

DEFAULT_BIN = Path(__file__).resolve().parent.parent / "target" / "release" / "rustychains"
BIN = Path(os.environ.get("RUSTYCHAINS_BIN") or DEFAULT_BIN).expanduser().resolve()
SYNTHETIC_DOMAIN = "secret-test-domain.internal"
VIRTUAL_TARGET_IP4 = "198.51.100.10"
VIRTUAL_TARGET_IP6 = "2001:db8::10"
VIRTUAL_UDP_IP4 = "198.51.100.20"


class AccessLog:
    def __init__(self):
        self.entries = []

    def record(self, name: str, target: str):
        self.entries.append((time.monotonic(), name, target))

    def clear(self):
        self.entries.clear()

    def names(self):
        return [e[1] for e in self.entries]


class MockInfra:
    def __init__(self, loop: asyncio.AbstractEventLoop):
        self.loop = loop
        self.log = AccessLog()
        self.servers = []
        self.udp_transports = []
        self.http_port = 0
        self.udp_echo_port = 0
        self.dead_port = 0
        self.payload_25mb = os.urandom(25 * 1024 * 1024)
        self.payload_25mb_sha256 = hashlib.sha256(self.payload_25mb).hexdigest()
        self.tmpdir = tempfile.TemporaryDirectory(prefix="rc_e2e_")

    def resolve_virtual(self, host: str, port: int):
        """Maps synthetic test domains and virtual IPs to local test servers."""
        h = host.strip("[]").lower()
        if h in (SYNTHETIC_DOMAIN, VIRTUAL_TARGET_IP4, VIRTUAL_TARGET_IP6):
            return ("127.0.0.1", self.http_port if port in (80, 8080, self.http_port) else port)
        if h == VIRTUAL_UDP_IP4:
            return ("127.0.0.1", self.udp_echo_port)
        return (h, port)

    async def start_http_target(self):
        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except Exception:
                writer.close()
                return
            lines = head.decode("latin1").split("\r\n")
            parts = lines[0].split(" ")
            method = parts[0] if len(parts) > 0 else "GET"
            path = parts[1] if len(parts) > 1 else "/"
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            body = b""
            if "content-length" in headers:
                cl = int(headers["content-length"])
                if cl > 0:
                    body = await reader.readexactly(cl)

            if path == "/big":
                resp_hdr = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Length: {len(self.payload_25mb)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode()
                writer.write(resp_hdr)
                # Stream in 256 KiB chunks
                mv = memoryview(self.payload_25mb)
                for off in range(0, len(mv), 262144):
                    writer.write(mv[off : off + 262144])
                    await writer.drain()
            elif path == "/chunked":
                writer.write(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                )
                for chunk in [b"hello-", b"chunked-", b"rustychains"]:
                    writer.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                writer.write(b"0\r\n\r\n")
                await writer.drain()
            elif path == "/echo":
                custom = headers.get("x-test-hdr", "")
                resp_body = f"method={method};hdr={custom};body={body.decode('utf-8', 'replace')}".encode()
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode()
                    + resp_body
                )
                await writer.drain()
            else:
                resp_body = f"OK:{path}".encode()
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode()
                    + resp_body
                )
                await writer.drain()
            writer.close()

        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.http_port = srv.sockets[0].getsockname()[1]
        self.servers.append(srv)

    async def start_udp_echo(self):
        class EchoProto(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                self.transport.sendto(b"ECHO:" + data, addr)

        transport, _ = await self.loop.create_datagram_endpoint(
            EchoProto, local_addr=("127.0.0.1", 0)
        )
        self.udp_echo_port = transport.get_extra_info("sockname")[1]
        self.udp_transports.append(transport)

    def reserve_dead_port(self):
        # Bind and immediately close a socket to get a guaranteed refused port
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        self.dead_port = s.getsockname()[1]
        s.close()

    async def _pipe(self, r: asyncio.StreamReader, w: asyncio.StreamWriter):
        try:
            while True:
                data = await r.read(65536)
                if not data:
                    break
                w.write(data)
                await w.drain()
        except Exception:
            pass
        finally:
            try:
                if w.can_write_eof():
                    w.write_eof()
            except Exception:
                pass

    async def _relay_tcp(self, cr, cw, tr, tw):
        t1 = asyncio.create_task(self._pipe(cr, tw))
        t2 = asyncio.create_task(self._pipe(tr, cw))
        await asyncio.gather(t1, t2, return_exceptions=True)
        for w in (cw, tw):
            try:
                w.close()
            except Exception:
                pass

    async def start_socks5(self, name: str, auth=None) -> int:
        async def handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter):
            try:
                hdr = await cr.readexactly(2)
                if hdr[0] != 5:
                    cw.close()
                    return
                nmethods = hdr[1]
                methods = await cr.readexactly(nmethods)
                if auth is not None:
                    if 2 not in methods:
                        cw.write(b"\x05\xff")
                        await cw.drain()
                        cw.close()
                        return
                    cw.write(b"\x05\x02")
                    await cw.drain()
                    ahdr = await cr.readexactly(2)
                    ulen = ahdr[1]
                    user = (await cr.readexactly(ulen)).decode()
                    plen = (await cr.readexactly(1))[0]
                    passwd = (await cr.readexactly(plen)).decode()
                    if (user, passwd) != auth:
                        cw.write(b"\x01\x01")
                        await cw.drain()
                        cw.close()
                        return
                    cw.write(b"\x01\x00")
                    await cw.drain()
                else:
                    cw.write(b"\x05\x00")
                    await cw.drain()

                req = await cr.readexactly(4)
                cmd, atyp = req[1], req[3]
                if atyp == 1:
                    host = socket.inet_ntop(socket.AF_INET, await cr.readexactly(4))
                elif atyp == 3:
                    dlen = (await cr.readexactly(1))[0]
                    host = (await cr.readexactly(dlen)).decode()
                elif atyp == 4:
                    host = socket.inet_ntop(socket.AF_INET6, await cr.readexactly(16))
                else:
                    cw.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                    await cw.drain()
                    cw.close()
                    return
                port = struct.unpack("!H", await cr.readexactly(2))[0]

                if cmd == 1:  # CONNECT
                    self.log.record(name, f"{host}:{port}")
                    real_host, real_port = self.resolve_virtual(host, port)
                    try:
                        tr, tw = await asyncio.open_connection(real_host, real_port)
                    except Exception:
                        cw.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                        await cw.drain()
                        cw.close()
                        return
                    cw.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                    await cw.drain()
                    await self._relay_tcp(cr, cw, tr, tw)
                elif cmd == 3:  # UDP ASSOCIATE
                    infra = self

                    class UpstreamProto(asyncio.DatagramProtocol):
                        def __init__(self, relay_ref):
                            self.relay_ref = relay_ref
                            self.transport = None

                        def connection_made(self, transport):
                            self.transport = transport

                        def datagram_received(self, rdata, raddr):
                            if self.relay_ref.transport and self.relay_ref.client_addr:
                                hdr_out = (
                                    b"\x00\x00\x00\x01"
                                    + socket.inet_pton(socket.AF_INET, "127.0.0.1")
                                    + struct.pack("!H", raddr[1])
                                )
                                self.relay_ref.transport.sendto(
                                    hdr_out + rdata, self.relay_ref.client_addr
                                )

                    class RelayProto(asyncio.DatagramProtocol):
                        def __init__(self):
                            self.transport = None
                            self.client_addr = None
                            self.upstream_transport = None

                        def connection_made(self, transport):
                            self.transport = transport

                        def datagram_received(self, data, addr):
                            if len(data) < 4:
                                return
                            self.client_addr = addr
                            u_atyp = data[3]
                            if u_atyp == 1:
                                u_host = socket.inet_ntop(socket.AF_INET, data[4:8])
                                u_port = struct.unpack("!H", data[8:10])[0]
                                payload = data[10:]
                            elif u_atyp == 3:
                                dl = data[4]
                                u_host = data[5 : 5 + dl].decode()
                                u_port = struct.unpack("!H", data[5 + dl : 7 + dl])[0]
                                payload = data[7 + dl :]
                            else:
                                return
                            infra.log.record(name + ":udp", f"{u_host}:{u_port}")
                            rh, rp = infra.resolve_virtual(u_host, u_port)
                            if self.upstream_transport:
                                self.upstream_transport.sendto(payload, (rh, rp))

                    t, proto = await self.loop.create_datagram_endpoint(
                        RelayProto, local_addr=("127.0.0.1", 0)
                    )
                    ut, _ = await self.loop.create_datagram_endpoint(
                        lambda: UpstreamProto(proto), local_addr=("127.0.0.1", 0)
                    )
                    proto.upstream_transport = ut
                    rport = t.get_extra_info("sockname")[1]
                    cw.write(
                        b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", rport)
                    )
                    await cw.drain()
                    try:
                        while await cr.read(1024):
                            pass
                    finally:
                        t.close()
                        ut.close()
                        cw.close()
                else:
                    cw.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                    await cw.drain()
                    cw.close()
            except Exception:
                try:
                    cw.close()
                except Exception:
                    pass

        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.servers.append(srv)
        return srv.sockets[0].getsockname()[1]

    async def start_socks4a(self, name: str) -> int:
        async def handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter):
            try:
                hdr = await cr.readexactly(8)
                if hdr[0] != 4 or hdr[1] != 1:
                    cw.write(b"\x00\x5b\x00\x00\x00\x00\x00\x00")
                    await cw.drain()
                    cw.close()
                    return
                port = struct.unpack("!H", hdr[2:4])[0]
                ip_bytes = hdr[4:8]
                # read userid until NUL
                await cr.readuntil(b"\x00")
                if ip_bytes[:3] == b"\x00\x00\x00" and ip_bytes[3] != 0:
                    domain = (await cr.readuntil(b"\x00"))[:-1].decode()
                    host = domain
                else:
                    host = socket.inet_ntop(socket.AF_INET, ip_bytes)
                self.log.record(name, f"{host}:{port}")
                rh, rp = self.resolve_virtual(host, port)
                tr, tw = await asyncio.open_connection(rh, rp)
                cw.write(b"\x00\x5a\x00\x00\x00\x00\x00\x00")
                await cw.drain()
                await self._relay_tcp(cr, cw, tr, tw)
            except Exception:
                try:
                    cw.close()
                except Exception:
                    pass

        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.servers.append(srv)
        return srv.sockets[0].getsockname()[1]

    async def start_http_connect(self, name: str, auth=None, use_tls=False) -> int:
        ssl_ctx = None
        if use_tls:
            cert_path = Path(self.tmpdir.name) / f"{name}.crt"
            key_path = Path(self.tmpdir.name) / f"{name}.key"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1,DNS:localhost",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(str(cert_path), str(key_path))

        async def handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter):
            try:
                head = await cr.readuntil(b"\r\n\r\n")
                lines = head.decode("latin1").split("\r\n")
                req_parts = lines[0].split(" ")
                if len(req_parts) < 2 or req_parts[0] != "CONNECT":
                    cw.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                    await cw.drain()
                    cw.close()
                    return
                if auth is not None:
                    expected = "Basic " + base64.b64encode(
                        f"{auth[0]}:{auth[1]}".encode()
                    ).decode()
                    found = any(
                        l.lower().startswith("proxy-authorization:")
                        and l.split(":", 1)[1].strip() == expected
                        for l in lines[1:]
                    )
                    if not found:
                        cw.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        await cw.drain()
                        cw.close()
                        return
                authority = req_parts[1]
                if authority.startswith("["):
                    host, port_s = authority[1:].split("]:")
                else:
                    host, port_s = authority.rsplit(":", 1)
                port = int(port_s)
                self.log.record(name, f"{host}:{port}")
                rh, rp = self.resolve_virtual(host, port)
                tr, tw = await asyncio.open_connection(rh, rp)
                cw.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await cw.drain()
                await self._relay_tcp(cr, cw, tr, tw)
            except Exception:
                try:
                    cw.close()
                except Exception:
                    pass

        srv = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ssl_ctx)
        self.servers.append(srv)
        return srv.sockets[0].getsockname()[1]

    async def stop(self):
        for s in self.servers:
            s.close()
        for t in self.udp_transports:
            t.close()
        self.tmpdir.cleanup()


def run_rc(args, timeout=30):
    return subprocess.run(
        [str(BIN)] + args,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def build_test_binaries(tmpdir: Path):
    # 1. Static C binary doing TCP HTTP GET + UDP echo
    static_c = tmpdir / "static_client.c"
    static_c.write_text(
        r"""
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *mode = argv[1];
    const char *ip = argv[2];
    int port = atoi(argv[3]);

    if (strcmp(mode, "tcp") == 0) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { perror("socket"); return 3; }
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        inet_pton(AF_INET, ip, &sa.sin_addr);
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            perror("connect");
            return 4;
        }
        const char *req = "GET /static-ok HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
        if (write(fd, req, strlen(req)) < 0) return 5;
        char buf[1024];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) return 6;
        buf[n] = '\0';
        printf("%s", buf);
        close(fd);
        return 0;
    } else if (strcmp(mode, "udp") == 0) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return 3;
        struct timeval tv = {5, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        inet_pton(AF_INET, ip, &sa.sin_addr);
        const char *msg = "hello-static-udp";
        if (sendto(fd, msg, strlen(msg), 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) return 4;
        char buf[256];
        ssize_t n = recvfrom(fd, buf, sizeof(buf) - 1, 0, NULL, NULL);
        if (n <= 0) return 5;
        buf[n] = '\0';
        printf("%s", buf);
        close(fd);
        return 0;
    }
    return 1;
}
"""
    )
    static_bin = tmpdir / "static_client"
    subprocess.run(
        ["gcc", "-O2", "-static", str(static_c), "-o", str(static_bin)],
        check=True,
    )

    # 2. Raw Linux syscall binary (direct SYS_socket + SYS_connect, bypassing libc wrappers)
    raw_c = tmpdir / "raw_syscall.c"
    raw_c.write_text(
        r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *ip = argv[1];
    int port = atoi(argv[2]);
    long fd = syscall(SYS_socket, AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 3;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    if (syscall(SYS_connect, fd, &sa, sizeof(sa)) != 0) return 4;
    const char *req = "GET /raw-syscall-ok HTTP/1.1\r\nHost: raw\r\nConnection: close\r\n\r\n";
    if (syscall(SYS_write, fd, req, strlen(req)) < 0) return 5;
    char buf[1024];
    long n = syscall(SYS_read, fd, buf, sizeof(buf) - 1);
    if (n <= 0) return 6;
    buf[n] = '\0';
    printf("%s", buf);
    syscall(SYS_close, fd);
    return 0;
}
"""
    )
    raw_bin = tmpdir / "raw_syscall"
    subprocess.run(["gcc", "-O2", str(raw_c), "-o", str(raw_bin)], check=True)
    return static_bin, raw_bin


def main():
    assert BIN.is_file(), f"Release binary missing at {BIN}"
    loop = asyncio.new_event_loop()
    infra = MockInfra(loop)

    ready_evt = threading.Event()
    ports = {}

    async def boot():
        await infra.start_http_target()
        await infra.start_udp_echo()
        infra.reserve_dead_port()
        ports["s5_noauth"] = await infra.start_socks5("s5_noauth")
        ports["s5_auth"] = await infra.start_socks5("s5_auth", auth=("alice", "s3cr3t"))
        ports["s5_b"] = await infra.start_socks5("s5_b")
        ports["s5_c"] = await infra.start_socks5("s5_c")
        ports["s4a"] = await infra.start_socks4a("s4a")
        ports["http_auth"] = await infra.start_http_connect("http_auth", auth=("bob", "pass"))
        ports["https_tls"] = await infra.start_http_connect("https_tls", use_tls=True)
        ready_evt.set()

    def run_loop():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(boot())
        loop.run_forever()

    t = threading.Thread(target=run_loop, daemon=True)
    t.start()
    ready_evt.wait(timeout=10)

    tmp_path = Path(infra.tmpdir.name)
    static_bin, raw_bin = build_test_binaries(tmp_path)

    results = []

    def check(name, fn):
        t0 = time.monotonic()
        try:
            detail = fn() or "ok"
            dt = time.monotonic() - t0
            print(f"[PASS] {name} ({dt:.2f}s) — {detail}")
            results.append((name, True, detail))
        except Exception as e:
            dt = time.monotonic() - t0
            print(f"[FAIL] {name} ({dt:.2f}s) — {e}")
            results.append((name, False, str(e)))

    # 1. Dynamic C binary (curl): GET, POST, headers, chunked, 25MB SHA-256 + throughput
    for eng in ("ptrace", "preload"):
        def test_curl_suite(engine=eng):
            p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
            # GET + custom header + POST
            r = run_rc([
                "-e", engine, "-p", p_uri, "--",
                "curl", "-sS", "-X", "POST", "-H", "X-Test-Hdr: rusty42",
                "-d", "payload-body",
                f"http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/echo",
            ])
            assert r.returncode == 0, f"rc={r.returncode} stderr={r.stderr}"
            assert "method=POST;hdr=rusty42;body=payload-body" in r.stdout, r.stdout

            # Chunked encoding
            r2 = run_rc([
                "-e", engine, "-p", p_uri, "--",
                "curl", "-sS", f"http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/chunked",
            ])
            assert r2.returncode == 0 and r2.stdout == "hello-chunked-rustychains", r2.stdout

            # 25 MB integrity + throughput
            out_file = tmp_path / f"big_{engine}.bin"
            t0 = time.monotonic()
            r3 = run_rc([
                "-e", engine, "-p", p_uri, "--stats", "--",
                "curl", "-sS", "-o", str(out_file),
                f"http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/big",
            ], timeout=60)
            elapsed = max(time.monotonic() - t0, 0.001)
            assert r3.returncode == 0, f"25MB rc={r3.returncode} stderr={r3.stderr}"
            got_sha = hashlib.sha256(out_file.read_bytes()).hexdigest()
            assert got_sha == infra.payload_25mb_sha256, "SHA-256 mismatch!"
            mb_s = 25.0 / elapsed
            return f"POST+chunked+25MB SHA256 OK ({mb_s:.1f} MB/s)"

        check(f"1. Dynamic curl suite ({eng})", test_curl_suite)

    # 2. Static binary (gcc -static) TCP + UDP under ptrace (auto)
    def test_static_bin():
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        r_tcp = run_rc(["-e", "auto", "-p", p_uri, "--", str(static_bin), "tcp", VIRTUAL_TARGET_IP4, str(infra.http_port)])
        assert r_tcp.returncode == 0 and "OK:/static-ok" in r_tcp.stdout, f"tcp rc={r_tcp.returncode} out={r_tcp.stdout} err={r_tcp.stderr}"
        r_udp = run_rc(["-e", "auto", "-p", p_uri, "--", str(static_bin), "udp", VIRTUAL_UDP_IP4, str(infra.udp_echo_port)])
        assert r_udp.returncode == 0 and r_udp.stdout == "ECHO:hello-static-udp", f"udp rc={r_udp.returncode} out={r_udp.stdout} err={r_udp.stderr}"
        return "static TCP + UDP echo intercepted 100%"

    check("2. Static binary (TCP + UDP)", test_static_bin)

    # 3. Raw syscall / no-libc binary
    def test_raw_syscall():
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        r = run_rc(["-e", "auto", "-p", p_uri, "--", str(raw_bin), VIRTUAL_TARGET_IP4, str(infra.http_port)])
        assert r.returncode == 0 and "OK:/raw-syscall-ok" in r.stdout, f"rc={r.returncode} out={r.stdout} err={r.stderr}"
        return "raw SYS_socket+SYS_connect trapped 100%"

    check("3. Raw syscall binary", test_raw_syscall)

    # 4. Multi-hop mixed-protocol chaining (2-hop & 3-hop) verifying exact hop order
    def test_multihop():
        infra.log.clear()
        r2 = run_rc([
            "-e", "auto", "-m", "strict",
            "-p", f"socks5://alice:s3cr3t@127.0.0.1:{ports['s5_auth']}",
            "-p", f"http://bob:pass@127.0.0.1:{ports['http_auth']}",
            "--", "curl", "-sS", f"http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/hop2",
        ])
        assert r2.returncode == 0 and r2.stdout == "OK:/hop2", f"2-hop fail: {r2.stdout} {r2.stderr}"
        assert infra.log.names() == ["s5_auth", "http_auth"], f"wrong 2-hop order: {infra.log.entries}"

        infra.log.clear()
        r3 = run_rc([
            "-e", "auto", "-m", "strict", "-k",
            "-p", f"socks5://127.0.0.1:{ports['s5_noauth']}",
            "-p", f"https://127.0.0.1:{ports['https_tls']}?insecure=1",
            "-p", f"socks4a://127.0.0.1:{ports['s4a']}",
            "--", "curl", "-sS", f"http://{SYNTHETIC_DOMAIN}:{infra.http_port}/hop3",
        ])
        assert r3.returncode == 0 and r3.stdout == "OK:/hop3", f"3-hop fail: {r3.stdout} {r3.stderr}"
        assert infra.log.names() == ["s5_noauth", "https_tls", "s4a"], f"wrong 3-hop order: {infra.log.entries}"
        return "2-hop (s5_auth->http_auth) & 3-hop (s5->https_tls->s4a) exact order verified"

    check("4. Multi-hop mixed-protocol chaining", test_multihop)

    # 5. Chain modes & self-healing (strict, dynamic, round_robin, random, failover)
    def test_chain_modes():
        dead = f"socks5://127.0.0.1:{infra.dead_port}"
        alive1 = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        alive2 = f"socks5://127.0.0.1:{ports['s5_b']}"
        alive3 = f"socks5://127.0.0.1:{ports['s5_c']}"

        # strict with dead hop MUST fail
        r_strict = run_rc([
            "-e", "auto", "-m", "strict", "--connect-timeout", "1000",
            "-p", dead, "-p", alive1,
            "--", "curl", "-sS", "--max-time", "5", f"http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/strict",
        ])
        assert r_strict.returncode != 0, "strict mode should have failed with dead hop"

        # dynamic with dead #1, alive #2, dead #3 MUST succeed via #2
        infra.log.clear()
        r_dyn = run_rc([
            "-e", "auto", "-m", "dynamic", "--connect-timeout", "1000",
            "-p", dead, "-p", alive1, "-p", dead,
            "--", "curl", "-sS", f"http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/dyn",
        ])
        assert r_dyn.returncode == 0 and r_dyn.stdout == "OK:/dyn", f"dynamic fail: {r_dyn.stdout} {r_dyn.stderr}"
        assert "s5_noauth" in infra.log.names()

        # round_robin across 3 proxies (2 alive + 1 dead) inside 1 process making 6 requests
        infra.log.clear()
        r_rr = run_rc([
            "-e", "auto", "-m", "round-robin", "--chain-len", "1", "--connect-timeout", "1000",
            "-p", alive1, "-p", dead, "-p", alive2,
            "--", "bash", "-c",
            f"for i in 1 2 3 4 5 6; do curl -sS http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/rr$i; echo; done",
        ])
        assert r_rr.returncode == 0 and "OK:/rr6" in r_rr.stdout, r_rr.stderr
        names = set(infra.log.names())
        assert "s5_noauth" in names and "s5_b" in names, f"rr did not distribute: {infra.log.names()}"

        # failover: dead #1 -> alive #2
        infra.log.clear()
        r_fo = run_rc([
            "-e", "auto", "-m", "failover", "--connect-timeout", "1000",
            "-p", dead, "-p", alive3,
            "--", "curl", "-sS", f"http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/fo",
        ])
        assert r_fo.returncode == 0 and r_fo.stdout == "OK:/fo", r_fo.stderr
        assert infra.log.names() == ["s5_c"]
        return "strict(fail) + dynamic + round-robin + failover all verified"

    check("5. Chain modes & self-healing", test_chain_modes)

    # 6. Zero DNS Leak & Fake-IP verification (curl + python3 on non-existent synthetic domain)
    def test_zero_dns_leak():
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        for eng in ("ptrace", "preload"):
            infra.log.clear()
            r = run_rc([
                "-e", eng, "-p", p_uri, "--",
                "curl", "-sS", f"http://{SYNTHETIC_DOMAIN}:{infra.http_port}/dns-zero-leak",
            ])
            assert r.returncode == 0 and r.stdout == "OK:/dns-zero-leak", f"{eng} curl DNS fail: {r.stdout} {r.stderr}"
            assert any(SYNTHETIC_DOMAIN in e[2] for e in infra.log.entries), f"{eng} did not forward domain name! log={infra.log.entries}"

        # Also python3 urllib/socket on synthetic domain
        r_py = run_rc([
            "-e", "auto", "-p", p_uri, "--",
            "python3", "-c",
            f"import urllib.request; print(urllib.request.urlopen('http://{SYNTHETIC_DOMAIN}:{infra.http_port}/py-dns').read().decode())",
        ])
        assert r_py.returncode == 0 and "OK:/py-dns" in r_py.stdout, f"python3 DNS fail: {r_py.stdout} {r_py.stderr}"
        return "synthetic .internal domain resolved & forwarded by domain name (ptrace + preload + python3)"

    check("6. Zero DNS leak & Fake-IP", test_zero_dns_leak)

    # 7. UDP proxying via SOCKS5 UDP ASSOCIATE (python3 socket)
    def test_udp_proxy():
        infra.log.clear()
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        r = run_rc([
            "-e", "auto", "-p", p_uri, "--",
            "python3", "-c",
            f"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5); "
            f"s.sendto(b'ping-udp',('{VIRTUAL_UDP_IP4}',{infra.udp_echo_port})); print(s.recvfrom(1024)[0].decode())",
        ])
        assert r.returncode == 0 and r.stdout.strip() == "ECHO:ping-udp", f"udp fail: {r.stdout} {r.stderr}"
        assert any(e[1] == "s5_noauth:udp" for e in infra.log.entries), infra.log.entries
        return "SOCKS5 UDP ASSOCIATE round-trip verified"

    check("7. UDP proxying (SOCKS5 UDP ASSOCIATE)", test_udp_proxy)

    # 8. IPv6 egress test
    def test_ipv6_egress():
        infra.log.clear()
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        r = run_rc([
            "-e", "auto", "-p", p_uri, "--",
            "curl", "-sS", "-6", "-g", f"http://[{VIRTUAL_TARGET_IP6}]:{infra.http_port}/v6-ok",
        ])
        assert r.returncode == 0 and r.stdout == "OK:/v6-ok", f"v6 fail: {r.stdout} {r.stderr}"
        assert any(VIRTUAL_TARGET_IP6 in e[2] for e in infra.log.entries), infra.log.entries
        return "IPv6 destination routed cleanly through SOCKS5 ATYP=0x04"

    check("8. IPv6 egress", test_ipv6_egress)

    # 9. Process tree, 50 concurrent connections stress test, exit codes, SIGINT orphan check
    def test_concurrency_and_signals():
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        # 50 concurrent curl connections in a forked shell tree
        r_stress = run_rc([
            "-e", "auto", "-p", p_uri, "--",
            "bash", "-c",
            f"pids=(); for i in $(seq 1 50); do "
            f"curl -sS http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/c$i > /dev/null & pids+=($!); "
            f"done; fail=0; for p in \"${{pids[@]}}\"; do wait \"$p\" || fail=$((fail+1)); done; echo FAIL=$fail",
        ], timeout=60)
        assert r_stress.returncode == 0 and "FAIL=0" in r_stress.stdout, f"stress fail: {r_stress.stdout} {r_stress.stderr}"

        # Exact exit codes
        r_false = run_rc(["-e", "auto", "-p", p_uri, "--", "false"])
        assert r_false.returncode == 1, f"expected 1, got {r_false.returncode}"
        r_42 = run_rc(["-e", "auto", "-p", p_uri, "--", "bash", "-c", "exit 42"])
        assert r_42.returncode == 42, f"expected 42, got {r_42.returncode}"

        # SIGINT clean termination with zero orphan children
        marker = f"rc_sigint_marker_{os.getpid()}"
        proc = subprocess.Popen(
            [str(BIN), "-e", "auto", "-p", p_uri, "--", "bash", "-c", f"exec -a {marker} sleep 30"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        time.sleep(0.4)
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=5)
        time.sleep(0.2)
        ps_check = subprocess.run(["pgrep", "-f", marker], capture_output=True, text=True)
        assert ps_check.returncode != 0, f"orphan process survived SIGINT: {ps_check.stdout}"
        return "50/50 concurrent OK, exit codes 1 & 42 exact, SIGINT zero orphans"

    check("9. Process tree, 50-conn stress, exit codes & SIGINT", test_concurrency_and_signals)

    # 10. Legacy proxychains.conf compatibility & --bypass CIDR
    def test_legacy_conf_and_bypass():
        conf_file = tmp_path / "proxychains.conf"
        conf_file.write_text(
            f"""
# Legacy proxychains.conf
dynamic_chain
quiet_mode
proxy_dns
tcp_read_time_out 15000
tcp_connect_time_out 5000
localnet 127.0.0.0/255.0.0.0

[ProxyList]
socks5 127.0.0.1 {infra.dead_port}
socks5 127.0.0.1 {ports['s5_auth']} alice s3cr3t
"""
        )
        infra.log.clear()
        r = run_rc([
            "-f", str(conf_file), "--",
            "curl", "-sS", f"http://{SYNTHETIC_DOMAIN}:{infra.http_port}/legacy-conf",
        ])
        assert r.returncode == 0 and r.stdout == "OK:/legacy-conf", f"legacy conf fail: {r.stdout} {r.stderr}"
        assert "s5_auth" in infra.log.names()

        # Verify --bypass skips proxy for matched CIDR (198.51.100.10 bypassed -> direct connect fails on unreachable IP, NOT hitting proxy log!)
        infra.log.clear()
        r_byp = run_rc([
            "-p", f"socks5://127.0.0.1:{ports['s5_noauth']}",
            "--bypass", "198.51.100.0/24",
            "--", "curl", "-sS", "--max-time", "2", f"http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/byp",
        ])
        assert len(infra.log.entries) == 0, f"--bypass leaked into proxy! log={infra.log.entries}"
        return "legacy proxychains.conf + --bypass CIDR verified"

    check("10. Legacy proxychains.conf & --bypass", test_legacy_conf_and_bypass)

    # 11. Real Internet End-to-End Smoke Test (opt-in via RUSTYCHAINS_E2E_ONLINE=1)
    def test_real_internet():
        if os.environ.get("RUSTYCHAINS_E2E_ONLINE") != "1":
            return "SKIPPED (set RUSTYCHAINS_E2E_ONLINE=1 to enable live internet smoke test)"
        infra.log.clear()
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        r_curl = run_rc([
            "-e", "auto", "-p", p_uri, "--",
            "curl", "-sS", "--max-time", "15", "https://example.com",
        ], timeout=25)
        assert r_curl.returncode == 0 and "Example Domain" in r_curl.stdout, f"example.com fail: rc={r_curl.returncode} err={r_curl.stderr}"
        assert any("example.com:443" in e[2] for e in infra.log.entries), infra.log.entries

        r_git = run_rc([
            "-e", "auto", "-p", p_uri, "--",
            "git", "ls-remote", "https://github.com/octocat/Hello-World.git", "HEAD",
        ], timeout=25)
        assert r_git.returncode == 0 and "HEAD" in r_git.stdout, f"git ls-remote fail: rc={r_git.returncode} err={r_git.stderr}"
        return "https://example.com + git ls-remote over local SOCKS5 OK"

    check("11. Real Internet Smoke Test (HTTPS + git)", test_real_internet)

    # 12. Direct CLI pass-through (no `--` needed) + default local LAN bypass (excluding DNS)
    def test_ux_passthrough_and_default_local_bypass():
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        # Pass arbitrary flags to target command WITHOUT `--`
        r_args = run_rc([
            "-p", p_uri,
            "python3", "-c", "import sys; print('|'.join(sys.argv[1:]))",
            "--dangerously-skip-permissions", "-v", "-p", "foo", "--unknown-flag=1",
        ])
        assert r_args.returncode == 0, f"passthrough rc={r_args.returncode} err={r_args.stderr}"
        assert r_args.stdout.strip() == "--dangerously-skip-permissions|-v|-p|foo|--unknown-flag=1", r_args.stdout

        # Default local LAN IP (192.168.250.99) MUST bypass proxy automatically without passing --bypass
        infra.log.clear()
        run_rc([
            "-p", p_uri,
            "curl", "-sS", "--max-time", "1", "http://192.168.250.99:80/",
        ])
        assert len(infra.log.entries) == 0, f"default local LAN IP hit proxy! log={infra.log.entries}"

        # DNS on synthetic domain MUST still be intercepted even with default local bypass active
        infra.log.clear()
        r_dns = run_rc([
            "-p", p_uri,
            "curl", "-sS", f"http://{SYNTHETIC_DOMAIN}:{infra.http_port}/local-bypass-dns-ok",
        ])
        assert r_dns.returncode == 0 and r_dns.stdout == "OK:/local-bypass-dns-ok", r_dns.stderr
        assert any(SYNTHETIC_DOMAIN in e[2] for e in infra.log.entries), infra.log.entries
        return "no-`--` flag passthrough + default LAN bypass (DNS still proxied) verified"

    check("12. Direct CLI passthrough & default LAN bypass", test_ux_passthrough_and_default_local_bypass)

    # 13. Multi-threaded single-process stress test (20 parallel threads doing TCP + UDP under ptrace)
    def test_multithreaded_ptrace():
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        script = f"""
import concurrent.futures, socket, urllib.request
def work(i):
    res = urllib.request.urlopen("http://{SYNTHETIC_DOMAIN}:{infra.http_port}/mt" + str(i), timeout=10).read().decode()
    assert res == "OK:/mt" + str(i), res
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(5)
    msg = f"t{{i}}".encode()
    u.sendto(msg, ("{VIRTUAL_UDP_IP4}", {infra.udp_echo_port}))
    got, _ = u.recvfrom(1024)
    assert got == b"ECHO:" + msg, got
    u.close()
    return i
with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
    out = list(ex.map(work, range(20)))
print("MT_OK:", len(out))
"""
        r = run_rc(["-e", "ptrace", "-p", p_uri, "python3", "-c", script], timeout=30)
        assert r.returncode == 0 and "MT_OK: 20" in r.stdout, f"mt fail: rc={r.returncode} out={r.stdout} err={r.stderr}"
        return "20 parallel threads (TCP + Fake-IP DNS + UDP ASSOCIATE) in 1 process OK"

    check("13. Multi-threaded single-process TCP+UDP (ptrace)", test_multithreaded_ptrace)

    # 14. Regression: legacy config `chain_len = 1` (with `=`)
    def test_chain_len_equals_syntax():
        conf_file = tmp_path / "chain_len_eq.conf"
        conf_file.write_text(
            f"""
round_robin_chain
chain_len = 1
proxy_dns

[ProxyList]
socks5 127.0.0.1 {ports['s5_noauth']}
socks5 127.0.0.1 {ports['s5_b']}
"""
        )
        infra.log.clear()
        r = run_rc([
            "-f", str(conf_file), "--",
            "curl", "-sS", f"http://{VIRTUAL_TARGET_IP4}:{infra.http_port}/chain-len-eq",
        ])
        assert r.returncode == 0 and r.stdout == "OK:/chain-len-eq", (
            f"chain_len = 1 fail: rc={r.returncode} out={r.stdout} err={r.stderr}"
        )
        assert len(infra.log.entries) == 1, (
            f"expected exactly 1 hop for chain_len = 1, got {infra.log.entries}"
        )
        return f"legacy `chain_len = 1` parsed & routed via 1 hop ({infra.log.names()[0]})"

    check("14. Regression: `chain_len = 1` (with `=`)", test_chain_len_equals_syntax)

    # 15. Regression: `--check-config` validation
    def test_check_config():
        valid_conf = tmp_path / "check_valid.conf"
        valid_conf.write_text(
            f"""
dynamic_chain
chain_len = 1
proxy_dns

[ProxyList]
socks5 127.0.0.1 {ports['s5_noauth']}
"""
        )
        r_ok = run_rc(["-f", str(valid_conf), "--check-config"])
        assert r_ok.returncode == 0, (
            f"--check-config valid failed: rc={r_ok.returncode} out={r_ok.stdout} err={r_ok.stderr}"
        )

        bad_conf = tmp_path / "check_invalid.conf"
        bad_conf.write_text(
            """
dynamic_chain
chain_len = not_a_number

[ProxyList]
socks5 127.0.0.1 1080
"""
        )
        r_bad = run_rc(["-f", str(bad_conf), "--check-config"])
        assert r_bad.returncode != 0, (
            f"--check-config invalid unexpectedly succeeded: out={r_bad.stdout} err={r_bad.stderr}"
        )
        return "--check-config accepts valid config (rc=0) and rejects invalid config (rc!=0)"

    check("15. Regression: `--check-config`", test_check_config)

    # 16. Regression: `--doctor --json`
    def test_doctor_json():
        r = run_rc(["--doctor", "--json"])
        assert r.returncode == 0, (
            f"--doctor --json failed: rc={r.returncode} out={r.stdout} err={r.stderr}"
        )
        try:
            data = json.loads(r.stdout)
        except json.JSONDecodeError as e:
            raise AssertionError(f"--doctor --json invalid JSON: {e}\nstdout={r.stdout}") from e
        assert isinstance(data, dict) and len(data) > 0, f"unexpected JSON payload: {data!r}"
        return f"--doctor --json valid JSON object ({len(data)} keys)"

    check("16. Regression: `--doctor --json`", test_doctor_json)

    # 17. Explicit `-e netns` E2E test (asserts netns works when available or in CI)
    def test_explicit_netns():
        doc = json.loads(run_rc(["--doctor", "--json"]).stdout)
        netns_ok = bool(doc.get("engines", {}).get("netns", {}).get("available", False))
        if not netns_ok:
            if os.environ.get("CI") == "true":
                raise AssertionError(f"CI=true requires netns to be available, got doctor={doc}")
            return "SKIPPED (netns unavailable on this host)"
        infra.log.clear()
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        r = run_rc([
            "-e", "netns", "-p", p_uri,
            "curl", "-sS", "--max-time", "8", f"http://{SYNTHETIC_DOMAIN}/netns-ok",
        ])
        assert r.returncode == 0 and "OK:/netns-ok" in r.stdout, f"netns fail: rc={r.returncode} out={r.stdout} err={r.stderr}"
        assert any(SYNTHETIC_DOMAIN in e[2] for e in infra.log.entries), infra.log.entries
        return "explicit -e netns HTTP + Fake-IP DNS OK"

    check("17. Explicit Engine 1 (`-e netns`) HTTP + Fake-IP DNS", test_explicit_netns)

    # 18. `--check-config --probe --json` live hop reachability check
    def test_check_config_probe():
        p_uri = f"socks5://127.0.0.1:{ports['s5_noauth']}"
        r = run_rc(["-p", p_uri, "--check-config", "--probe", "--json"])
        assert r.returncode == 0, f"--probe failed: rc={r.returncode} out={r.stdout} err={r.stderr}"
        data = json.loads(r.stdout)
        probes = data.get("probes", [])
        assert len(probes) == 1 and probes[0].get("ok") is True, f"unexpected probes: {data}"
        return f"--check-config --probe OK (latency={probes[0].get('latency_ms')}ms)"

    check("18. `--check-config --probe --json`", test_check_config_probe)

    # Shutdown mock infra
    fut = asyncio.run_coroutine_threadsafe(infra.stop(), loop)
    fut.result(timeout=5)
    loop.call_soon_threadsafe(loop.stop)

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n=== E2E SUMMARY: {passed}/{total} PASSED ===")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
