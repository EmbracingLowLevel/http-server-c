#!/usr/bin/env python3
"""
Automated Linux 6.18 test + real laptop benchmark suite for httpserv.c.
Tests: 0 GCC warnings, GET /hello, /json, split TCP packets, HTTP/1.1 Keep-Alive,
       static file serving, path-traversal 403 block, 404/405, plus Close vs Keep-Alive benchmark!
"""
import concurrent.futures
import json
import pathlib
import socket
import subprocess
import time

HERE = pathlib.Path(__file__).resolve().parent
BIN = HERE / "httpserv"
WWW = HERE / "www"
PORT = 18080


def recv_http(sock: socket.socket) -> tuple[str, bytes]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    hdr_raw, rest = buf.split(b"\r\n\r\n", 1)
    hdr = hdr_raw.decode("utf-8", errors="replace")
    clen = 0
    for line in hdr.split("\r\n"):
        if line.lower().startswith("content-length:"):
            clen = int(line.split(":", 1)[1].strip())
    while len(rest) < clen:
        chunk = sock.recv(4096)
        if not chunk:
            break
        rest += chunk
    return hdr, rest[:clen]


def main():
    WWW.mkdir(exist_ok=True)
    (WWW / "note.txt").write_text("Served directly from disk by httpserv.c!\n", encoding="utf-8")

    print("=== 1. Compiling httpserv.c (-O2 -Wall -Wextra -Werror) ===")
    c = subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", str(HERE / "httpserv.c"), "-o", str(BIN)],
                       capture_output=True, text=True)
    assert c.returncode == 0, f"Compile failed:\n{c.stderr}"
    print("[PASS] Compiled with 0 warnings, 0 errors")

    srv = subprocess.Popen([str(BIN), str(PORT), str(WWW)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.25)
    try:
        # Test 2: Basic GET /hello & /json
        with socket.create_connection(("127.0.0.1", PORT), timeout=2) as s:
            s.sendall(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            h, b = recv_http(s)
            assert "200 OK" in h and b == b"Hello, World!", (h, b)
        with socket.create_connection(("127.0.0.1", PORT), timeout=2) as s:
            s.sendall(b"GET /json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            h, b = recv_http(s)
            assert "200 OK" in h and json.loads(b.decode())["frameworks"] == 0
        print("[PASS] GET /hello (200 OK) & GET /json")

        # Test 3: Split / fragmented TCP packet arrival!
        with socket.create_connection(("127.0.0.1", PORT), timeout=2) as s:
            s.sendall(b"GET /hel")
            time.sleep(0.03)
            s.sendall(b"lo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            h, b = recv_http(s)
            assert "200 OK" in h and b == b"Hello, World!"
        print("[PASS] Split TCP packet buffered cleanly until \\r\\n\\r\\n")

        # Test 4: HTTP/1.1 Keep-Alive (5 requests over ONE single TCP socket!)
        with socket.create_connection(("127.0.0.1", PORT), timeout=2) as s:
            for i in range(5):
                s.sendall(b"GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n")
                h, b = recv_http(s)
                assert "200 OK" in h and "keep-alive" in h.lower() and b == b"Hello, World!"
        print("[PASS] HTTP/1.1 Keep-Alive: 5 requests over 1 single TCP socket")

        # Test 5: Static file + Path-Traversal Security Block (403) + 404 + 405
        with socket.create_connection(("127.0.0.1", PORT), timeout=2) as s:
            s.sendall(b"GET /files/note.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
            h, b = recv_http(s)
            assert "200 OK" in h and b"Served directly" in b
            s.sendall(b"GET /files/../../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n")
            h, b = recv_http(s)
            assert "403 Forbidden" in h
            s.sendall(b"GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n")
            h, b = recv_http(s)
            assert "404 Not Found" in h
            s.sendall(b"POST /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            h, b = recv_http(s)
            assert "405 Method Not Allowed" in h
        print("[PASS] Static file (200), Path-Traversal Guard (403), 404 & 405")

        # Benchmark A: Connection: close (new TCP handshake every request, 2,000 requests, 10 workers)
        def close_worker(n):
            req = b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            for _ in range(n):
                with socket.create_connection(("127.0.0.1", PORT), timeout=3) as s:
                    s.sendall(req)
                    h, _ = recv_http(s)
                    assert "200 OK" in h

        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            list(ex.map(close_worker, [200] * 10))
        close_s = time.perf_counter() - t0
        close_rps = 2000.0 / close_s
        close_ms = (close_s / 2000.0) * 1000.0
        print(f"BENCH A (Connection: close, 2,000 reqs): {close_s*1000:.1f} ms -> {close_rps:,.0f} req/s ({close_ms:.3f} ms/req)")

        # Benchmark B: HTTP/1.1 Keep-Alive (10,000 requests across 20 concurrent poll() clients!)
        def ka_worker(n):
            req = b"GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n"
            with socket.create_connection(("127.0.0.1", PORT), timeout=3) as s:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                for _ in range(n):
                    s.sendall(req)
                    h, _ = recv_http(s)
                    assert "200 OK" in h

        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
            list(ex.map(ka_worker, [500] * 20))
        ka_s = time.perf_counter() - t0
        ka_rps = 10000.0 / ka_s
        ka_us = (ka_s / 10000.0) * 1e6
        speedup = ka_rps / close_rps
        print(f"BENCH B (HTTP/1.1 Keep-Alive, 10,000 reqs, 20 clients): {ka_s*1000:.1f} ms -> {ka_rps:,.0f} req/s ({ka_us:.1f} us/req, {speedup:.1f}x faster!)")

        res = {
            "lines_of_c": len((HERE / "httpserv.c").read_text(encoding="utf-8").splitlines()),
            "bench_close": {"reqs": 2000, "ms": round(close_s * 1000, 1), "rps": round(close_rps, 1), "ms_per_req": round(close_ms, 3)},
            "bench_keepalive": {"reqs": 10000, "clients": 20, "ms": round(ka_s * 1000, 1), "rps": round(ka_rps, 1), "us_per_req": round(ka_us, 1), "speedup": round(speedup, 2)},
        }
        (HERE.parent / "bench_results.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
        print("ALL TESTS & LIVE BENCHMARKS PASSED!")
    finally:
        srv.terminate()
        srv.wait(timeout=3)


if __name__ == "__main__":
    main()
