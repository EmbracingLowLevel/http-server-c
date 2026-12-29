# Build an HTTP/1.1 Server From Scratch in Pure C (Zero Frameworks)

An event-driven **HTTP/1.1 web server in 303 lines of pure POSIX C** (`httpserv.c`) with zero external libraries or frameworks, plus an automated test/benchmark suite and a 10-page illustrated study guide PDF (`http_server_c_guide.pdf`).

## What It Implements

- **Non-blocking `poll()` event loop** handling up to `256` concurrent client connections on one thread (zero threads, zero locks, 0% idle CPU).
- **Per-client split-TCP read buffer (`8 KB`)** that accumulates fragmented reads until `\r\n\r\n` arrives and slides leftover pipelined bytes forward with `memmove()`.
- **HTTP/1.1 `Keep-Alive` + `Content-Length` framing** with `Connection: close` override support.
- **Coalesced single-`send_all()` + `TCP_NODELAY`** eliminating the 40 ms Nagle + Delayed ACK stall (**17.2× faster** than separate header/body writes).
- **Static file serving (`/files/<name>`)** with MIME detection (`guess_mime`) and strict `..` / leading-`/` path-traversal protection (`403 Forbidden`) plus `fstat()` regular-file checks.
- **Clean routes & status codes:** `200 OK` (`/`, `/hello`, `/json`, `/files/<name>`), `400 Bad Request`, `403 Forbidden`, `404 Not Found`, `405 Method Not Allowed`.

## Quick Start (Linux / WSL2 / macOS)

```bash
make
./httpserv 8080 www
```

In another terminal:

```bash
curl -i http://127.0.0.1:8080/hello
curl -i http://127.0.0.1:8080/json
```

Run the full automated 5-suite verification + live head-to-head benchmark:

```bash
make test
```

## Real Linux 6.18 Benchmark Results (`gcc 13.3.0 -O2 -Wall -Wextra -Werror`)

| Mode | Requests | Elapsed | Throughput | Avg Latency |
|---|---:|---:|---:|---:|
| Draft v1 (2 separate `send()` calls, Nagle ON) | 10,000 | 22,074 ms | 453 req/s | 2,207 µs/req |
| `Connection: close` (new TCP socket per request) | 2,000 | 725.8 ms | 2,756 req/s | 363 µs/req |
| **HTTP/1.1 `Keep-Alive` (`poll()`, 20 clients, coalesced + `TCP_NODELAY`)** | **10,000** | **1,281.9 ms** | **7,801 req/s** | **128.2 µs/req** |

## Repository Files

- `httpserv.c` — Complete 303-line HTTP/1.1 server (0 warnings under `-Wall -Wextra -Werror`)
- `test_and_bench.py` — 5 functional tests (routes, 30 ms split TCP read, 5-request keep-alive, static files + `../` 403 block, 404/405) + Close vs. Keep-Alive benchmark
- `Makefile` — One-command build & test
- `http_server_c_guide.pdf` — 10-page illustrated beginner companion study guide
