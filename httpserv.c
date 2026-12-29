/*
 * httpserv.c - Event-Driven HTTP/1.1 Server in Pure POSIX C (Zero Frameworks)
 * Supports: poll() concurrency, split TCP reads (\r\n\r\n buffering),
 *           HTTP/1.1 Keep-Alive, Content-Length framing, static files & path-traversal guard.
 *
 * Compile:
 *   gcc -O2 -Wall -Wextra -Werror httpserv.c -o httpserv
 * Run:
 *   ./httpserv [port] [www_dir]
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_CLIENTS 256
#define REQ_BUF_CAP 8192
#define RESP_BUF_CAP 16384

typedef struct {
    int fd;
    char rbuf[REQ_BUF_CAP];
    size_t rlen;
} Client;

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int sig) { (void)sig; g_stop = 1; }

static void set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int send_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd p = { .fd = fd, .events = POLLOUT };
            if (poll(&p, 1, 2000) <= 0) return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

static int send_response(int fd, int status, const char *reason, const char *ctype,
                         const char *body, size_t body_len, int keep_alive) {
    char out[512 + RESP_BUF_CAP];
    int hlen = snprintf(
        out, 512,
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: %s\r\n"
        "Server: httpserv.c/1.1\r\n"
        "\r\n",
        status, reason, ctype, body_len,
        keep_alive ? "keep-alive" : "close");
    if (hlen < 0 || hlen >= 512 || body_len > RESP_BUF_CAP) return -1;
    if (body && body_len > 0) memcpy(out + hlen, body, body_len);
    return send_all(fd, out, (size_t)hlen + body_len);
}

static const char *guess_mime(const char *path) {
    const char *dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    if (strcmp(dot, ".html") == 0) return "text/html; charset=utf-8";
    if (strcmp(dot, ".css") == 0)  return "text/css; charset=utf-8";
    if (strcmp(dot, ".js") == 0)   return "application/javascript";
    if (strcmp(dot, ".json") == 0) return "application/json";
    if (strcmp(dot, ".txt") == 0)  return "text/plain; charset=utf-8";
    return "application/octet-stream";
}

/* Parse one complete HTTP/1.1 request ending at \r\n\r\n. Returns 1=keep-alive, 0=close, -1=error. */
static int handle_request(int fd, const char *req, size_t req_len, const char *www_dir) {
    char method[16] = {0}, path[256] = {0}, version[16] = {0};
    if (sscanf(req, "%15s %255s %15s", method, path, version) != 3) {
        const char *msg = "400 Bad Request\n";
        send_response(fd, 400, "Bad Request", "text/plain", msg, strlen(msg), 0);
        return 0;
    }

    /* HTTP/1.1 defaults to keep-alive unless client sends "Connection: close" */
    int keep_alive = (strcmp(version, "HTTP/1.1") == 0);
    const char *p = req;
    const char *end = req + req_len;
    while (p < end) {
        const char *eol = strstr(p, "\r\n");
        if (!eol || eol >= end) break;
        if (strncasecmp(p, "Connection:", 11) == 0) {
            const char *val = p + 11;
            while (val < eol && (*val == ' ' || *val == '\t')) val++;
            if (strncasecmp(val, "close", 5) == 0) keep_alive = 0;
            else if (strncasecmp(val, "keep-alive", 10) == 0) keep_alive = 1;
        }
        p = eol + 2;
    }

    if (strcmp(method, "GET") != 0) {
        const char *msg = "405 Method Not Allowed\n";
        send_response(fd, 405, "Method Not Allowed", "text/plain", msg, strlen(msg), keep_alive);
        return keep_alive;
    }

    if (strcmp(path, "/") == 0) {
        const char *html = "<!doctype html><html><body><h1>httpserv.c</h1><p>Zero-framework HTTP/1.1 in pure C.</p></body></html>";
        if (send_response(fd, 200, "OK", "text/html; charset=utf-8", html, strlen(html), keep_alive) < 0) return -1;
        return keep_alive;
    }
    if (strcmp(path, "/hello") == 0) {
        const char *msg = "Hello, World!";
        if (send_response(fd, 200, "OK", "text/plain", msg, strlen(msg), keep_alive) < 0) return -1;
        return keep_alive;
    }
    if (strcmp(path, "/json") == 0) {
        const char *js = "{\"server\":\"httpserv.c\",\"http\":\"1.1\",\"frameworks\":0}";
        if (send_response(fd, 200, "OK", "application/json", js, strlen(js), keep_alive) < 0) return -1;
        return keep_alive;
    }
    if (strncmp(path, "/files/", 7) == 0) {
        const char *rel = path + 7;
        /* Security guard: block path traversal (.. or leading /) */
        if (rel[0] == '\0' || rel[0] == '/' || strstr(rel, "..") != NULL) {
            const char *msg = "403 Forbidden (path traversal blocked)\n";
            send_response(fd, 403, "Forbidden", "text/plain", msg, strlen(msg), keep_alive);
            return keep_alive;
        }
        char full[512];
        int n = snprintf(full, sizeof(full), "%s/%s", www_dir, rel);
        if (n < 0 || (size_t)n >= sizeof(full)) {
            const char *msg = "404 Not Found\n";
            send_response(fd, 404, "Not Found", "text/plain", msg, strlen(msg), keep_alive);
            return keep_alive;
        }
        int ffd = open(full, O_RDONLY);
        if (ffd < 0) {
            const char *msg = "404 Not Found\n";
            send_response(fd, 404, "Not Found", "text/plain", msg, strlen(msg), keep_alive);
            return keep_alive;
        }
        struct stat st;
        if (fstat(ffd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size > RESP_BUF_CAP) {
            close(ffd);
            const char *msg = "403 Forbidden\n";
            send_response(fd, 403, "Forbidden", "text/plain", msg, strlen(msg), keep_alive);
            return keep_alive;
        }
        char fbuf[RESP_BUF_CAP];
        ssize_t got = read(ffd, fbuf, (size_t)st.st_size);
        close(ffd);
        if (got < 0) return -1;
        if (send_response(fd, 200, "OK", guess_mime(rel), fbuf, (size_t)got, keep_alive) < 0) return -1;
        return keep_alive;
    }

    const char *msg = "404 Not Found\n";
    if (send_response(fd, 404, "Not Found", "text/plain", msg, strlen(msg), keep_alive) < 0) return -1;
    return keep_alive;
}

int main(int argc, char **argv) {
    int port = argc >= 2 ? atoi(argv[1]) : 8080;
    const char *www_dir = argc >= 3 ? argv[2] : "www";

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }

    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    set_nonblock(lfd);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); close(lfd); return 1; }
    if (listen(lfd, 128) < 0) { perror("listen"); close(lfd); return 1; }

    Client clients[MAX_CLIENTS];
    for (int i = 0; i < MAX_CLIENTS; i++) clients[i].fd = -1;

    struct pollfd pfds[MAX_CLIENTS + 1];
    printf("httpserv.c listening on http://127.0.0.1:%d (www=%s)\n", port, www_dir);
    fflush(stdout);

    while (!g_stop) {
        int nfds = 0;
        pfds[nfds].fd = lfd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        int map[MAX_CLIENTS + 1];
        map[0] = -1;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (clients[i].fd >= 0) {
                map[nfds] = i;
                pfds[nfds].fd = clients[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        int ready = poll(pfds, (nfds_t)nfds, 200);
        if (ready < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        if (ready == 0) continue;

        /* Accept all pending incoming connections */
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                int cfd = accept(lfd, NULL, NULL);
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    break;
                }
                set_nonblock(cfd);
                int nodelay = 1;
                setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
                int placed = 0;
                for (int i = 0; i < MAX_CLIENTS; i++) {
                    if (clients[i].fd < 0) {
                        clients[i].fd = cfd;
                        clients[i].rlen = 0;
                        placed = 1;
                        break;
                    }
                }
                if (!placed) close(cfd);
            }
        }

        /* Handle readable client sockets */
        for (int k = 1; k < nfds; k++) {
            if (!(pfds[k].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            Client *cl = &clients[map[k]];
            ssize_t n = recv(cl->fd, cl->rbuf + cl->rlen, REQ_BUF_CAP - 1 - cl->rlen, 0);
            if (n <= 0) {
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                close(cl->fd);
                cl->fd = -1;
                continue;
            }
            cl->rlen += (size_t)n;
            cl->rbuf[cl->rlen] = '\0';

            /* Process all complete pipelined/keep-alive requests ending in \r\n\r\n */
            while (cl->fd >= 0) {
                char *sep = strstr(cl->rbuf, "\r\n\r\n");
                if (!sep) break;
                size_t req_bytes = (size_t)(sep - cl->rbuf) + 4;
                int keep = handle_request(cl->fd, cl->rbuf, req_bytes, www_dir);
                size_t rem = cl->rlen - req_bytes;
                if (rem > 0) memmove(cl->rbuf, cl->rbuf + req_bytes, rem);
                cl->rlen = rem;
                cl->rbuf[cl->rlen] = '\0';
                if (keep <= 0) {
                    close(cl->fd);
                    cl->fd = -1;
                    break;
                }
            }
            if (cl->fd >= 0 && cl->rlen >= REQ_BUF_CAP - 1) {
                close(cl->fd);
                cl->fd = -1;
            }
        }
    }

    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i].fd >= 0) close(clients[i].fd);
    }
    close(lfd);
    return 0;
}
