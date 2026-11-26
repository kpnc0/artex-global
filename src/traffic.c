#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_json.h"
#include "artex_traffic.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void parse_host_port(const char *addr, char *host, size_t hsz, int *port) {
    artex_strlcpy(host, "127.0.0.1", hsz);
    *port = 8788;
    if (!addr || !addr[0]) return;
    const char *colon = strrchr(addr, ':');
    if (colon) {
        size_t hl = (size_t)(colon - addr);
        if (hl > 0) {
            if (hl >= hsz) hl = hsz - 1;
            memcpy(host, addr, hl);
            host[hl] = '\0';
        } else {
            artex_strlcpy(host, "0.0.0.0", hsz);
        }
        *port = atoi(colon + 1);
    } else {
        artex_strlcpy(host, addr, hsz);
    }
}

static int connect_tcp(const char *host, int port) {
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

typedef struct {
    artex_traffic_t *tr;
    int client_fd;
} proxy_conn_arg_t;

static void *handle_proxy_conn(void *arg) {
    proxy_conn_arg_t *pa = (proxy_conn_arg_t *)arg;
    int cfd = pa->client_fd;
    artex_traffic_t *tr = pa->tr;
    free(pa);

    char buf[8192];
    ssize_t n = recv(cfd, buf, sizeof(buf) - 1, 0);
    if (n <= 0) { close(cfd); return NULL; }
    buf[n] = '\0';

    char method[16] = {0}, target[512] = {0}, ver[16] = {0};
    if (sscanf(buf, "%15s %511s %15s", method, target, ver) != 3) {
        close(cfd);
        return NULL;
    }

    if (strcasecmp(method, "CONNECT") == 0) {
        char thost[256] = {0};
        int tport = 443;
        const char *colon = strchr(target, ':');
        if (colon) {
            size_t hl = (size_t)(colon - target);
            if (hl >= sizeof(thost)) hl = sizeof(thost) - 1;
            memcpy(thost, target, hl);
            tport = atoi(colon + 1);
        } else {
            artex_strlcpy(thost, target, sizeof(thost));
        }
        int sfd = connect_tcp(thost, tport);
        if (sfd < 0) {
            const char *err = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
            send(cfd, err, strlen(err), 0);
            close(cfd);
            return NULL;
        }
        const char *ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        send(cfd, ok, strlen(ok), 0);
        artex_traffic_record(tr, thost, "CONNECT", target, 200, buf, (size_t)n, ok, strlen(ok));

        struct pollfd fds[2] = { {cfd, POLLIN, 0}, {sfd, POLLIN, 0} };
        while (tr->running && poll(fds, 2, 10000) > 0) {
            char tbuf[4096];
            if (fds[0].revents & POLLIN) {
                ssize_t r = recv(cfd, tbuf, sizeof(tbuf), 0);
                if (r <= 0) break;
                send(sfd, tbuf, (size_t)r, 0);
            }
            if (fds[1].revents & POLLIN) {
                ssize_t r = recv(sfd, tbuf, sizeof(tbuf), 0);
                if (r <= 0) break;
                send(cfd, tbuf, (size_t)r, 0);
            }
            if ((fds[0].revents | fds[1].revents) & (POLLERR | POLLHUP)) break;
        }
        close(sfd);
        close(cfd);
        return NULL;
    }

    /* Plain HTTP proxy forward */
    char thost[256] = {0};
    int tport = 80;
    const char *p = target;
    if (strncmp(p, "http://", 7) == 0) p += 7;
    const char *slash = strchr(p, '/');
    const char *hend = slash ? slash : (p + strlen(p));
    const char *colon = memchr(p, ':', (size_t)(hend - p));
    if (colon) {
        size_t hl = (size_t)(colon - p);
        if (hl >= sizeof(thost)) hl = sizeof(thost) - 1;
        memcpy(thost, p, hl);
        tport = atoi(colon + 1);
    } else {
        size_t hl = (size_t)(hend - p);
        if (hl >= sizeof(thost)) hl = sizeof(thost) - 1;
        memcpy(thost, p, hl);
    }

    int sfd = connect_tcp(thost, tport);
    if (sfd < 0) {
        const char *err = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
        send(cfd, err, strlen(err), 0);
        close(cfd);
        return NULL;
    }

    send(sfd, buf, (size_t)n, 0);
    artex_strbuf_t resp;
    artex_sb_init(&resp);
    char rbuf[4096];
    ssize_t rr;
    while ((rr = recv(sfd, rbuf, sizeof(rbuf), 0)) > 0) {
        send(cfd, rbuf, (size_t)rr, 0);
        if (resp.len < 65536) artex_sb_append_len(&resp, rbuf, (size_t)rr);
    }
    int status = 0;
    if (resp.len > 0) sscanf(resp.data, "HTTP/%*d.%*d %d", &status);
    artex_traffic_record(tr, thost, method, target, status, buf, (size_t)n, resp.data, resp.len);
    artex_sb_free(&resp);
    close(sfd);
    close(cfd);
    return NULL;
}

static void *traffic_accept_loop(void *arg) {
    artex_traffic_t *tr = (artex_traffic_t *)arg;
    while (tr->running) {
        struct pollfd pfd = { tr->listen_fd, POLLIN, 0 };
        if (poll(&pfd, 1, 250) <= 0) continue;
        int cfd = accept(tr->listen_fd, NULL, NULL);
        if (cfd < 0) continue;
        proxy_conn_arg_t *pa = (proxy_conn_arg_t *)malloc(sizeof(proxy_conn_arg_t));
        if (!pa) { close(cfd); continue; }
        pa->tr = tr;
        pa->client_fd = cfd;
        pthread_t th;
        if (pthread_create(&th, NULL, handle_proxy_conn, pa) == 0) pthread_detach(th);
        else { free(pa); close(cfd); }
    }
    return NULL;
}

int artex_traffic_start(artex_traffic_t *tr, const char *data_dir, const char *listen_addr) {
    if (!tr) return -1;
    memset(tr, 0, sizeof(*tr));
    pthread_mutex_init(&tr->mu, NULL);
    tr->listen_fd = -1;
    tr->cap = ARTEX_MAX_TRAFFIC_EXCHANGES;
    tr->items = (artex_traffic_exchange_t *)calloc(tr->cap, sizeof(artex_traffic_exchange_t));

    snprintf(tr->dir, sizeof(tr->dir), "%s/traffic", (data_dir && data_dir[0]) ? data_dir : "data");
    artex_mkdir_p(tr->dir);
    snprintf(tr->index_path, sizeof(tr->index_path), "%s/index.jsonl", tr->dir);

    if (!listen_addr || !listen_addr[0]) return 0; /* proxy disabled */

    char host[128];
    int port = 0;
    parse_host_port(listen_addr, host, sizeof(host), &port);
    artex_strlcpy(tr->addr, listen_addr, sizeof(tr->addr));

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, host, &sa.sin_addr);

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 64) != 0) {
        close(fd);
        return -1;
    }

    tr->listen_fd = fd;
    tr->running = true;
    pthread_create(&tr->accept_thread, NULL, traffic_accept_loop, tr);
    return 0;
}

void artex_traffic_stop(artex_traffic_t *tr) {
    if (!tr) return;
    tr->running = false;
    if (tr->listen_fd >= 0) {
        close(tr->listen_fd);
        tr->listen_fd = -1;
        pthread_join(tr->accept_thread, NULL);
    }
    pthread_mutex_destroy(&tr->mu);
    free(tr->items);
    tr->items = NULL;
    tr->count = 0;
}

int64_t artex_traffic_record(artex_traffic_t *tr, const char *host, const char *method,
                             const char *url, int status,
                             const char *req_data, size_t req_len,
                             const char *resp_data, size_t resp_len) {
    if (!tr || !tr->items) return 0;
    pthread_mutex_lock(&tr->mu);
    if (tr->count >= tr->cap) {
        size_t keep = tr->cap / 2;
        memmove(tr->items, tr->items + (tr->count - keep), keep * sizeof(artex_traffic_exchange_t));
        tr->count = keep;
    }
    artex_traffic_exchange_t *ex = &tr->items[tr->count++];
    memset(ex, 0, sizeof(*ex));
    ex->id = ++tr->next_id;
    ex->ts = (int64_t)time(NULL);
    artex_strlcpy(ex->host, host ? host : "", sizeof(ex->host));
    artex_strlcpy(ex->method, method ? method : "GET", sizeof(ex->method));
    artex_strlcpy(ex->url, url ? url : "", sizeof(ex->url));
    ex->status = status;
    ex->req_len = req_len;
    ex->resp_len = resp_len;
    if (req_data && req_len > 0) {
        size_t cp = req_len < sizeof(ex->req_preview) - 1 ? req_len : sizeof(ex->req_preview) - 1;
        memcpy(ex->req_preview, req_data, cp);
        ex->req_preview[cp] = '\0';
    }
    if (resp_data && resp_len > 0) {
        size_t cp = resp_len < sizeof(ex->resp_preview) - 1 ? resp_len : sizeof(ex->resp_preview) - 1;
        memcpy(ex->resp_preview, resp_data, cp);
        ex->resp_preview[cp] = '\0';
    }

    if (tr->index_path[0]) {
        artex_json_val_t *rec = artex_json_new_object();
        artex_json_obj_set(rec, "id", artex_json_new_number((double)ex->id));
        artex_json_obj_set(rec, "ts", artex_json_new_number((double)ex->ts));
        artex_json_obj_set(rec, "host", artex_json_new_string(ex->host));
        artex_json_obj_set(rec, "method", artex_json_new_string(ex->method));
        artex_json_obj_set(rec, "url", artex_json_new_string(ex->url));
        artex_json_obj_set(rec, "status", artex_json_new_number((double)ex->status));
        char *line = artex_json_stringify(rec);
        artex_json_free(rec);
        if (line) {
            FILE *f = fopen(tr->index_path, "a");
            if (f) { fputs(line, f); fputc('\n', f); fclose(f); }
            free(line);
        }
    }
    int64_t id = ex->id;
    pthread_mutex_unlock(&tr->mu);
    return id;
}

static const char *ci_strstr(const char *hay, const char *needle) {
    if (!hay || !needle) return NULL;
    if (!needle[0]) return hay;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nl) == 0) return p;
    }
    return NULL;
}

size_t artex_traffic_search(artex_traffic_t *tr, const char *host, const char *q,
                            artex_traffic_exchange_t *out, size_t max_out) {
    if (!tr || !tr->items || !out || max_out == 0) return 0;
    pthread_mutex_lock(&tr->mu);
    size_t n = 0;
    for (size_t i = tr->count; i > 0 && n < max_out; i--) {
        const artex_traffic_exchange_t *ex = &tr->items[i - 1];
        if (host && host[0] && ci_strstr(ex->host, host) == NULL) continue;
        if (q && q[0] &&
            ci_strstr(ex->url, q) == NULL &&
            ci_strstr(ex->req_preview, q) == NULL &&
            ci_strstr(ex->resp_preview, q) == NULL) continue;
        out[n++] = *ex;
    }
    pthread_mutex_unlock(&tr->mu);
    return n;
}

bool artex_traffic_get(artex_traffic_t *tr, int64_t id, artex_traffic_exchange_t *out) {
    if (!tr || !tr->items || !out) return false;
    pthread_mutex_lock(&tr->mu);
    bool found = false;
    for (size_t i = 0; i < tr->count; i++) {
        if (tr->items[i].id == id) {
            *out = tr->items[i];
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&tr->mu);
    return found;
}

size_t artex_traffic_delete_host(artex_traffic_t *tr, const char *host) {
    if (!tr || !tr->items || !host || !host[0]) return 0;
    pthread_mutex_lock(&tr->mu);
    size_t w = 0, removed = 0;
    for (size_t i = 0; i < tr->count; i++) {
        if (strcasecmp(tr->items[i].host, host) == 0) {
            removed++;
        } else {
            tr->items[w++] = tr->items[i];
        }
    }
    tr->count = w;
    pthread_mutex_unlock(&tr->mu);
    return removed;
}
