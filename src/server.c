#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_json.h"
#include "artex_server.h"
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

static void parse_bind_addr(const char *addr, char *host, size_t hsz, int *port) {
    artex_strlcpy(host, "127.0.0.1", hsz);
    *port = 8787;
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

static int load_or_create_jwt_key(const char *data_dir, uint8_t *out, size_t max_len, size_t *out_len) {
    char path[560];
    snprintf(path, sizeof(path), "%s/jwt.key", (data_dir && data_dir[0]) ? data_dir : "data");
    FILE *f = fopen(path, "rb");
    if (f) {
        size_t rd = fread(out, 1, max_len, f);
        fclose(f);
        if (rd >= 32) {
            *out_len = rd;
            return 0;
        }
    }
    char tok[33];
    if (artex_random_token(tok, 32) != 0) return -1;
    memcpy(out, tok, 32);
    *out_len = 32;
    f = fopen(path, "wb");
    if (f) {
        fwrite(out, 1, 32, f);
        fclose(f);
    }
    return 0;
}

static void get_signing_key(artex_server_t *srv, uint8_t out[ARTEX_SHA256_LEN]) {
    char ph[256] = {0};
    artex_db_get_setting(srv->db, "auth.password_hash", ph, sizeof(ph));
    artex_derive_signing_key(srv->jwt_key, srv->jwt_key_len, ph, out);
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

static bool is_authenticated(artex_server_t *srv, const char *req_hdrs) {
    char ph[256] = {0};
    if (!artex_db_get_setting(srv->db, "auth.password_hash", ph, sizeof(ph)) || !ph[0]) {
        return false;
    }
    const char *auth = ci_strstr(req_hdrs, "Authorization: Bearer ");
    if (!auth) return false;
    auth += 22;
    char tok[1024];
    size_t i = 0;
    while (auth[i] && auth[i] != '\r' && auth[i] != '\n' && i + 1 < sizeof(tok)) {
        tok[i] = auth[i];
        i++;
    }
    tok[i] = '\0';
    uint8_t key[ARTEX_SHA256_LEN];
    get_signing_key(srv, key);
    return artex_jwt_verify_hs256(tok, key, sizeof(key), NULL, 0);
}

static void send_http_resp(int fd, int status, const char *status_text,
                           const char *ctype, const char *body, size_t blen) {
    if (!body) { body = ""; blen = 0; }
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n"
                        "Access-Control-Allow-Origin: *\r\n\r\n",
                        status, status_text, ctype, blen);
    send(fd, hdr, (size_t)hlen, MSG_NOSIGNAL);
    if (blen > 0) send(fd, body, blen, MSG_NOSIGNAL);
}

static void send_json(int fd, int status, const char *status_text, const char *json) {
    send_http_resp(fd, status, status_text, "application/json", json, json ? strlen(json) : 0);
}

static void send_err(int fd, int status, const char *msg) {
    artex_json_val_t *o = artex_json_new_object();
    artex_json_obj_set(o, "error", artex_json_new_string(msg ? msg : "error"));
    char *s = artex_json_stringify(o);
    artex_json_free(o);
    send_json(fd, status, status == 401 ? "Unauthorized" : (status == 404 ? "Not Found" : "Bad Request"), s);
    free(s);
}

static int64_t parse_path_id(const char *path, const char *prefix) {
    size_t plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0) return 0;
    return strtoll(path + plen, NULL, 10);
}

static void handle_api_request(artex_server_t *srv, int fd, const char *method,
                               const char *path, const char *hdrs, const char *body) {
    /* Public health & auth endpoints */
    if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        const char *html =
            "<!doctype html><html><head><meta charset='utf-8'><title>ARTEX</title></head>"
            "<body style='font-family:monospace;background:#111;color:#eee;padding:24px'>"
            "<h1>ARTEX (" ARTEX_VERSION ")</h1>"
            "<p>C11 Single-Binary Autonomous Penetration-Testing Engine + Raven GUI</p>"
            "<ul><li>GET /api/health</li><li>POST /api/auth/init</li><li>POST /api/auth/login</li>"
            "<li>GET,POST /api/tasks</li><li>GET /api/assets</li><li>GET /api/llm/profiles</li></ul>"
            "</body></html>";
        send_http_resp(fd, 200, "OK", "text/html; charset=utf-8", html, strlen(html));
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/health") == 0) {
        char ph[256] = {0};
        bool initialized = artex_db_get_setting(srv->db, "auth.password_hash", ph, sizeof(ph)) && ph[0];
        artex_llm_profile_t prof;
        bool llm_ok = artex_db_get_active_profile(srv->db, &prof) && prof.api_key[0];
        artex_json_val_t *o = artex_json_new_object();
        artex_json_obj_set(o, "ok", artex_json_new_bool(true));
        artex_json_obj_set(o, "version", artex_json_new_string(ARTEX_VERSION));
        artex_json_obj_set(o, "initialized", artex_json_new_bool(initialized));
        artex_json_obj_set(o, "llm_configured", artex_json_new_bool(llm_ok));
        artex_json_obj_set(o, "lang", artex_json_new_string(srv->cfg->lang));
        char *s = artex_json_stringify(o);
        artex_json_free(o);
        send_json(fd, 200, "OK", s);
        free(s);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/auth/init") == 0) {
        char ph[256] = {0};
        if (artex_db_get_setting(srv->db, "auth.password_hash", ph, sizeof(ph)) && ph[0]) {
            send_err(fd, 409, "password already initialized");
            return;
        }
        artex_json_val_t *in = body ? artex_json_parse(body, strlen(body)) : NULL;
        const char *st = artex_json_get_str(in, "setup_token", "");
        const char *pw = artex_json_get_str(in, "password", "");
        if (!artex_consttime_eq(st, srv->setup_token, strlen(srv->setup_token)) || strlen(st) != strlen(srv->setup_token)) {
            artex_json_free(in);
            send_err(fd, 403, "invalid setup token");
            return;
        }
        if (strlen(pw) < 8 || strlen(pw) > 72) {
            artex_json_free(in);
            send_err(fd, 400, "password must be 8-72 bytes");
            return;
        }
        char hash[256];
        if (artex_password_hash(pw, hash, sizeof(hash)) != 0) {
            artex_json_free(in);
            send_err(fd, 500, "hash failed");
            return;
        }
        artex_db_set_setting(srv->db, "auth.password_hash", hash);
        uint8_t key[ARTEX_SHA256_LEN];
        get_signing_key(srv, key);
        char jwt[512];
        artex_jwt_sign_hs256(key, sizeof(key), "ARTEX", 7 * 24 * 3600, jwt, sizeof(jwt));
        artex_json_free(in);

        artex_json_val_t *out = artex_json_new_object();
        artex_json_obj_set(out, "token", artex_json_new_string(jwt));
        char *s = artex_json_stringify(out);
        artex_json_free(out);
        send_json(fd, 200, "OK", s);
        free(s);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/auth/login") == 0) {
        pthread_mutex_lock(&srv->auth_mu);
        int64_t now = (int64_t)time(NULL);
        if (srv->login_lockout_until > now) {
            pthread_mutex_unlock(&srv->auth_mu);
            send_err(fd, 429, "too many attempts");
            return;
        }
        pthread_mutex_unlock(&srv->auth_mu);

        artex_json_val_t *in = body ? artex_json_parse(body, strlen(body)) : NULL;
        const char *pw = artex_json_get_str(in, "password", "");
        char ph[256] = {0};
        if (!artex_db_get_setting(srv->db, "auth.password_hash", ph, sizeof(ph)) || !ph[0]) {
            artex_json_free(in);
            send_err(fd, 400, "password not initialized");
            return;
        }
        bool ok = artex_password_verify(pw, ph);
        artex_json_free(in);
        if (!ok) {
            pthread_mutex_lock(&srv->auth_mu);
            srv->failed_logins++;
            if (srv->failed_logins >= 5) {
                srv->login_lockout_until = now + 30;
                srv->failed_logins = 0;
            }
            pthread_mutex_unlock(&srv->auth_mu);
            send_err(fd, 401, "invalid credentials");
            return;
        }
        pthread_mutex_lock(&srv->auth_mu);
        srv->failed_logins = 0;
        pthread_mutex_unlock(&srv->auth_mu);

        uint8_t key[ARTEX_SHA256_LEN];
        get_signing_key(srv, key);
        char jwt[512];
        artex_jwt_sign_hs256(key, sizeof(key), "ARTEX", 7 * 24 * 3600, jwt, sizeof(jwt));
        artex_json_val_t *out = artex_json_new_object();
        artex_json_obj_set(out, "token", artex_json_new_string(jwt));
        char *s = artex_json_stringify(out);
        artex_json_free(out);
        send_json(fd, 200, "OK", s);
        free(s);
        return;
    }

    if (strncmp(path, "/api/", 5) == 0 && !is_authenticated(srv, hdrs)) {
        send_err(fd, 401, "authentication required");
        return;
    }

    /* Tasks CRUD & control */
    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/tasks") == 0) {
        pthread_rwlock_rdlock(&srv->db->lock);
        artex_json_val_t *arr = artex_json_new_array();
        for (size_t i = 0; i < srv->db->task_count; i++) {
            const artex_task_t *t = &srv->db->tasks[i];
            artex_json_val_t *o = artex_json_new_object();
            artex_json_obj_set(o, "id", artex_json_new_number((double)t->id));
            artex_json_obj_set(o, "name", artex_json_new_string(t->name));
            artex_json_obj_set(o, "goal", artex_json_new_string(t->goal));
            artex_json_obj_set(o, "status", artex_json_new_string(t->status));
            artex_json_obj_set(o, "paused", artex_json_new_bool(t->paused));
            artex_json_obj_set(o, "created_at", artex_json_new_string(t->created_at));
            artex_json_arr_push(arr, o);
        }
        pthread_rwlock_unlock(&srv->db->lock);
        char *s = artex_json_stringify(arr);
        artex_json_free(arr);
        send_json(fd, 200, "OK", s);
        free(s);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/tasks") == 0) {
        artex_json_val_t *in = body ? artex_json_parse(body, strlen(body)) : NULL;
        const char *name = artex_json_get_str(in, "name", "");
        const char *desc = artex_json_get_str(in, "description", "");
        const char *goal = artex_json_get_str(in, "goal", "");
        int timeout_sec = (int)artex_json_get_i64(in, "timeout_seconds", 0);
        if (!goal[0]) {
            artex_json_free(in);
            send_err(fd, 400, "goal required");
            return;
        }
        int64_t tid = artex_db_create_task(srv->db, name, desc, goal, timeout_sec, ARTEX_MIN_HEARTBEAT_SEC, true);
        artex_json_free(in);
        if (tid <= 0) {
            send_err(fd, 500, "create task failed");
            return;
        }
        artex_engine_start_task(srv->eng, tid);
        artex_json_val_t *o = artex_json_new_object();
        artex_json_obj_set(o, "id", artex_json_new_number((double)tid));
        char *s = artex_json_stringify(o);
        artex_json_free(o);
        send_json(fd, 201, "Created", s);
        free(s);
        return;
    }

    int64_t tid = parse_path_id(path, "/api/tasks/");
    if (tid > 0) {
        if (strstr(path, "/graph")) {
            char *g = artex_db_export_task_graph_json(srv->db, tid);
            send_json(fd, 200, "OK", g);
            free(g);
            return;
        }
        if (strstr(path, "/report")) {
            char *md = artex_report_markdown(srv->db, tid, srv->cfg->lang);
            if (!md) { send_err(fd, 404, "task not found"); return; }
            send_http_resp(fd, 200, "OK", "text/markdown; charset=utf-8", md, strlen(md));
            free(md);
            return;
        }
        if (strcmp(method, "POST") == 0 && strstr(path, "/pause")) {
            artex_engine_pause_task(srv->eng, tid);
            send_json(fd, 200, "OK", "{\"ok\":true}");
            return;
        }
        if (strcmp(method, "POST") == 0 && strstr(path, "/resume")) {
            artex_engine_resume_task(srv->eng, tid);
            send_json(fd, 200, "OK", "{\"ok\":true}");
            return;
        }
        if (strcmp(method, "POST") == 0 && strstr(path, "/stop")) {
            artex_engine_stop_task(srv->eng, tid);
            send_json(fd, 200, "OK", "{\"ok\":true}");
            return;
        }
        if (strcmp(method, "POST") == 0 && strstr(path, "/chat")) {
            artex_json_val_t *in = body ? artex_json_parse(body, strlen(body)) : NULL;
            const char *msg = artex_json_get_str(in, "message", "");
            char *reply = artex_mainagent_chat(srv->eng, tid, msg);
            artex_json_free(in);
            artex_json_val_t *o = artex_json_new_object();
            artex_json_obj_set(o, "reply", artex_json_new_string(reply ? reply : ""));
            free(reply);
            char *s = artex_json_stringify(o);
            artex_json_free(o);
            send_json(fd, 200, "OK", s);
            free(s);
            return;
        }
        if (strcmp(method, "GET") == 0 && strstr(path, "/events")) {
            const char *sse_hdr =
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                "Cache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n"
                "event: ready\ndata: {\"ok\":true}\n\n";
            send(fd, sse_hdr, strlen(sse_hdr), MSG_NOSIGNAL);
            if (artex_broadcaster_add(&srv->eng->bc, fd, tid) == 0) {
                /* Hold connection open until client disconnects or server stops */
                struct pollfd pfd = { fd, POLLIN, 0 };
                while (srv->running) {
                    int pr = poll(&pfd, 1, 1000);
                    if (pr > 0) {
                        char tmp[64];
                        if (recv(fd, tmp, sizeof(tmp), MSG_DONTWAIT) <= 0) break;
                    }
                }
                artex_broadcaster_remove(&srv->eng->bc, fd);
            }
            return;
        }
    }

    if (strcmp(method, "GET") == 0 && strncmp(path, "/api/assets", 11) == 0) {
        artex_asset_t *list = (artex_asset_t *)calloc(256, sizeof(artex_asset_t));
        size_t n = list ? artex_db_search_assets_dsl(srv->db, "", list, 256) : 0;
        artex_json_val_t *arr = artex_json_new_array();
        for (size_t i = 0; i < n; i++) {
            artex_json_val_t *o = artex_json_new_object();
            artex_json_obj_set(o, "id", artex_json_new_number((double)list[i].id));
            artex_json_obj_set(o, "type", artex_json_new_string(list[i].type));
            artex_json_obj_set(o, "domain", artex_json_new_string(list[i].domain));
            artex_json_obj_set(o, "ip", artex_json_new_string(list[i].ip));
            artex_json_obj_set(o, "url", artex_json_new_string(list[i].url));
            artex_json_arr_push(arr, o);
        }
        free(list);
        char *s = artex_json_stringify(arr);
        artex_json_free(arr);
        send_json(fd, 200, "OK", s);
        free(s);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/llm/profiles") == 0) {
        pthread_rwlock_rdlock(&srv->db->lock);
        artex_json_val_t *arr = artex_json_new_array();
        for (size_t i = 0; i < srv->db->profile_count; i++) {
            const artex_llm_profile_t *p = &srv->db->profiles[i];
            artex_json_val_t *o = artex_json_new_object();
            artex_json_obj_set(o, "id", artex_json_new_number((double)p->id));
            artex_json_obj_set(o, "name", artex_json_new_string(p->name));
            artex_json_obj_set(o, "format", artex_json_new_string(p->format));
            artex_json_obj_set(o, "model", artex_json_new_string(p->model));
            artex_json_obj_set(o, "is_default", artex_json_new_bool(p->is_default));
            artex_json_arr_push(arr, o);
        }
        pthread_rwlock_unlock(&srv->db->lock);
        char *s = artex_json_stringify(arr);
        artex_json_free(arr);
        send_json(fd, 200, "OK", s);
        free(s);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/llm/profiles") == 0) {
        artex_json_val_t *in = body ? artex_json_parse(body, strlen(body)) : NULL;
        artex_llm_profile_t p;
        memset(&p, 0, sizeof(p));
        artex_strlcpy(p.name, artex_json_get_str(in, "name", "default"), sizeof(p.name));
        artex_strlcpy(p.format, artex_json_get_str(in, "format", "openai"), sizeof(p.format));
        artex_strlcpy(p.base_url, artex_json_get_str(in, "base_url", ""), sizeof(p.base_url));
        artex_strlcpy(p.model, artex_json_get_str(in, "model", "gpt-4o"), sizeof(p.model));
        artex_strlcpy(p.api_key, artex_json_get_str(in, "api_key", ""), sizeof(p.api_key));
        p.is_default = artex_json_get_bool(in, "is_default", true);
        p.max_tokens = (int)artex_json_get_i64(in, "max_tokens", 4096);
        artex_json_free(in);
        int64_t id = artex_db_save_profile(srv->db, &p);
        artex_json_val_t *o = artex_json_new_object();
        artex_json_obj_set(o, "id", artex_json_new_number((double)id));
        char *s = artex_json_stringify(o);
        artex_json_free(o);
        send_json(fd, 200, "OK", s);
        free(s);
        return;
    }

    if (strcmp(method, "PUT") == 0 && strcmp(path, "/api/settings") == 0) {
        artex_json_val_t *in = body ? artex_json_parse(body, strlen(body)) : NULL;
        const char *lang = artex_normalize_lang(artex_json_get_str(in, "language", ""));
        if (lang) {
            artex_strlcpy(srv->cfg->lang, lang, sizeof(srv->cfg->lang));
            artex_db_set_setting(srv->db, "output_language", lang);
        }
        artex_json_free(in);
        send_json(fd, 200, "OK", "{\"ok\":true}");
        return;
    }

    send_err(fd, 404, "not found");
}

typedef struct {
    artex_server_t *srv;
    int fd;
} http_conn_arg_t;

static void *handle_http_conn(void *arg) {
    http_conn_arg_t *ha = (http_conn_arg_t *)arg;
    int fd = ha->fd;
    artex_server_t *srv = ha->srv;
    free(ha);

    char *buf = (char *)malloc(16384);
    if (!buf) { close(fd); return NULL; }
    ssize_t n = recv(fd, buf, 16383, 0);
    if (n <= 0) { free(buf); close(fd); return NULL; }
    buf[n] = '\0';

    char method[16] = {0}, path[512] = {0};
    if (sscanf(buf, "%15s %511s", method, path) != 2) {
        free(buf);
        close(fd);
        return NULL;
    }
    char *q = strchr(path, '?');
    if (q) *q = '\0';

    char *hdr_end = strstr(buf, "\r\n\r\n");
    const char *body = hdr_end ? (hdr_end + 4) : "";
    if (hdr_end) *hdr_end = '\0';

    handle_api_request(srv, fd, method, path, buf, body);
    free(buf);
    close(fd);
    return NULL;
}

static void *http_accept_loop(void *arg) {
    artex_server_t *srv = (artex_server_t *)arg;
    while (srv->running) {
        struct pollfd pfd = { srv->listen_fd, POLLIN, 0 };
        if (poll(&pfd, 1, 250) <= 0) continue;
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) continue;
        http_conn_arg_t *ha = (http_conn_arg_t *)malloc(sizeof(http_conn_arg_t));
        if (!ha) { close(cfd); continue; }
        ha->srv = srv;
        ha->fd = cfd;
        pthread_t th;
        if (pthread_create(&th, NULL, handle_http_conn, ha) == 0) pthread_detach(th);
        else { free(ha); close(cfd); }
    }
    return NULL;
}

int artex_server_start(artex_server_t *srv, artex_config_t *cfg, artex_db_t *db,
                       artex_engine_t *eng, artex_traffic_t *traffic) {
    if (!srv || !cfg || !db) return -1;
    memset(srv, 0, sizeof(*srv));
    srv->cfg = cfg;
    srv->db = db;
    srv->eng = eng;
    srv->traffic = traffic;
    srv->listen_fd = -1;
    pthread_mutex_init(&srv->auth_mu, NULL);

    if (load_or_create_jwt_key(cfg->data_dir, srv->jwt_key, sizeof(srv->jwt_key), &srv->jwt_key_len) != 0) {
        return -1;
    }

    char ph[256] = {0};
    if (!artex_db_get_setting(db, "auth.password_hash", ph, sizeof(ph)) || !ph[0]) {
        if (cfg->admin_password_env[0] && strlen(cfg->admin_password_env) >= 8) {
            char hash[256];
            if (artex_password_hash(cfg->admin_password_env, hash, sizeof(hash)) == 0) {
                artex_db_set_setting(db, "auth.password_hash", hash);
                artex_log("auth", "admin password initialized from ARTEX_ADMIN_PASSWORD");
            }
        } else {
            if (cfg->setup_token_env[0]) {
                artex_strlcpy(srv->setup_token, cfg->setup_token_env, sizeof(srv->setup_token));
            } else {
                artex_random_token(srv->setup_token, 32);
            }
            artex_log("auth", "Setup token: %s", srv->setup_token);
        }
    }

    char host[128];
    int port = 0;
    parse_bind_addr(cfg->addr, host, sizeof(host), &port);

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

    srv->listen_fd = fd;
    srv->running = true;
    pthread_create(&srv->accept_thread, NULL, http_accept_loop, srv);
    return 0;
}

void artex_server_stop(artex_server_t *srv) {
    if (!srv) return;
    srv->running = false;
    if (srv->listen_fd >= 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
        pthread_join(srv->accept_thread, NULL);
    }
    pthread_mutex_destroy(&srv->auth_mu);
}
