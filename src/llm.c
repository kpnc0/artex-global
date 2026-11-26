#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_json.h"
#include "artex_llm.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

void artex_llm_pool_init(artex_llm_pool_t *pool) {
    if (!pool) return;
    memset(pool, 0, sizeof(*pool));
    pthread_mutex_init(&pool->mu, NULL);
    pool->failure_threshold = 2;
    pool->cooldown_sec = 60;
    pool->hard_cooldown_sec = 300;
}

void artex_llm_pool_destroy(artex_llm_pool_t *pool) {
    if (!pool) return;
    pthread_mutex_destroy(&pool->mu);
}

static artex_llm_health_entry_t *find_or_add_health(artex_llm_pool_t *pool, int64_t pid) {
    for (size_t i = 0; i < pool->count; i++) {
        if (pool->entries[i].profile_id == pid) return &pool->entries[i];
    }
    if (pool->count >= ARTEX_MAX_PROFILES) return NULL;
    artex_llm_health_entry_t *e = &pool->entries[pool->count++];
    memset(e, 0, sizeof(*e));
    e->profile_id = pid;
    return e;
}

void artex_llm_pool_pass(artex_llm_pool_t *pool, int64_t profile_id) {
    if (!pool || profile_id <= 0) return;
    pthread_mutex_lock(&pool->mu);
    artex_llm_health_entry_t *e = find_or_add_health(pool, profile_id);
    if (e) {
        e->consecutive_failures = 0;
        e->cooldown_until_unix = 0;
        e->last_error[0] = '\0';
    }
    pthread_mutex_unlock(&pool->mu);
}

bool artex_llm_pool_trip(artex_llm_pool_t *pool, int64_t profile_id, const char *err, bool hard) {
    if (!pool || profile_id <= 0) return false;
    pthread_mutex_lock(&pool->mu);
    artex_llm_health_entry_t *e = find_or_add_health(pool, profile_id);
    bool opened = false;
    if (e) {
        e->consecutive_failures++;
        artex_strlcpy(e->last_error, err ? err : "", sizeof(e->last_error));
        if (hard || e->consecutive_failures >= pool->failure_threshold) {
            int cd = hard ? pool->hard_cooldown_sec : pool->cooldown_sec;
            e->cooldown_until_unix = (int64_t)time(NULL) + cd;
            opened = true;
        }
    }
    pthread_mutex_unlock(&pool->mu);
    return opened;
}

bool artex_llm_pool_is_open(artex_llm_pool_t *pool, int64_t profile_id) {
    if (!pool || profile_id <= 0) return false;
    pthread_mutex_lock(&pool->mu);
    bool open = false;
    int64_t now = (int64_t)time(NULL);
    for (size_t i = 0; i < pool->count; i++) {
        if (pool->entries[i].profile_id == profile_id) {
            if (pool->entries[i].cooldown_until_unix > now) open = true;
            break;
        }
    }
    pthread_mutex_unlock(&pool->mu);
    return open;
}

static int parse_http_url(const char *url, char *host, size_t host_sz,
                          char *port, size_t port_sz, char *path, size_t path_sz) {
    if (!url) return -1;
    const char *p = url;
    if (strncmp(p, "http://", 7) == 0) {
        p += 7;
    } else if (strncmp(p, "https://", 8) == 0) {
        /* Plain POSIX HTTP client supports http:// directly */
        return -2;
    } else {
        return -1;
    }
    const char *slash = strchr(p, '/');
    const char *host_end = slash ? slash : (p + strlen(p));
    const char *colon = memchr(p, ':', (size_t)(host_end - p));
    if (colon) {
        size_t hl = (size_t)(colon - p);
        if (hl >= host_sz) hl = host_sz - 1;
        memcpy(host, p, hl);
        host[hl] = '\0';
        size_t pl = (size_t)(host_end - (colon + 1));
        if (pl >= port_sz) pl = port_sz - 1;
        memcpy(port, colon + 1, pl);
        port[pl] = '\0';
    } else {
        size_t hl = (size_t)(host_end - p);
        if (hl >= host_sz) hl = host_sz - 1;
        memcpy(host, p, hl);
        host[hl] = '\0';
        artex_strlcpy(port, "80", port_sz);
    }
    artex_strlcpy(path, slash ? slash : "/", path_sz);
    return 0;
}

int artex_http_post_json(const char *url, const char *auth_header_name, const char *auth_header_val,
                         const char *extra_header_name, const char *extra_header_val,
                         const char *body_json, int timeout_sec,
                         int *out_status, char **out_body, char *err_buf, size_t err_sz) {
    if (out_status) *out_status = 0;
    if (out_body) *out_body = NULL;
    if (err_buf && err_sz > 0) err_buf[0] = '\0';

    char host[256], port[16], path[512];
    int purl = parse_http_url(url, host, sizeof(host), port, sizeof(port), path, sizeof(path));
    if (purl == -2) {
        if (err_buf) snprintf(err_buf, err_sz, "https:// requires TLS (configure http:// local gateway or proxy)");
        return -1;
    } else if (purl != 0) {
        if (err_buf) snprintf(err_buf, err_sz, "invalid URL: %s", url ? url : "");
        return -1;
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int gai = getaddrinfo(host, port, &hints, &res);
    if (gai != 0 || !res) {
        if (err_buf) snprintf(err_buf, err_sz, "resolve %s:%s failed: %s", host, port, gai_strerror(gai));
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { timeout_sec > 0 ? timeout_sec : 30, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        if (err_buf) snprintf(err_buf, err_sz, "connect %s:%s failed: %s", host, port, strerror(errno));
        return -1;
    }

    size_t blen = body_json ? strlen(body_json) : 0;
    artex_strbuf_t req;
    artex_sb_init(&req);
    artex_sb_appendf(&req, "POST %s HTTP/1.1\r\nHost: %s:%s\r\nContent-Type: application/json\r\nConnection: close\r\n",
                     path, host, port);
    if (auth_header_name && auth_header_name[0] && auth_header_val && auth_header_val[0]) {
        artex_sb_appendf(&req, "%s: %s\r\n", auth_header_name, auth_header_val);
    }
    if (extra_header_name && extra_header_name[0] && extra_header_val && extra_header_val[0]) {
        artex_sb_appendf(&req, "%s: %s\r\n", extra_header_name, extra_header_val);
    }
    artex_sb_appendf(&req, "Content-Length: %zu\r\n\r\n", blen);
    if (blen > 0) artex_sb_append_len(&req, body_json, blen);

    size_t sent = 0;
    while (sent < req.len) {
        ssize_t w = send(fd, req.data + sent, req.len - sent, 0);
        if (w <= 0) {
            artex_sb_free(&req);
            close(fd);
            if (err_buf) snprintf(err_buf, err_sz, "send failed");
            return -1;
        }
        sent += (size_t)w;
    }
    artex_sb_free(&req);

    artex_strbuf_t raw;
    artex_sb_init(&raw);
    char buf[4096];
    ssize_t r;
    while ((r = recv(fd, buf, sizeof(buf), 0)) > 0) {
        artex_sb_append_len(&raw, buf, (size_t)r);
    }
    close(fd);

    if (raw.len == 0) {
        artex_sb_free(&raw);
        if (err_buf) snprintf(err_buf, err_sz, "empty HTTP response");
        return -1;
    }

    const char *sep = strstr(raw.data, "\r\n\r\n");
    int status = 0;
    if (sscanf(raw.data, "HTTP/%*d.%*d %d", &status) != 1) status = 0;
    if (out_status) *out_status = status;

    if (sep && out_body) {
        *out_body = strdup(sep + 4);
    }
    artex_sb_free(&raw);
    return 0;
}

static artex_llm_response_t call_profile(const artex_llm_profile_t *p,
                                         const artex_llm_msg_t *msgs, size_t msg_count,
                                         const char *tools_json, int max_tokens) {
    artex_llm_response_t resp;
    memset(&resp, 0, sizeof(resp));

    const char *base = p->base_url[0] ? p->base_url :
        (strcmp(p->format, "anthropic") == 0 ? "http://127.0.0.1:8080" : "http://127.0.0.1:8080/v1");

    char url[640];
    artex_json_val_t *req = artex_json_new_object();
    artex_json_obj_set(req, "model", artex_json_new_string(p->model[0] ? p->model : "gpt-4o"));
    int mt = (max_tokens > 0) ? max_tokens : (p->max_tokens > 0 ? p->max_tokens : 2048);

    char auth_hdr[64] = {0}, auth_val[320] = {0};
    char extra_hdr[64] = {0}, extra_val[64] = {0};

    if (strcmp(p->format, "anthropic") == 0) {
        snprintf(url, sizeof(url), "%s/v1/messages", base);
        artex_json_obj_set(req, "max_tokens", artex_json_new_number((double)mt));
        artex_json_val_t *arr = artex_json_new_array();
        for (size_t i = 0; i < msg_count; i++) {
            if (strcmp(msgs[i].role, "system") == 0) {
                artex_json_obj_set(req, "system", artex_json_new_string(msgs[i].content ? msgs[i].content : ""));
                continue;
            }
            artex_json_val_t *m = artex_json_new_object();
            artex_json_obj_set(m, "role", artex_json_new_string(msgs[i].role));
            artex_json_obj_set(m, "content", artex_json_new_string(msgs[i].content ? msgs[i].content : ""));
            artex_json_arr_push(arr, m);
        }
        artex_json_obj_set(req, "messages", arr);
        artex_strlcpy(auth_hdr, "x-api-key", sizeof(auth_hdr));
        artex_strlcpy(auth_val, p->api_key, sizeof(auth_val));
        artex_strlcpy(extra_hdr, "anthropic-version", sizeof(extra_hdr));
        artex_strlcpy(extra_val, "2023-06-01", sizeof(extra_val));
    } else {
        snprintf(url, sizeof(url), "%s/chat/completions", base);
        artex_json_obj_set(req, "max_tokens", artex_json_new_number((double)mt));
        artex_json_obj_set(req, "stream", artex_json_new_bool(false));
        artex_json_val_t *arr = artex_json_new_array();
        for (size_t i = 0; i < msg_count; i++) {
            artex_json_val_t *m = artex_json_new_object();
            artex_json_obj_set(m, "role", artex_json_new_string(msgs[i].role));
            artex_json_obj_set(m, "content", artex_json_new_string(msgs[i].content ? msgs[i].content : ""));
            artex_json_arr_push(arr, m);
        }
        artex_json_obj_set(req, "messages", arr);
        if (tools_json && tools_json[0]) {
            artex_json_val_t *tv = artex_json_parse(tools_json, strlen(tools_json));
            if (tv) artex_json_obj_set(req, "tools", tv);
        }
        artex_strlcpy(auth_hdr, "Authorization", sizeof(auth_hdr));
        snprintf(auth_val, sizeof(auth_val), "Bearer %s", p->api_key);
    }

    char *body_str = artex_json_stringify(req);
    artex_json_free(req);

    int status = 0;
    char *resp_body = NULL;
    char err_buf[256] = {0};
    int rc = artex_http_post_json(url, auth_hdr, auth_val, extra_hdr, extra_val,
                                  body_str, 30, &status, &resp_body, err_buf, sizeof(err_buf));
    free(body_str);
    resp.http_status = status;

    if (rc != 0 || status < 200 || status >= 300) {
        resp.ok = false;
        snprintf(resp.error, sizeof(resp.error), "HTTP %d %s", status, err_buf[0] ? err_buf : (resp_body ? resp_body : ""));
        free(resp_body);
        return resp;
    }

    artex_json_val_t *parsed = resp_body ? artex_json_parse(resp_body, strlen(resp_body)) : NULL;
    free(resp_body);
    if (!parsed) {
        resp.ok = false;
        snprintf(resp.error, sizeof(resp.error), "invalid JSON from LLM");
        return resp;
    }

    /* Parse OpenAI or Anthropic response */
    const artex_json_val_t *choices = artex_json_get(parsed, "choices");
    if (choices && choices->type == ARTEX_JSON_ARRAY && choices->u.arr.count > 0) {
        const artex_json_val_t *c0 = choices->u.arr.items[0];
        const artex_json_val_t *msg = artex_json_get(c0, "message");
        const char *txt = artex_json_get_str(msg, "content", "");
        resp.text = strdup(txt);
        resp.ok = true;
    } else {
        const artex_json_val_t *content = artex_json_get(parsed, "content");
        if (content && content->type == ARTEX_JSON_ARRAY && content->u.arr.count > 0) {
            const char *txt = artex_json_get_str(content->u.arr.items[0], "text", "");
            resp.text = strdup(txt);
            resp.ok = true;
        }
    }
    const artex_json_val_t *usage = artex_json_get(parsed, "usage");
    if (usage) {
        resp.input_tokens = (int)artex_json_get_i64(usage, "prompt_tokens",
                             artex_json_get_i64(usage, "input_tokens", 0));
        resp.output_tokens = (int)artex_json_get_i64(usage, "completion_tokens",
                              artex_json_get_i64(usage, "output_tokens", 0));
    }
    if (!resp.ok) snprintf(resp.error, sizeof(resp.error), "no assistant content in response");
    artex_json_free(parsed);
    return resp;
}

artex_llm_response_t artex_llm_complete(artex_db_t *db, artex_llm_pool_t *pool,
                                        const artex_llm_msg_t *msgs, size_t msg_count,
                                        const char *tools_json, int max_tokens) {
    artex_llm_response_t out;
    memset(&out, 0, sizeof(out));
    if (!db) {
        snprintf(out.error, sizeof(out.error), "no db");
        return out;
    }

    artex_llm_profile_t *list = (artex_llm_profile_t *)calloc(ARTEX_MAX_PROFILES, sizeof(artex_llm_profile_t));
    if (!list) {
        snprintf(out.error, sizeof(out.error), "oom");
        return out;
    }
    size_t count = 0;
    pthread_rwlock_rdlock(&db->lock);
    for (size_t i = 0; i < db->profile_count && count < ARTEX_MAX_PROFILES; i++) {
        if (!db->profiles[i].pool_exclude || db->profiles[i].is_default) {
            list[count++] = db->profiles[i];
        }
    }
    pthread_rwlock_unlock(&db->lock);

    if (count == 0) {
        free(list);
        snprintf(out.error, sizeof(out.error), "no LLM profile configured");
        return out;
    }

    /* Sort: active first, then priority DESC */
    for (size_t i = 0; i < count; i++) {
        for (size_t j = i + 1; j < count; j++) {
            bool swap = false;
            if (!list[i].is_default && list[j].is_default) swap = true;
            else if (list[i].is_default == list[j].is_default && list[j].priority > list[i].priority) swap = true;
            if (swap) {
                artex_llm_profile_t tmp = list[i];
                list[i] = list[j];
                list[j] = tmp;
            }
        }
    }

    for (size_t i = 0; i < count; i++) {
        if (pool && artex_llm_pool_is_open(pool, list[i].id) && i + 1 < count) continue;
        artex_llm_response_t r = call_profile(&list[i], msgs, msg_count, tools_json, max_tokens);
        if (r.ok) {
            if (pool) artex_llm_pool_pass(pool, list[i].id);
            free(list);
            return r;
        }
        bool hard = (r.http_status == 401 || r.http_status == 402 || r.http_status == 403);
        if (pool) artex_llm_pool_trip(pool, list[i].id, r.error, hard);
        artex_strlcpy(out.error, r.error, sizeof(out.error));
        artex_llm_response_free(&r);
    }
    free(list);
    return out;
}

void artex_llm_response_free(artex_llm_response_t *resp) {
    if (!resp) return;
    free(resp->text);
    resp->text = NULL;
    for (size_t i = 0; i < resp->tool_call_count; i++) {
        free(resp->tool_calls[i].arguments_json);
    }
    free(resp->tool_calls);
    resp->tool_calls = NULL;
    resp->tool_call_count = 0;
}
