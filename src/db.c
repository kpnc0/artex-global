#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_db.h"
#include "artex_json.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static void journal_append(artex_db_t *db, const artex_json_val_t *rec) {
    if (!db || db->suppress_journal || !db->journal_path[0] || !rec) return;
    char *line = artex_json_stringify(rec);
    if (!line) return;
    FILE *f = fopen(db->journal_path, "a");
    if (f) {
        fputs(line, f);
        fputc('\n', f);
        fflush(f);
        fsync(fileno(f));
        fclose(f);
    }
    free(line);
}

static int64_t next_id_locked(artex_db_t *db) {
    db->next_id++;
    return db->next_id;
}

void artex_calc_c_segment(const char *ip, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!ip || !ip[0]) return;
    struct in_addr a4;
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        uint32_t h = ntohl(a4.s_addr);
        snprintf(out, out_sz, "%u.%u.%u.0/24",
                 (h >> 24) & 0xFFU, (h >> 16) & 0xFFU, (h >> 8) & 0xFFU);
        return;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, ip, &a6) == 1) {
        snprintf(out, out_sz, "%02x%02x:%02x%02x:%02x%02x::/48",
                 a6.s6_addr[0], a6.s6_addr[1], a6.s6_addr[2],
                 a6.s6_addr[3], a6.s6_addr[4], a6.s6_addr[5]);
    }
}

static bool contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle) return false;
    if (!needle[0]) return true;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nlen) == 0) return true;
    }
    return false;
}

static bool cidr_match_ipv4(const char *cidr, const char *ip) {
    if (!cidr || !ip) return false;
    char copy[64];
    artex_strlcpy(copy, cidr, sizeof(copy));
    char *slash = strchr(copy, '/');
    int prefix = 32;
    if (slash) {
        *slash = '\0';
        prefix = atoi(slash + 1);
    }
    if (prefix < 0 || prefix > 32) return false;
    struct in_addr net, addr;
    if (inet_pton(AF_INET, copy, &net) != 1 || inet_pton(AF_INET, ip, &addr) != 1) return false;
    uint32_t mask = (prefix == 0) ? 0U : (~0U << (32 - prefix));
    return (ntohl(net.s_addr) & mask) == (ntohl(addr.s_addr) & mask);
}

static int64_t resolve_company_locked(artex_db_t *db, const char *root_domain, const char *domain, const char *ip) {
    for (size_t i = 0; i < db->company_scope_count; i++) {
        const artex_company_scope_t *s = &db->company_scopes[i];
        if (strcmp(s->kind, "domain") == 0) {
            const char *d = (root_domain && root_domain[0]) ? root_domain : domain;
            if (d && d[0] && (strcasecmp(d, s->value) == 0 || contains_ci(d, s->value))) {
                return s->company_id;
            }
        } else if (strcmp(s->kind, "ip") == 0 && ip && ip[0]) {
            if (strcmp(ip, s->value) == 0) return s->company_id;
        } else if (strcmp(s->kind, "cidr") == 0 && ip && ip[0]) {
            if (cidr_match_ipv4(s->value, ip)) return s->company_id;
        }
    }
    return 0;
}

static void add_task_id_to_asset(artex_asset_t *a, int64_t task_id) {
    if (task_id <= 0) return;
    for (size_t i = 0; i < a->task_id_count; i++) {
        if (a->task_ids[i] == task_id) return;
    }
    if (a->task_id_count < 32) {
        a->task_ids[a->task_id_count++] = task_id;
    }
}

static int64_t find_or_insert_asset_locked(artex_db_t *db, const artex_asset_t *in,
                                           int64_t owner_node_id, int64_t task_id, bool write_journal) {
    /* Deduplication matching db/schema.sql unique indices */
    int found = -1;
    for (size_t i = 0; i < db->asset_count; i++) {
        const artex_asset_t *a = &db->assets[i];
        if (strcmp(a->type, in->type) != 0) continue;
        if (strcmp(a->type, "root_domain") == 0 && strcmp(a->domain, in->domain) == 0) { found = (int)i; break; }
        if (strcmp(a->type, "ip") == 0 && strcmp(a->ip, in->ip) == 0) { found = (int)i; break; }
        if (strcmp(a->type, "subdomain") == 0 && strcmp(a->domain, in->domain) == 0) { found = (int)i; break; }
        if (strcmp(a->type, "service") == 0 && in->url[0] && strcmp(a->url, in->url) == 0) { found = (int)i; break; }
        if (strcmp(a->type, "service") == 0 && !in->url[0] &&
            strcmp(a->ip, in->ip) == 0 && a->port == in->port && strcmp(a->service_name, in->service_name) == 0) {
            found = (int)i; break;
        }
        if (strcmp(a->type, "endpoint") == 0 && strcmp(a->url, in->url) == 0 && strcmp(a->method, in->method) == 0) {
            found = (int)i; break;
        }
        if (strcmp(a->type, "app") == 0 && strcmp(a->domain, in->domain) == 0) { found = (int)i; break; }
    }

    int64_t id = 0;
    if (found >= 0) {
        artex_asset_t *a = &db->assets[found];
        id = a->id;
        add_task_id_to_asset(a, task_id);
        if (in->status_code > 0) a->status_code = in->status_code;
        if (in->page_title[0]) artex_strlcpy(a->page_title, in->page_title, sizeof(a->page_title));
        if (in->technologies[0]) artex_strlcpy(a->technologies, in->technologies, sizeof(a->technologies));
        artex_now_iso8601(a->last_seen, sizeof(a->last_seen));
    } else {
        if (db->asset_count >= ARTEX_MAX_ASSETS) return 0;
        artex_asset_t *a = &db->assets[db->asset_count++];
        *a = *in;
        if (a->id <= 0) a->id = next_id_locked(db);
        else if (a->id > db->next_id) db->next_id = a->id;
        id = a->id;
        if (!a->c_segment[0] && a->ip[0]) artex_calc_c_segment(a->ip, a->c_segment, sizeof(a->c_segment));
        if (a->company_id <= 0) {
            int64_t cid = resolve_company_locked(db, a->root_domain, a->domain, a->ip);
            if (cid > 0) {
                a->company_id = cid;
                artex_strlcpy(a->company_source, "scope", sizeof(a->company_source));
            } else {
                artex_strlcpy(a->company_source, "explicit", sizeof(a->company_source));
            }
        }
        if (!a->created_at[0]) artex_now_iso8601(a->created_at, sizeof(a->created_at));
        artex_now_iso8601(a->last_seen, sizeof(a->last_seen));
        add_task_id_to_asset(a, task_id);
    }

    if (owner_node_id > 0 && db->anchor_count < ARTEX_MAX_ANCHORS) {
        bool dup = false;
        for (size_t i = 0; i < db->anchor_count; i++) {
            if (db->anchors[i].node_id == owner_node_id && db->anchors[i].asset_id == id) { dup = true; break; }
        }
        if (!dup) {
            db->anchors[db->anchor_count].node_id = owner_node_id;
            db->anchors[db->anchor_count].asset_id = id;
            db->anchor_count++;
        }
    }

    db->revision++;
    if (write_journal) {
        artex_json_val_t *rec = artex_json_new_object();
        artex_json_obj_set(rec, "op", artex_json_new_string("asset"));
        artex_json_obj_set(rec, "id", artex_json_new_number((double)id));
        artex_json_obj_set(rec, "type", artex_json_new_string(in->type));
        artex_json_obj_set(rec, "domain", artex_json_new_string(in->domain));
        artex_json_obj_set(rec, "root_domain", artex_json_new_string(in->root_domain));
        artex_json_obj_set(rec, "ip", artex_json_new_string(in->ip));
        artex_json_obj_set(rec, "port", artex_json_new_number((double)in->port));
        artex_json_obj_set(rec, "url", artex_json_new_string(in->url));
        artex_json_obj_set(rec, "service_type", artex_json_new_string(in->service_type));
        artex_json_obj_set(rec, "service_name", artex_json_new_string(in->service_name));
        artex_json_obj_set(rec, "method", artex_json_new_string(in->method));
        artex_json_obj_set(rec, "status_code", artex_json_new_number((double)in->status_code));
        artex_json_obj_set(rec, "page_title", artex_json_new_string(in->page_title));
        artex_json_obj_set(rec, "technologies", artex_json_new_string(in->technologies));
        artex_json_obj_set(rec, "task_id", artex_json_new_number((double)task_id));
        artex_json_obj_set(rec, "owner_node_id", artex_json_new_number((double)owner_node_id));
        journal_append(db, rec);
        artex_json_free(rec);
    }
    return id;
}

static void apply_journal_line(artex_db_t *db, const char *line, size_t len) {
    artex_json_val_t *rec = artex_json_parse(line, len);
    if (!rec) return;
    const char *op = artex_json_get_str(rec, "op", "");

    if (strcmp(op, "setting") == 0) {
        const char *k = artex_json_get_str(rec, "key", "");
        const char *v = artex_json_get_str(rec, "value", "");
        if (k[0]) {
            bool found = false;
            for (size_t i = 0; i < db->setting_count; i++) {
                if (strcmp(db->settings[i].key, k) == 0) {
                    artex_strlcpy(db->settings[i].value, v, sizeof(db->settings[i].value));
                    found = true;
                    break;
                }
            }
            if (!found && db->setting_count < ARTEX_MAX_SETTINGS) {
                artex_strlcpy(db->settings[db->setting_count].key, k, sizeof(db->settings[0].key));
                artex_strlcpy(db->settings[db->setting_count].value, v, sizeof(db->settings[0].value));
                db->setting_count++;
            }
        }
    } else if (strcmp(op, "company") == 0 && db->company_count < ARTEX_MAX_COMPANIES) {
        artex_company_t *c = &db->companies[db->company_count++];
        c->id = artex_json_get_i64(rec, "id", 0);
        if (c->id > db->next_id) db->next_id = c->id;
        artex_strlcpy(c->name, artex_json_get_str(rec, "name", ""), sizeof(c->name));
        artex_strlcpy(c->nkey, artex_json_get_str(rec, "nkey", ""), sizeof(c->nkey));
        artex_strlcpy(c->created_at, artex_json_get_str(rec, "created_at", ""), sizeof(c->created_at));
    } else if (strcmp(op, "company_scope") == 0 && db->company_scope_count < ARTEX_MAX_SCOPES) {
        artex_company_scope_t *s = &db->company_scopes[db->company_scope_count++];
        s->id = artex_json_get_i64(rec, "id", 0);
        if (s->id > db->next_id) db->next_id = s->id;
        s->company_id = artex_json_get_i64(rec, "company_id", 0);
        artex_strlcpy(s->kind, artex_json_get_str(rec, "kind", ""), sizeof(s->kind));
        artex_strlcpy(s->raw, artex_json_get_str(rec, "raw", ""), sizeof(s->raw));
        artex_strlcpy(s->value, artex_json_get_str(rec, "value", ""), sizeof(s->value));
        artex_strlcpy(s->reason, artex_json_get_str(rec, "reason", ""), sizeof(s->reason));
    } else if (strcmp(op, "asset") == 0) {
        artex_asset_t a;
        memset(&a, 0, sizeof(a));
        a.id = artex_json_get_i64(rec, "id", 0);
        artex_strlcpy(a.type, artex_json_get_str(rec, "type", ""), sizeof(a.type));
        artex_strlcpy(a.domain, artex_json_get_str(rec, "domain", ""), sizeof(a.domain));
        artex_strlcpy(a.root_domain, artex_json_get_str(rec, "root_domain", ""), sizeof(a.root_domain));
        artex_strlcpy(a.ip, artex_json_get_str(rec, "ip", ""), sizeof(a.ip));
        a.port = (int)artex_json_get_i64(rec, "port", 0);
        artex_strlcpy(a.url, artex_json_get_str(rec, "url", ""), sizeof(a.url));
        artex_strlcpy(a.service_type, artex_json_get_str(rec, "service_type", ""), sizeof(a.service_type));
        artex_strlcpy(a.service_name, artex_json_get_str(rec, "service_name", ""), sizeof(a.service_name));
        artex_strlcpy(a.method, artex_json_get_str(rec, "method", ""), sizeof(a.method));
        a.status_code = (int)artex_json_get_i64(rec, "status_code", 0);
        artex_strlcpy(a.page_title, artex_json_get_str(rec, "page_title", ""), sizeof(a.page_title));
        artex_strlcpy(a.technologies, artex_json_get_str(rec, "technologies", ""), sizeof(a.technologies));
        find_or_insert_asset_locked(db, &a,
                                    artex_json_get_i64(rec, "owner_node_id", 0),
                                    artex_json_get_i64(rec, "task_id", 0), false);
    } else if (strcmp(op, "task") == 0 && db->task_count < ARTEX_MAX_TASKS) {
        artex_task_t *t = &db->tasks[db->task_count++];
        memset(t, 0, sizeof(*t));
        t->id = artex_json_get_i64(rec, "id", 0);
        if (t->id > db->next_id) db->next_id = t->id;
        artex_strlcpy(t->name, artex_json_get_str(rec, "name", ""), sizeof(t->name));
        artex_strlcpy(t->description, artex_json_get_str(rec, "description", ""), sizeof(t->description));
        artex_strlcpy(t->goal, artex_json_get_str(rec, "goal", ""), sizeof(t->goal));
        artex_strlcpy(t->status, artex_json_get_str(rec, "status", "running"), sizeof(t->status));
        t->paused = artex_json_get_bool(rec, "paused", false);
        t->timeout_seconds = (int)artex_json_get_i64(rec, "timeout_seconds", 0);
        t->plan_heartbeat_seconds = (int)artex_json_get_i64(rec, "plan_heartbeat_seconds", ARTEX_MIN_HEARTBEAT_SEC);
        t->coverage_enabled = artex_json_get_bool(rec, "coverage_enabled", true);
        t->created_unix = artex_json_get_i64(rec, "created_unix", 0);
        artex_strlcpy(t->created_at, artex_json_get_str(rec, "created_at", ""), sizeof(t->created_at));
    } else if (strcmp(op, "task_status") == 0) {
        int64_t tid = artex_json_get_i64(rec, "id", 0);
        for (size_t i = 0; i < db->task_count; i++) {
            if (db->tasks[i].id == tid) {
                artex_strlcpy(db->tasks[i].status, artex_json_get_str(rec, "status", "running"), sizeof(db->tasks[i].status));
                db->tasks[i].paused = artex_json_get_bool(rec, "paused", false);
                const char *ca = artex_json_get_str(rec, "completed_at", "");
                if (ca[0]) artex_strlcpy(db->tasks[i].completed_at, ca, sizeof(db->tasks[i].completed_at));
                break;
            }
        }
    } else if (strcmp(op, "node") == 0 && db->node_count < ARTEX_MAX_NODES) {
        artex_exp_node_t *n = &db->nodes[db->node_count++];
        memset(n, 0, sizeof(*n));
        n->id = artex_json_get_i64(rec, "id", 0);
        if (n->id > db->next_id) db->next_id = n->id;
        n->exploration_id = artex_json_get_i64(rec, "exploration_id", 0);
        artex_strlcpy(n->kind, artex_json_get_str(rec, "kind", ""), sizeof(n->kind));
        artex_strlcpy(n->state, artex_json_get_str(rec, "state", ""), sizeof(n->state));
        n->priority = (int)artex_json_get_i64(rec, "priority", 0);
        artex_strlcpy(n->summary, artex_json_get_str(rec, "summary", ""), sizeof(n->summary));
        artex_strlcpy(n->detail, artex_json_get_str(rec, "detail", ""), sizeof(n->detail));
        artex_strlcpy(n->vulnclass, artex_json_get_str(rec, "vulnclass", ""), sizeof(n->vulnclass));
        artex_strlcpy(n->severity, artex_json_get_str(rec, "severity", ""), sizeof(n->severity));
        artex_strlcpy(n->poc, artex_json_get_str(rec, "poc", ""), sizeof(n->poc));
        artex_strlcpy(n->origin, artex_json_get_str(rec, "origin", ""), sizeof(n->origin));
        artex_strlcpy(n->owner, artex_json_get_str(rec, "owner", ""), sizeof(n->owner));
        artex_strlcpy(n->created_at, artex_json_get_str(rec, "created_at", ""), sizeof(n->created_at));
        artex_strlcpy(n->updated_at, n->created_at, sizeof(n->updated_at));
    } else if (strcmp(op, "node_state") == 0) {
        int64_t nid = artex_json_get_i64(rec, "id", 0);
        for (size_t i = 0; i < db->node_count; i++) {
            if (db->nodes[i].id == nid) {
                artex_strlcpy(db->nodes[i].state, artex_json_get_str(rec, "state", ""), sizeof(db->nodes[i].state));
                const char *r = artex_json_get_str(rec, "reason", "");
                if (strcmp(db->nodes[i].state, "deleted") == 0) {
                    artex_strlcpy(db->nodes[i].delete_reason, r, sizeof(db->nodes[i].delete_reason));
                } else if (r[0]) {
                    artex_strlcpy(db->nodes[i].blocked_reason, r, sizeof(db->nodes[i].blocked_reason));
                }
                artex_strlcpy(db->nodes[i].updated_at, artex_json_get_str(rec, "updated_at", ""), sizeof(db->nodes[i].updated_at));
                break;
            }
        }
    } else if (strcmp(op, "edge") == 0 && db->edge_count < ARTEX_MAX_EDGES) {
        artex_exp_edge_t *e = &db->edges[db->edge_count++];
        e->exploration_id = artex_json_get_i64(rec, "exploration_id", 0);
        e->src_id = artex_json_get_i64(rec, "src_id", 0);
        e->dst_id = artex_json_get_i64(rec, "dst_id", 0);
        artex_strlcpy(e->rel, artex_json_get_str(rec, "rel", ""), sizeof(e->rel));
        artex_strlcpy(e->created_at, artex_json_get_str(rec, "created_at", ""), sizeof(e->created_at));
    } else if (strcmp(op, "anchor") == 0 && db->anchor_count < ARTEX_MAX_ANCHORS) {
        db->anchors[db->anchor_count].node_id = artex_json_get_i64(rec, "node_id", 0);
        db->anchors[db->anchor_count].asset_id = artex_json_get_i64(rec, "asset_id", 0);
        db->anchor_count++;
    } else if (strcmp(op, "constraint") == 0 && db->constraint_count < ARTEX_MAX_CONSTRAINTS) {
        artex_constraint_t *c = &db->constraints[db->constraint_count++];
        c->id = artex_json_get_i64(rec, "id", 0);
        if (c->id > db->next_id) db->next_id = c->id;
        c->exploration_id = artex_json_get_i64(rec, "exploration_id", 0);
        artex_strlcpy(c->kind, artex_json_get_str(rec, "kind", ""), sizeof(c->kind));
        artex_strlcpy(c->text, artex_json_get_str(rec, "text", ""), sizeof(c->text));
        artex_strlcpy(c->origin, artex_json_get_str(rec, "origin", ""), sizeof(c->origin));
        artex_strlcpy(c->created_at, artex_json_get_str(rec, "created_at", ""), sizeof(c->created_at));
    } else if (strcmp(op, "task_scope") == 0 && db->task_scope_count < ARTEX_MAX_TASK_SCOPES) {
        artex_task_scope_t *s = &db->task_scopes[db->task_scope_count++];
        s->id = artex_json_get_i64(rec, "id", 0);
        if (s->id > db->next_id) db->next_id = s->id;
        s->exploration_id = artex_json_get_i64(rec, "exploration_id", 0);
        artex_strlcpy(s->kind, artex_json_get_str(rec, "kind", ""), sizeof(s->kind));
        artex_strlcpy(s->value, artex_json_get_str(rec, "value", ""), sizeof(s->value));
        artex_strlcpy(s->source, artex_json_get_str(rec, "source", ""), sizeof(s->source));
        artex_strlcpy(s->reason, artex_json_get_str(rec, "reason", ""), sizeof(s->reason));
    } else if (strcmp(op, "activity") == 0 && db->activity_count < ARTEX_MAX_ACTIVITY) {
        artex_activity_t *a = &db->activities[db->activity_count++];
        memset(a, 0, sizeof(*a));
        a->id = artex_json_get_i64(rec, "id", 0);
        if (a->id > db->next_id) db->next_id = a->id;
        a->exploration_id = artex_json_get_i64(rec, "exploration_id", 0);
        a->node_id = artex_json_get_i64(rec, "node_id", 0);
        artex_strlcpy(a->worker, artex_json_get_str(rec, "worker", ""), sizeof(a->worker));
        artex_strlcpy(a->kind, artex_json_get_str(rec, "kind", ""), sizeof(a->kind));
        artex_strlcpy(a->tool, artex_json_get_str(rec, "tool", ""), sizeof(a->tool));
        a->is_error = artex_json_get_bool(rec, "is_error", false);
        artex_strlcpy(a->summary, artex_json_get_str(rec, "summary", ""), sizeof(a->summary));
        artex_strlcpy(a->detail, artex_json_get_str(rec, "detail", ""), sizeof(a->detail));
        a->input_tokens = (int)artex_json_get_i64(rec, "input_tokens", 0);
        a->output_tokens = (int)artex_json_get_i64(rec, "output_tokens", 0);
        a->cache_read_tokens = (int)artex_json_get_i64(rec, "cache_read_tokens", 0);
        artex_strlcpy(a->created_at, artex_json_get_str(rec, "created_at", ""), sizeof(a->created_at));
    } else if (strcmp(op, "profile") == 0) {
        int64_t pid = artex_json_get_i64(rec, "id", 0);
        if (pid > db->next_id) db->next_id = pid;
        artex_llm_profile_t *p = NULL;
        for (size_t i = 0; i < db->profile_count; i++) {
            if (db->profiles[i].id == pid) { p = &db->profiles[i]; break; }
        }
        if (!p && db->profile_count < ARTEX_MAX_PROFILES) {
            p = &db->profiles[db->profile_count++];
        }
        if (p) {
            memset(p, 0, sizeof(*p));
            p->id = pid;
            artex_strlcpy(p->name, artex_json_get_str(rec, "name", ""), sizeof(p->name));
            artex_strlcpy(p->format, artex_json_get_str(rec, "format", "openai"), sizeof(p->format));
            artex_strlcpy(p->base_url, artex_json_get_str(rec, "base_url", ""), sizeof(p->base_url));
            artex_strlcpy(p->proxy, artex_json_get_str(rec, "proxy", ""), sizeof(p->proxy));
            artex_strlcpy(p->model, artex_json_get_str(rec, "model", ""), sizeof(p->model));
            artex_strlcpy(p->api_key, artex_json_get_str(rec, "api_key", ""), sizeof(p->api_key));
            p->priority = (int)artex_json_get_i64(rec, "priority", 0);
            p->context_window_k = (int)artex_json_get_i64(rec, "context_window_k", 128);
            p->max_tokens = (int)artex_json_get_i64(rec, "max_tokens", 4096);
            p->streaming = artex_json_get_bool(rec, "streaming", false);
            p->is_default = artex_json_get_bool(rec, "is_default", false);
            p->pool_exclude = artex_json_get_bool(rec, "pool_exclude", false);
        }
    } else if (strcmp(op, "profile_active") == 0) {
        int64_t pid = artex_json_get_i64(rec, "id", 0);
        for (size_t i = 0; i < db->profile_count; i++) {
            db->profiles[i].is_default = (db->profiles[i].id == pid);
        }
    } else if (strcmp(op, "intercept_rule") == 0 && db->intercept_rule_count < ARTEX_MAX_INTERCEPT_RULES) {
        artex_intercept_rule_t *r = &db->intercept_rules[db->intercept_rule_count++];
        memset(r, 0, sizeof(*r));
        r->id = artex_json_get_i64(rec, "id", 0);
        if (r->id > db->next_id) db->next_id = r->id;
        artex_strlcpy(r->name, artex_json_get_str(rec, "name", ""), sizeof(r->name));
        artex_strlcpy(r->tool_pattern, artex_json_get_str(rec, "tool_pattern", ""), sizeof(r->tool_pattern));
        artex_strlcpy(r->arg_pattern, artex_json_get_str(rec, "arg_pattern", ""), sizeof(r->arg_pattern));
        r->is_regex = artex_json_get_bool(rec, "is_regex", false);
        artex_strlcpy(r->action, artex_json_get_str(rec, "action", "ask"), sizeof(r->action));
        r->priority = (int)artex_json_get_i64(rec, "priority", 0);
        r->enabled = artex_json_get_bool(rec, "enabled", true);
        r->builtin = artex_json_get_bool(rec, "builtin", false);
        artex_strlcpy(r->message, artex_json_get_str(rec, "message", ""), sizeof(r->message));
    } else if (strcmp(op, "notify_channel") == 0 && db->notify_channel_count < ARTEX_MAX_NOTIFY_CHANNELS) {
        artex_notify_channel_t *n = &db->notify_channels[db->notify_channel_count++];
        n->id = artex_json_get_i64(rec, "id", 0);
        if (n->id > db->next_id) db->next_id = n->id;
        artex_strlcpy(n->name, artex_json_get_str(rec, "name", ""), sizeof(n->name));
        artex_strlcpy(n->kind, artex_json_get_str(rec, "kind", "webhook"), sizeof(n->kind));
        artex_strlcpy(n->url, artex_json_get_str(rec, "url", ""), sizeof(n->url));
        n->enabled = artex_json_get_bool(rec, "enabled", true);
    }

    artex_json_free(rec);
}

static void seed_default_rules(artex_db_t *db) {
    char done[32] = {0};
    if (artex_db_get_setting(db, "builtin_intercept_v1", done, sizeof(done)) && strcmp(done, "1") == 0) {
        return;
    }
    const struct { const char *name; const char *tool; const char *arg; const char *act; int prio; const char *msg; } defs[] = {
        {"builtin_block_rm_rf", "Bash", "rm -rf /", "deny", 1000, "Destructive root filesystem wipe blocked"},
        {"builtin_block_mkfs", "Bash", "mkfs.", "deny", 1000, "Filesystem format blocked"},
        {"builtin_block_dd_dev", "Bash", "dd if=", "deny", 950, "Raw block device write blocked"},
        {"builtin_block_forkbomb", "Bash", ":(){ :|:& };:", "deny", 1000, "Fork bomb blocked"},
        {"builtin_block_pipe_sh", "Bash", "| sh", "deny", 900, "Pipe-to-shell execution blocked"}
    };
    for (size_t i = 0; i < sizeof(defs) / sizeof(defs[0]); i++) {
        artex_intercept_rule_t r;
        memset(&r, 0, sizeof(r));
        artex_strlcpy(r.name, defs[i].name, sizeof(r.name));
        artex_strlcpy(r.tool_pattern, defs[i].tool, sizeof(r.tool_pattern));
        artex_strlcpy(r.arg_pattern, defs[i].arg, sizeof(r.arg_pattern));
        artex_strlcpy(r.action, defs[i].act, sizeof(r.action));
        r.priority = defs[i].prio;
        r.enabled = true;
        r.builtin = true;
        artex_strlcpy(r.message, defs[i].msg, sizeof(r.message));
        artex_db_add_intercept_rule(db, &r);
    }
    artex_db_set_setting(db, "builtin_intercept_v1", "1");
}

static void replay_journal_locked(artex_db_t *db) {
    FILE *f = fopen(db->journal_path, "r");
    if (!f) return;
    char *line = (char *)malloc(16384);
    if (!line) { fclose(f); return; }
    db->suppress_journal = true;
    while (fgets(line, 16384, f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (l > 0) apply_journal_line(db, line, l);
    }
    db->suppress_journal = false;
    free(line);
    fclose(f);
}

int artex_db_open(artex_db_t *db, const char *data_dir) {
    if (!db) return -1;
    memset(db, 0, sizeof(*db));
    pthread_rwlock_init(&db->lock, NULL);
    artex_strlcpy(db->data_dir, (data_dir && data_dir[0]) ? data_dir : "data", sizeof(db->data_dir));
    artex_mkdir_p(db->data_dir);
    snprintf(db->journal_path, sizeof(db->journal_path), "%s/artex.jsonl", db->data_dir);

    db->companies = (artex_company_t *)calloc(ARTEX_MAX_COMPANIES, sizeof(artex_company_t));
    db->company_scopes = (artex_company_scope_t *)calloc(ARTEX_MAX_SCOPES, sizeof(artex_company_scope_t));
    db->assets = (artex_asset_t *)calloc(ARTEX_MAX_ASSETS, sizeof(artex_asset_t));
    db->tasks = (artex_task_t *)calloc(ARTEX_MAX_TASKS, sizeof(artex_task_t));
    db->nodes = (artex_exp_node_t *)calloc(ARTEX_MAX_NODES, sizeof(artex_exp_node_t));
    db->edges = (artex_exp_edge_t *)calloc(ARTEX_MAX_EDGES, sizeof(artex_exp_edge_t));
    db->anchors = (artex_exp_anchor_t *)calloc(ARTEX_MAX_ANCHORS, sizeof(artex_exp_anchor_t));
    db->constraints = (artex_constraint_t *)calloc(ARTEX_MAX_CONSTRAINTS, sizeof(artex_constraint_t));
    db->task_scopes = (artex_task_scope_t *)calloc(ARTEX_MAX_TASK_SCOPES, sizeof(artex_task_scope_t));
    db->activities = (artex_activity_t *)calloc(ARTEX_MAX_ACTIVITY, sizeof(artex_activity_t));
    db->profiles = (artex_llm_profile_t *)calloc(ARTEX_MAX_PROFILES, sizeof(artex_llm_profile_t));
    db->settings = (artex_setting_t *)calloc(ARTEX_MAX_SETTINGS, sizeof(artex_setting_t));
    db->intercept_rules = (artex_intercept_rule_t *)calloc(ARTEX_MAX_INTERCEPT_RULES, sizeof(artex_intercept_rule_t));
    db->intercept_pending = (artex_intercept_pending_t *)calloc(ARTEX_MAX_INTERCEPT_PENDING, sizeof(artex_intercept_pending_t));
    db->audits = (artex_audit_entry_t *)calloc(ARTEX_MAX_AUDIT, sizeof(artex_audit_entry_t));
    db->notify_channels = (artex_notify_channel_t *)calloc(ARTEX_MAX_NOTIFY_CHANNELS, sizeof(artex_notify_channel_t));

    if (!db->companies || !db->assets || !db->tasks || !db->nodes || !db->edges ||
        !db->activities || !db->profiles || !db->settings || !db->intercept_rules) {
        artex_db_close(db);
        return -1;
    }

    replay_journal_locked(db);
    seed_default_rules(db);
    db->revision++;
    return 0;
}

int artex_db_reload(artex_db_t *db) {
    if (!db) return -1;
    pthread_rwlock_wrlock(&db->lock);
    db->next_id = 0;
    db->company_count = 0;
    db->company_scope_count = 0;
    db->asset_count = 0;
    db->task_count = 0;
    db->node_count = 0;
    db->edge_count = 0;
    db->anchor_count = 0;
    db->constraint_count = 0;
    db->task_scope_count = 0;
    db->activity_count = 0;
    db->profile_count = 0;
    db->setting_count = 0;
    db->intercept_rule_count = 0;
    db->intercept_pending_count = 0;
    db->audit_count = 0;
    db->notify_channel_count = 0;
    replay_journal_locked(db);
    db->revision++;
    pthread_rwlock_unlock(&db->lock);
    return 0;
}

void artex_db_close(artex_db_t *db) {
    if (!db) return;
    pthread_rwlock_destroy(&db->lock);
    free(db->companies);
    free(db->company_scopes);
    free(db->assets);
    free(db->tasks);
    free(db->nodes);
    free(db->edges);
    free(db->anchors);
    free(db->constraints);
    free(db->task_scopes);
    free(db->activities);
    free(db->profiles);
    free(db->settings);
    free(db->intercept_rules);
    free(db->intercept_pending);
    free(db->audits);
    free(db->notify_channels);
    memset(db, 0, sizeof(*db));
}

uint64_t artex_db_revision(artex_db_t *db) {
    if (!db) return 0;
    pthread_rwlock_rdlock(&db->lock);
    uint64_t r = db->revision;
    pthread_rwlock_unlock(&db->lock);
    return r;
}

int artex_db_set_setting(artex_db_t *db, const char *key, const char *value) {
    if (!db || !key || !key[0]) return -1;
    if (!value) value = "";
    pthread_rwlock_wrlock(&db->lock);
    bool found = false;
    for (size_t i = 0; i < db->setting_count; i++) {
        if (strcmp(db->settings[i].key, key) == 0) {
            artex_strlcpy(db->settings[i].value, value, sizeof(db->settings[i].value));
            found = true;
            break;
        }
    }
    if (!found) {
        if (db->setting_count >= ARTEX_MAX_SETTINGS) {
            pthread_rwlock_unlock(&db->lock);
            return -1;
        }
        artex_strlcpy(db->settings[db->setting_count].key, key, sizeof(db->settings[0].key));
        artex_strlcpy(db->settings[db->setting_count].value, value, sizeof(db->settings[0].value));
        db->setting_count++;
    }
    db->revision++;
    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("setting"));
    artex_json_obj_set(rec, "key", artex_json_new_string(key));
    artex_json_obj_set(rec, "value", artex_json_new_string(value));
    journal_append(db, rec);
    artex_json_free(rec);
    pthread_rwlock_unlock(&db->lock);
    return 0;
}

bool artex_db_get_setting(artex_db_t *db, const char *key, char *out, size_t out_sz) {
    if (!db || !key) return false;
    pthread_rwlock_rdlock(&db->lock);
    bool ok = false;
    for (size_t i = 0; i < db->setting_count; i++) {
        if (strcmp(db->settings[i].key, key) == 0) {
            if (out && out_sz > 0) artex_strlcpy(out, db->settings[i].value, out_sz);
            ok = true;
            break;
        }
    }
    pthread_rwlock_unlock(&db->lock);
    return ok;
}

int64_t artex_db_create_company(artex_db_t *db, const char *name) {
    if (!db || !name || !name[0]) return 0;
    pthread_rwlock_wrlock(&db->lock);
    char nkey[128];
    size_t o = 0;
    for (const char *p = name; *p && o + 1 < sizeof(nkey); p++) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c)) nkey[o++] = (char)tolower(c);
    }
    nkey[o] = '\0';
    for (size_t i = 0; i < db->company_count; i++) {
        if (strcmp(db->companies[i].nkey, nkey) == 0) {
            int64_t id = db->companies[i].id;
            pthread_rwlock_unlock(&db->lock);
            return id;
        }
    }
    if (db->company_count >= ARTEX_MAX_COMPANIES) {
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }
    artex_company_t *c = &db->companies[db->company_count++];
    c->id = next_id_locked(db);
    artex_strlcpy(c->name, name, sizeof(c->name));
    artex_strlcpy(c->nkey, nkey, sizeof(c->nkey));
    artex_now_iso8601(c->created_at, sizeof(c->created_at));
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("company"));
    artex_json_obj_set(rec, "id", artex_json_new_number((double)c->id));
    artex_json_obj_set(rec, "name", artex_json_new_string(c->name));
    artex_json_obj_set(rec, "nkey", artex_json_new_string(c->nkey));
    artex_json_obj_set(rec, "created_at", artex_json_new_string(c->created_at));
    journal_append(db, rec);
    artex_json_free(rec);

    int64_t id = c->id;
    pthread_rwlock_unlock(&db->lock);
    return id;
}

int64_t artex_db_add_company_scope(artex_db_t *db, int64_t company_id, const char *kind,
                                   const char *raw, const char *reason) {
    if (!db || company_id <= 0 || !kind || !raw) return 0;
    pthread_rwlock_wrlock(&db->lock);
    if (db->company_scope_count >= ARTEX_MAX_SCOPES) {
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }
    artex_company_scope_t *s = &db->company_scopes[db->company_scope_count++];
    s->id = next_id_locked(db);
    s->company_id = company_id;
    artex_strlcpy(s->kind, kind, sizeof(s->kind));
    artex_strlcpy(s->raw, raw, sizeof(s->raw));
    artex_strlcpy(s->value, raw, sizeof(s->value));
    artex_strlcpy(s->reason, reason ? reason : "", sizeof(s->reason));
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("company_scope"));
    artex_json_obj_set(rec, "id", artex_json_new_number((double)s->id));
    artex_json_obj_set(rec, "company_id", artex_json_new_number((double)s->company_id));
    artex_json_obj_set(rec, "kind", artex_json_new_string(s->kind));
    artex_json_obj_set(rec, "raw", artex_json_new_string(s->raw));
    artex_json_obj_set(rec, "value", artex_json_new_string(s->value));
    artex_json_obj_set(rec, "reason", artex_json_new_string(s->reason));
    journal_append(db, rec);
    artex_json_free(rec);

    int64_t id = s->id;
    pthread_rwlock_unlock(&db->lock);
    return id;
}

int64_t artex_db_upsert_asset(artex_db_t *db, const artex_asset_t *in, int64_t owner_exp_node_id, int64_t task_id) {
    if (!db || !in || !in->type[0]) return 0;
    pthread_rwlock_wrlock(&db->lock);
    int64_t id = find_or_insert_asset_locked(db, in, owner_exp_node_id, task_id, true);
    pthread_rwlock_unlock(&db->lock);
    return id;
}

static bool asset_matches_token(const artex_asset_t *a, const char *tok) {
    if (!tok || !tok[0]) return true;
    const char *eq = strchr(tok, '=');
    const char *col = strchr(tok, ':');
    const char *sep = (eq && (!col || eq < col)) ? eq : col;
    if (sep) {
        char k[32];
        size_t kl = (size_t)(sep - tok);
        if (kl >= sizeof(k)) kl = sizeof(k) - 1;
        memcpy(k, tok, kl);
        k[kl] = '\0';
        const char *v = sep + 1;
        if (strcasecmp(k, "type") == 0) return strcasecmp(a->type, v) == 0;
        if (strcasecmp(k, "domain") == 0) return contains_ci(a->domain, v) || contains_ci(a->root_domain, v);
        if (strcasecmp(k, "ip") == 0) return contains_ci(a->ip, v);
        if (strcasecmp(k, "port") == 0) return a->port == atoi(v);
        if (strcasecmp(k, "status") == 0) return a->status_code == atoi(v);
        if (strcasecmp(k, "tech") == 0 || strcasecmp(k, "technology") == 0) return contains_ci(a->technologies, v);
        if (strcasecmp(k, "url") == 0) return contains_ci(a->url, v);
        if (strcasecmp(k, "title") == 0) return contains_ci(a->page_title, v);
        if (strcasecmp(k, "service") == 0) return contains_ci(a->service_name, v);
    }
    return contains_ci(a->domain, tok) || contains_ci(a->ip, tok) || contains_ci(a->url, tok) ||
           contains_ci(a->page_title, tok) || contains_ci(a->technologies, tok) ||
           contains_ci(a->service_name, tok);
}

size_t artex_db_search_assets_dsl(artex_db_t *db, const char *dsl, artex_asset_t *out, size_t max_out) {
    if (!db || !out || max_out == 0) return 0;
    char copy[512] = {0};
    if (dsl) artex_strlcpy(copy, dsl, sizeof(copy));

    char *tokens[16];
    size_t ntok = 0;
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, " \t\n\r", &saveptr); tok && ntok < 16; tok = strtok_r(NULL, " \t\n\r", &saveptr)) {
        if (strcasecmp(tok, "AND") == 0) continue;
        tokens[ntok++] = tok;
    }

    pthread_rwlock_rdlock(&db->lock);
    size_t count = 0;
    for (size_t i = 0; i < db->asset_count && count < max_out; i++) {
        bool match = true;
        for (size_t t = 0; t < ntok; t++) {
            if (!asset_matches_token(&db->assets[i], tokens[t])) {
                match = false;
                break;
            }
        }
        if (match) out[count++] = db->assets[i];
    }
    pthread_rwlock_unlock(&db->lock);
    return count;
}

static int64_t add_node_locked(artex_db_t *db, int64_t exp_id, const char *kind, const char *state,
                               int priority, const char *summary, const char *detail,
                               const char *vulnclass, const char *severity, const char *poc,
                               const char *origin, const char *owner, bool write_journal) {
    if (db->node_count >= ARTEX_MAX_NODES) return 0;
    artex_exp_node_t *n = &db->nodes[db->node_count++];
    memset(n, 0, sizeof(*n));
    n->id = next_id_locked(db);
    n->exploration_id = exp_id;
    artex_strlcpy(n->kind, kind ? kind : "fact", sizeof(n->kind));
    artex_strlcpy(n->state, state ? state : "confirmed", sizeof(n->state));
    n->priority = priority;
    artex_utf8_clean(summary ? summary : "", n->summary, sizeof(n->summary));
    artex_utf8_clean(detail ? detail : "", n->detail, sizeof(n->detail));
    artex_strlcpy(n->vulnclass, vulnclass ? vulnclass : "", sizeof(n->vulnclass));
    artex_strlcpy(n->severity, severity ? severity : "", sizeof(n->severity));
    artex_utf8_clean(poc ? poc : "", n->poc, sizeof(n->poc));
    artex_strlcpy(n->origin, origin ? origin : "", sizeof(n->origin));
    artex_strlcpy(n->owner, owner ? owner : "", sizeof(n->owner));
    artex_now_iso8601(n->created_at, sizeof(n->created_at));
    artex_strlcpy(n->updated_at, n->created_at, sizeof(n->updated_at));
    db->revision++;

    if (write_journal) {
        artex_json_val_t *rec = artex_json_new_object();
        artex_json_obj_set(rec, "op", artex_json_new_string("node"));
        artex_json_obj_set(rec, "id", artex_json_new_number((double)n->id));
        artex_json_obj_set(rec, "exploration_id", artex_json_new_number((double)n->exploration_id));
        artex_json_obj_set(rec, "kind", artex_json_new_string(n->kind));
        artex_json_obj_set(rec, "state", artex_json_new_string(n->state));
        artex_json_obj_set(rec, "priority", artex_json_new_number((double)n->priority));
        artex_json_obj_set(rec, "summary", artex_json_new_string(n->summary));
        artex_json_obj_set(rec, "detail", artex_json_new_string(n->detail));
        artex_json_obj_set(rec, "vulnclass", artex_json_new_string(n->vulnclass));
        artex_json_obj_set(rec, "severity", artex_json_new_string(n->severity));
        artex_json_obj_set(rec, "poc", artex_json_new_string(n->poc));
        artex_json_obj_set(rec, "origin", artex_json_new_string(n->origin));
        artex_json_obj_set(rec, "owner", artex_json_new_string(n->owner));
        artex_json_obj_set(rec, "created_at", artex_json_new_string(n->created_at));
        journal_append(db, rec);
        artex_json_free(rec);
    }
    return n->id;
}

int64_t artex_db_create_task(artex_db_t *db, const char *name, const char *description,
                             const char *goal, int timeout_sec, int heartbeat_sec, bool coverage_enabled) {
    if (!db || !goal || !goal[0]) return 0;
    pthread_rwlock_wrlock(&db->lock);
    if (db->task_count >= ARTEX_MAX_TASKS) {
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }
    artex_task_t *t = &db->tasks[db->task_count++];
    memset(t, 0, sizeof(*t));
    t->id = next_id_locked(db);
    artex_utf8_clean((name && name[0]) ? name : goal, t->name, sizeof(t->name));
    artex_utf8_clean(description ? description : "", t->description, sizeof(t->description));
    artex_utf8_clean(goal, t->goal, sizeof(t->goal));
    artex_strlcpy(t->status, "running", sizeof(t->status));
    t->timeout_seconds = timeout_sec > 0 ? timeout_sec : 0;
    t->plan_heartbeat_seconds = (heartbeat_sec >= ARTEX_MIN_HEARTBEAT_SEC) ? heartbeat_sec : ARTEX_MIN_HEARTBEAT_SEC;
    t->coverage_enabled = coverage_enabled;
    t->created_unix = (int64_t)time(NULL);
    artex_now_iso8601(t->created_at, sizeof(t->created_at));
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("task"));
    artex_json_obj_set(rec, "id", artex_json_new_number((double)t->id));
    artex_json_obj_set(rec, "name", artex_json_new_string(t->name));
    artex_json_obj_set(rec, "description", artex_json_new_string(t->description));
    artex_json_obj_set(rec, "goal", artex_json_new_string(t->goal));
    artex_json_obj_set(rec, "status", artex_json_new_string(t->status));
    artex_json_obj_set(rec, "paused", artex_json_new_bool(t->paused));
    artex_json_obj_set(rec, "timeout_seconds", artex_json_new_number((double)t->timeout_seconds));
    artex_json_obj_set(rec, "plan_heartbeat_seconds", artex_json_new_number((double)t->plan_heartbeat_seconds));
    artex_json_obj_set(rec, "coverage_enabled", artex_json_new_bool(t->coverage_enabled));
    artex_json_obj_set(rec, "created_unix", artex_json_new_number((double)t->created_unix));
    artex_json_obj_set(rec, "created_at", artex_json_new_string(t->created_at));
    journal_append(db, rec);
    artex_json_free(rec);

    /* Automatically create root 'begin' exploration node for this task */
    add_node_locked(db, t->id, "begin", "open", 0, t->name, t->goal, "", "", "", "system", "system", true);

    int64_t id = t->id;
    pthread_rwlock_unlock(&db->lock);
    return id;
}

bool artex_db_get_task(artex_db_t *db, int64_t task_id, artex_task_t *out) {
    if (!db || !out) return false;
    pthread_rwlock_rdlock(&db->lock);
    bool found = false;
    for (size_t i = 0; i < db->task_count; i++) {
        if (db->tasks[i].id == task_id) {
            *out = db->tasks[i];
            found = true;
            break;
        }
    }
    pthread_rwlock_unlock(&db->lock);
    return found;
}

int artex_db_set_task_status(artex_db_t *db, int64_t task_id, const char *status, bool paused) {
    if (!db || !status) return -1;
    pthread_rwlock_wrlock(&db->lock);
    int rc = -1;
    for (size_t i = 0; i < db->task_count; i++) {
        if (db->tasks[i].id == task_id) {
            artex_strlcpy(db->tasks[i].status, status, sizeof(db->tasks[i].status));
            db->tasks[i].paused = paused;
            if (strcmp(status, "done") == 0 || strcmp(status, "failed") == 0 || strcmp(status, "timeout") == 0) {
                artex_now_iso8601(db->tasks[i].completed_at, sizeof(db->tasks[i].completed_at));
            }
            db->revision++;
            artex_json_val_t *rec = artex_json_new_object();
            artex_json_obj_set(rec, "op", artex_json_new_string("task_status"));
            artex_json_obj_set(rec, "id", artex_json_new_number((double)task_id));
            artex_json_obj_set(rec, "status", artex_json_new_string(status));
            artex_json_obj_set(rec, "paused", artex_json_new_bool(paused));
            artex_json_obj_set(rec, "completed_at", artex_json_new_string(db->tasks[i].completed_at));
            journal_append(db, rec);
            artex_json_free(rec);
            rc = 0;
            break;
        }
    }
    pthread_rwlock_unlock(&db->lock);
    return rc;
}

int artex_db_bump_task_round(artex_db_t *db, int64_t task_id) {
    if (!db) return -1;
    pthread_rwlock_wrlock(&db->lock);
    int64_t r = 0;
    for (size_t i = 0; i < db->task_count; i++) {
        if (db->tasks[i].id == task_id) {
            db->tasks[i].round_no++;
            r = db->tasks[i].round_no;
            break;
        }
    }
    pthread_rwlock_unlock(&db->lock);
    return (int)r;
}

int64_t artex_db_add_node(artex_db_t *db, int64_t exp_id, const char *kind, const char *state,
                          int priority, const char *summary, const char *detail,
                          const char *origin, const char *owner) {
    if (!db) return 0;
    pthread_rwlock_wrlock(&db->lock);
    int64_t id = add_node_locked(db, exp_id, kind, state, priority, summary, detail, "", "", "", origin, owner, true);
    pthread_rwlock_unlock(&db->lock);
    return id;
}

int64_t artex_db_add_finding(artex_db_t *db, int64_t exp_id, const char *summary, const char *detail,
                             const char *vulnclass, const char *severity, const char *poc, const char *owner) {
    if (!db) return 0;
    pthread_rwlock_wrlock(&db->lock);
    int64_t id = add_node_locked(db, exp_id, "finding", "confirmed", 10, summary, detail,
                                 vulnclass, severity ? severity : "medium", poc, "worker", owner, true);
    pthread_rwlock_unlock(&db->lock);
    return id;
}

int artex_db_update_node_state(artex_db_t *db, int64_t node_id, const char *new_state, const char *reason) {
    if (!db || !new_state) return -1;
    pthread_rwlock_wrlock(&db->lock);
    int rc = -1;
    for (size_t i = 0; i < db->node_count; i++) {
        if (db->nodes[i].id == node_id) {
            artex_strlcpy(db->nodes[i].state, new_state, sizeof(db->nodes[i].state));
            if (reason && reason[0]) {
                if (strcmp(new_state, "deleted") == 0) {
                    artex_strlcpy(db->nodes[i].delete_reason, reason, sizeof(db->nodes[i].delete_reason));
                } else {
                    artex_strlcpy(db->nodes[i].blocked_reason, reason, sizeof(db->nodes[i].blocked_reason));
                }
            }
            artex_now_iso8601(db->nodes[i].updated_at, sizeof(db->nodes[i].updated_at));
            db->revision++;

            artex_json_val_t *rec = artex_json_new_object();
            artex_json_obj_set(rec, "op", artex_json_new_string("node_state"));
            artex_json_obj_set(rec, "id", artex_json_new_number((double)node_id));
            artex_json_obj_set(rec, "state", artex_json_new_string(new_state));
            artex_json_obj_set(rec, "reason", artex_json_new_string(reason ? reason : ""));
            artex_json_obj_set(rec, "updated_at", artex_json_new_string(db->nodes[i].updated_at));
            journal_append(db, rec);
            artex_json_free(rec);
            rc = 0;
            break;
        }
    }
    pthread_rwlock_unlock(&db->lock);
    return rc;
}

int artex_db_claim_next_intent(artex_db_t *db, int64_t exp_id, const char *worker_name, artex_exp_node_t *out) {
    if (!db || !out) return 0;
    pthread_rwlock_wrlock(&db->lock);
    int best = -1;
    for (size_t i = 0; i < db->node_count; i++) {
        const artex_exp_node_t *n = &db->nodes[i];
        if (n->exploration_id == exp_id && strcmp(n->kind, "intent") == 0 && strcmp(n->state, "open") == 0) {
            if (best < 0 || n->priority > db->nodes[best].priority) {
                best = (int)i;
            }
        }
    }
    if (best < 0) {
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }
    artex_strlcpy(db->nodes[best].state, "running", sizeof(db->nodes[best].state));
    if (worker_name) artex_strlcpy(db->nodes[best].owner, worker_name, sizeof(db->nodes[best].owner));
    artex_now_iso8601(db->nodes[best].updated_at, sizeof(db->nodes[best].updated_at));
    *out = db->nodes[best];
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("node_state"));
    artex_json_obj_set(rec, "id", artex_json_new_number((double)out->id));
    artex_json_obj_set(rec, "state", artex_json_new_string("running"));
    artex_json_obj_set(rec, "updated_at", artex_json_new_string(out->updated_at));
    journal_append(db, rec);
    artex_json_free(rec);

    pthread_rwlock_unlock(&db->lock);
    return 1;
}

int artex_db_reset_running_intents(artex_db_t *db, int64_t exp_id) {
    if (!db) return 0;
    pthread_rwlock_wrlock(&db->lock);
    int cnt = 0;
    for (size_t i = 0; i < db->node_count; i++) {
        if (db->nodes[i].exploration_id == exp_id &&
            strcmp(db->nodes[i].kind, "intent") == 0 &&
            strcmp(db->nodes[i].state, "running") == 0) {
            artex_strlcpy(db->nodes[i].state, "open", sizeof(db->nodes[i].state));
            cnt++;
        }
    }
    if (cnt > 0) db->revision++;
    pthread_rwlock_unlock(&db->lock);
    return cnt;
}

int artex_db_add_edge(artex_db_t *db, int64_t exp_id, int64_t src_id, int64_t dst_id, const char *rel) {
    if (!db || src_id <= 0 || dst_id <= 0 || src_id == dst_id || !rel) return -1;
    pthread_rwlock_wrlock(&db->lock);
    for (size_t i = 0; i < db->edge_count; i++) {
        if (db->edges[i].exploration_id == exp_id && db->edges[i].src_id == src_id &&
            db->edges[i].dst_id == dst_id && strcmp(db->edges[i].rel, rel) == 0) {
            pthread_rwlock_unlock(&db->lock);
            return 0;
        }
    }
    if (db->edge_count >= ARTEX_MAX_EDGES) {
        pthread_rwlock_unlock(&db->lock);
        return -1;
    }
    artex_exp_edge_t *e = &db->edges[db->edge_count++];
    e->exploration_id = exp_id;
    e->src_id = src_id;
    e->dst_id = dst_id;
    artex_strlcpy(e->rel, rel, sizeof(e->rel));
    artex_now_iso8601(e->created_at, sizeof(e->created_at));
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("edge"));
    artex_json_obj_set(rec, "exploration_id", artex_json_new_number((double)exp_id));
    artex_json_obj_set(rec, "src_id", artex_json_new_number((double)src_id));
    artex_json_obj_set(rec, "dst_id", artex_json_new_number((double)dst_id));
    artex_json_obj_set(rec, "rel", artex_json_new_string(rel));
    artex_json_obj_set(rec, "created_at", artex_json_new_string(e->created_at));
    journal_append(db, rec);
    artex_json_free(rec);

    pthread_rwlock_unlock(&db->lock);
    return 0;
}

int artex_db_add_anchor(artex_db_t *db, int64_t node_id, int64_t asset_id) {
    if (!db || node_id <= 0 || asset_id <= 0) return -1;
    pthread_rwlock_wrlock(&db->lock);
    for (size_t i = 0; i < db->anchor_count; i++) {
        if (db->anchors[i].node_id == node_id && db->anchors[i].asset_id == asset_id) {
            pthread_rwlock_unlock(&db->lock);
            return 0;
        }
    }
    if (db->anchor_count >= ARTEX_MAX_ANCHORS) {
        pthread_rwlock_unlock(&db->lock);
        return -1;
    }
    db->anchors[db->anchor_count].node_id = node_id;
    db->anchors[db->anchor_count].asset_id = asset_id;
    db->anchor_count++;
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("anchor"));
    artex_json_obj_set(rec, "node_id", artex_json_new_number((double)node_id));
    artex_json_obj_set(rec, "asset_id", artex_json_new_number((double)asset_id));
    journal_append(db, rec);
    artex_json_free(rec);

    pthread_rwlock_unlock(&db->lock);
    return 0;
}

int64_t artex_db_add_constraint(artex_db_t *db, int64_t exp_id, const char *kind, const char *text, const char *origin) {
    if (!db || !kind || !text) return 0;
    pthread_rwlock_wrlock(&db->lock);
    if (db->constraint_count >= ARTEX_MAX_CONSTRAINTS) {
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }
    artex_constraint_t *c = &db->constraints[db->constraint_count++];
    c->id = next_id_locked(db);
    c->exploration_id = exp_id;
    artex_strlcpy(c->kind, kind, sizeof(c->kind));
    artex_utf8_clean(text, c->text, sizeof(c->text));
    artex_strlcpy(c->origin, origin ? origin : "human", sizeof(c->origin));
    artex_now_iso8601(c->created_at, sizeof(c->created_at));
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("constraint"));
    artex_json_obj_set(rec, "id", artex_json_new_number((double)c->id));
    artex_json_obj_set(rec, "exploration_id", artex_json_new_number((double)exp_id));
    artex_json_obj_set(rec, "kind", artex_json_new_string(c->kind));
    artex_json_obj_set(rec, "text", artex_json_new_string(c->text));
    artex_json_obj_set(rec, "origin", artex_json_new_string(c->origin));
    artex_json_obj_set(rec, "created_at", artex_json_new_string(c->created_at));
    journal_append(db, rec);
    artex_json_free(rec);

    int64_t id = c->id;
    pthread_rwlock_unlock(&db->lock);
    return id;
}

int64_t artex_db_add_task_scope(artex_db_t *db, int64_t exp_id, const char *kind, const char *value,
                                const char *source, const char *reason) {
    if (!db || !kind || !value) return 0;
    pthread_rwlock_wrlock(&db->lock);
    if (db->task_scope_count >= ARTEX_MAX_TASK_SCOPES) {
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }
    artex_task_scope_t *s = &db->task_scopes[db->task_scope_count++];
    s->id = next_id_locked(db);
    s->exploration_id = exp_id;
    artex_strlcpy(s->kind, kind, sizeof(s->kind));
    artex_strlcpy(s->value, value, sizeof(s->value));
    artex_strlcpy(s->source, source ? source : "manual", sizeof(s->source));
    artex_strlcpy(s->reason, reason ? reason : "", sizeof(s->reason));
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("task_scope"));
    artex_json_obj_set(rec, "id", artex_json_new_number((double)s->id));
    artex_json_obj_set(rec, "exploration_id", artex_json_new_number((double)exp_id));
    artex_json_obj_set(rec, "kind", artex_json_new_string(s->kind));
    artex_json_obj_set(rec, "value", artex_json_new_string(s->value));
    artex_json_obj_set(rec, "source", artex_json_new_string(s->source));
    artex_json_obj_set(rec, "reason", artex_json_new_string(s->reason));
    journal_append(db, rec);
    artex_json_free(rec);

    int64_t id = s->id;
    pthread_rwlock_unlock(&db->lock);
    return id;
}

int64_t artex_db_add_activity(artex_db_t *db, const artex_activity_t *act) {
    if (!db || !act) return 0;
    pthread_rwlock_wrlock(&db->lock);
    if (db->activity_count >= ARTEX_MAX_ACTIVITY) {
        /* Shift ring-like oldest half out to prevent overflow */
        size_t keep = ARTEX_MAX_ACTIVITY / 2;
        memmove(db->activities, db->activities + (db->activity_count - keep), keep * sizeof(artex_activity_t));
        db->activity_count = keep;
    }
    artex_activity_t *a = &db->activities[db->activity_count++];
    *a = *act;
    a->id = next_id_locked(db);
    if (!a->created_at[0]) artex_now_iso8601(a->created_at, sizeof(a->created_at));
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("activity"));
    artex_json_obj_set(rec, "id", artex_json_new_number((double)a->id));
    artex_json_obj_set(rec, "exploration_id", artex_json_new_number((double)a->exploration_id));
    artex_json_obj_set(rec, "node_id", artex_json_new_number((double)a->node_id));
    artex_json_obj_set(rec, "worker", artex_json_new_string(a->worker));
    artex_json_obj_set(rec, "kind", artex_json_new_string(a->kind));
    artex_json_obj_set(rec, "tool", artex_json_new_string(a->tool));
    artex_json_obj_set(rec, "is_error", artex_json_new_bool(a->is_error));
    artex_json_obj_set(rec, "summary", artex_json_new_string(a->summary));
    artex_json_obj_set(rec, "detail", artex_json_new_string(a->detail));
    artex_json_obj_set(rec, "input_tokens", artex_json_new_number((double)a->input_tokens));
    artex_json_obj_set(rec, "output_tokens", artex_json_new_number((double)a->output_tokens));
    artex_json_obj_set(rec, "cache_read_tokens", artex_json_new_number((double)a->cache_read_tokens));
    artex_json_obj_set(rec, "created_at", artex_json_new_string(a->created_at));
    journal_append(db, rec);
    artex_json_free(rec);

    int64_t id = a->id;
    pthread_rwlock_unlock(&db->lock);
    return id;
}

int64_t artex_db_save_profile(artex_db_t *db, const artex_llm_profile_t *prof) {
    if (!db || !prof || !prof->name[0]) return 0;
    pthread_rwlock_wrlock(&db->lock);
    artex_llm_profile_t *dst = NULL;
    for (size_t i = 0; i < db->profile_count; i++) {
        if ((prof->id > 0 && db->profiles[i].id == prof->id) ||
            strcmp(db->profiles[i].name, prof->name) == 0) {
            dst = &db->profiles[i];
            break;
        }
    }
    if (!dst) {
        if (db->profile_count >= ARTEX_MAX_PROFILES) {
            pthread_rwlock_unlock(&db->lock);
            return 0;
        }
        dst = &db->profiles[db->profile_count++];
        memset(dst, 0, sizeof(*dst));
        dst->id = next_id_locked(db);
    }
    int64_t keep_id = dst->id;
    *dst = *prof;
    dst->id = keep_id;
    if (dst->is_default) {
        for (size_t i = 0; i < db->profile_count; i++) {
            if (db->profiles[i].id != keep_id) db->profiles[i].is_default = false;
        }
    }
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("profile"));
    artex_json_obj_set(rec, "id", artex_json_new_number((double)dst->id));
    artex_json_obj_set(rec, "name", artex_json_new_string(dst->name));
    artex_json_obj_set(rec, "format", artex_json_new_string(dst->format));
    artex_json_obj_set(rec, "base_url", artex_json_new_string(dst->base_url));
    artex_json_obj_set(rec, "proxy", artex_json_new_string(dst->proxy));
    artex_json_obj_set(rec, "model", artex_json_new_string(dst->model));
    artex_json_obj_set(rec, "api_key", artex_json_new_string(dst->api_key));
    artex_json_obj_set(rec, "priority", artex_json_new_number((double)dst->priority));
    artex_json_obj_set(rec, "context_window_k", artex_json_new_number((double)dst->context_window_k));
    artex_json_obj_set(rec, "max_tokens", artex_json_new_number((double)dst->max_tokens));
    artex_json_obj_set(rec, "streaming", artex_json_new_bool(dst->streaming));
    artex_json_obj_set(rec, "is_default", artex_json_new_bool(dst->is_default));
    artex_json_obj_set(rec, "pool_exclude", artex_json_new_bool(dst->pool_exclude));
    journal_append(db, rec);
    artex_json_free(rec);

    pthread_rwlock_unlock(&db->lock);
    return keep_id;
}

int artex_db_set_active_profile(artex_db_t *db, int64_t profile_id) {
    if (!db) return -1;
    pthread_rwlock_wrlock(&db->lock);
    int rc = -1;
    for (size_t i = 0; i < db->profile_count; i++) {
        if (db->profiles[i].id == profile_id) {
            rc = 0;
        }
        db->profiles[i].is_default = (db->profiles[i].id == profile_id);
    }
    if (rc == 0) {
        artex_json_val_t *rec = artex_json_new_object();
        artex_json_obj_set(rec, "op", artex_json_new_string("profile_active"));
        artex_json_obj_set(rec, "id", artex_json_new_number((double)profile_id));
        journal_append(db, rec);
        artex_json_free(rec);
    }
    pthread_rwlock_unlock(&db->lock);
    return rc;
}

bool artex_db_get_active_profile(artex_db_t *db, artex_llm_profile_t *out) {
    if (!db || !out) return false;
    pthread_rwlock_rdlock(&db->lock);
    bool found = false;
    for (size_t i = 0; i < db->profile_count; i++) {
        if (db->profiles[i].is_default) {
            *out = db->profiles[i];
            found = true;
            break;
        }
    }
    if (!found && db->profile_count > 0) {
        *out = db->profiles[0];
        found = true;
    }
    pthread_rwlock_unlock(&db->lock);
    return found;
}

int64_t artex_db_add_intercept_rule(artex_db_t *db, const artex_intercept_rule_t *rule) {
    if (!db || !rule || !rule->name[0]) return 0;
    pthread_rwlock_wrlock(&db->lock);
    for (size_t i = 0; i < db->intercept_rule_count; i++) {
        if (strcmp(db->intercept_rules[i].name, rule->name) == 0) {
            int64_t id = db->intercept_rules[i].id;
            pthread_rwlock_unlock(&db->lock);
            return id;
        }
    }
    if (db->intercept_rule_count >= ARTEX_MAX_INTERCEPT_RULES) {
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }
    artex_intercept_rule_t *r = &db->intercept_rules[db->intercept_rule_count++];
    *r = *rule;
    r->id = next_id_locked(db);
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("intercept_rule"));
    artex_json_obj_set(rec, "id", artex_json_new_number((double)r->id));
    artex_json_obj_set(rec, "name", artex_json_new_string(r->name));
    artex_json_obj_set(rec, "tool_pattern", artex_json_new_string(r->tool_pattern));
    artex_json_obj_set(rec, "arg_pattern", artex_json_new_string(r->arg_pattern));
    artex_json_obj_set(rec, "is_regex", artex_json_new_bool(r->is_regex));
    artex_json_obj_set(rec, "action", artex_json_new_string(r->action));
    artex_json_obj_set(rec, "priority", artex_json_new_number((double)r->priority));
    artex_json_obj_set(rec, "enabled", artex_json_new_bool(r->enabled));
    artex_json_obj_set(rec, "builtin", artex_json_new_bool(r->builtin));
    artex_json_obj_set(rec, "message", artex_json_new_string(r->message));
    journal_append(db, rec);
    artex_json_free(rec);

    int64_t id = r->id;
    pthread_rwlock_unlock(&db->lock);
    return id;
}

int64_t artex_db_create_intercept_pending(artex_db_t *db, int64_t task_id, const char *tool,
                                          const char *input_json, const char *rule_name) {
    if (!db) return 0;
    pthread_rwlock_wrlock(&db->lock);
    if (db->intercept_pending_count >= ARTEX_MAX_INTERCEPT_PENDING) {
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }
    artex_intercept_pending_t *p = &db->intercept_pending[db->intercept_pending_count++];
    memset(p, 0, sizeof(*p));
    p->id = next_id_locked(db);
    p->task_id = task_id;
    artex_strlcpy(p->tool, tool ? tool : "", sizeof(p->tool));
    artex_strlcpy(p->input_json, input_json ? input_json : "", sizeof(p->input_json));
    artex_strlcpy(p->rule_name, rule_name ? rule_name : "", sizeof(p->rule_name));
    artex_strlcpy(p->status, "pending", sizeof(p->status));
    artex_now_iso8601(p->created_at, sizeof(p->created_at));
    db->revision++;
    int64_t id = p->id;
    pthread_rwlock_unlock(&db->lock);
    return id;
}

int artex_db_decide_intercept_pending(artex_db_t *db, int64_t pending_id, const char *status, const char *reason) {
    if (!db || !status) return -1;
    pthread_rwlock_wrlock(&db->lock);
    int rc = -1;
    for (size_t i = 0; i < db->intercept_pending_count; i++) {
        if (db->intercept_pending[i].id == pending_id) {
            artex_strlcpy(db->intercept_pending[i].status, status, sizeof(db->intercept_pending[i].status));
            artex_strlcpy(db->intercept_pending[i].reason, reason ? reason : "", sizeof(db->intercept_pending[i].reason));
            db->revision++;
            rc = 0;
            break;
        }
    }
    pthread_rwlock_unlock(&db->lock);
    return rc;
}

int64_t artex_db_add_audit(artex_db_t *db, const char *tool, const char *action, const char *reason, const char *cmd) {
    if (!db) return 0;
    pthread_rwlock_wrlock(&db->lock);
    if (db->audit_count >= ARTEX_MAX_AUDIT) {
        size_t keep = ARTEX_MAX_AUDIT / 2;
        memmove(db->audits, db->audits + (db->audit_count - keep), keep * sizeof(artex_audit_entry_t));
        db->audit_count = keep;
    }
    artex_audit_entry_t *a = &db->audits[db->audit_count++];
    a->id = next_id_locked(db);
    a->ts = (int64_t)time(NULL);
    artex_strlcpy(a->tool, tool ? tool : "", sizeof(a->tool));
    artex_strlcpy(a->action, action ? action : "allow", sizeof(a->action));
    artex_strlcpy(a->reason, reason ? reason : "", sizeof(a->reason));
    artex_strlcpy(a->command, cmd ? cmd : "", sizeof(a->command));
    int64_t id = a->id;
    pthread_rwlock_unlock(&db->lock);
    return id;
}

int64_t artex_db_add_notify_channel(artex_db_t *db, const char *name, const char *kind, const char *url, bool enabled) {
    if (!db || !name || !url) return 0;
    pthread_rwlock_wrlock(&db->lock);
    if (db->notify_channel_count >= ARTEX_MAX_NOTIFY_CHANNELS) {
        pthread_rwlock_unlock(&db->lock);
        return 0;
    }
    artex_notify_channel_t *n = &db->notify_channels[db->notify_channel_count++];
    n->id = next_id_locked(db);
    artex_strlcpy(n->name, name, sizeof(n->name));
    artex_strlcpy(n->kind, kind ? kind : "webhook", sizeof(n->kind));
    artex_strlcpy(n->url, url, sizeof(n->url));
    n->enabled = enabled;
    db->revision++;

    artex_json_val_t *rec = artex_json_new_object();
    artex_json_obj_set(rec, "op", artex_json_new_string("notify_channel"));
    artex_json_obj_set(rec, "id", artex_json_new_number((double)n->id));
    artex_json_obj_set(rec, "name", artex_json_new_string(n->name));
    artex_json_obj_set(rec, "kind", artex_json_new_string(n->kind));
    artex_json_obj_set(rec, "url", artex_json_new_string(n->url));
    artex_json_obj_set(rec, "enabled", artex_json_new_bool(n->enabled));
    journal_append(db, rec);
    artex_json_free(rec);

    int64_t id = n->id;
    pthread_rwlock_unlock(&db->lock);
    return id;
}

char *artex_db_export_task_graph_json(artex_db_t *db, int64_t task_id) {
    if (!db) return NULL;
    pthread_rwlock_rdlock(&db->lock);
    artex_json_val_t *root = artex_json_new_object();
    artex_json_val_t *nodes = artex_json_new_array();
    artex_json_val_t *edges = artex_json_new_array();
    artex_json_val_t *anchors = artex_json_new_array();

    for (size_t i = 0; i < db->node_count; i++) {
        const artex_exp_node_t *n = &db->nodes[i];
        if (task_id > 0 && n->exploration_id != task_id) continue;
        artex_json_val_t *o = artex_json_new_object();
        artex_json_obj_set(o, "id", artex_json_new_number((double)n->id));
        artex_json_obj_set(o, "exploration_id", artex_json_new_number((double)n->exploration_id));
        artex_json_obj_set(o, "kind", artex_json_new_string(n->kind));
        artex_json_obj_set(o, "state", artex_json_new_string(n->state));
        artex_json_obj_set(o, "priority", artex_json_new_number((double)n->priority));
        artex_json_obj_set(o, "summary", artex_json_new_string(n->summary));
        artex_json_obj_set(o, "detail", artex_json_new_string(n->detail));
        if (n->severity[0]) artex_json_obj_set(o, "severity", artex_json_new_string(n->severity));
        if (n->vulnclass[0]) artex_json_obj_set(o, "vulnclass", artex_json_new_string(n->vulnclass));
        artex_json_obj_set(o, "created_at", artex_json_new_string(n->created_at));
        artex_json_arr_push(nodes, o);
    }

    for (size_t i = 0; i < db->edge_count; i++) {
        const artex_exp_edge_t *e = &db->edges[i];
        if (task_id > 0 && e->exploration_id != task_id) continue;
        artex_json_val_t *o = artex_json_new_object();
        artex_json_obj_set(o, "exploration_id", artex_json_new_number((double)e->exploration_id));
        artex_json_obj_set(o, "src_id", artex_json_new_number((double)e->src_id));
        artex_json_obj_set(o, "dst_id", artex_json_new_number((double)e->dst_id));
        artex_json_obj_set(o, "rel", artex_json_new_string(e->rel));
        artex_json_arr_push(edges, o);
    }

    for (size_t i = 0; i < db->anchor_count; i++) {
        artex_json_val_t *o = artex_json_new_object();
        artex_json_obj_set(o, "node_id", artex_json_new_number((double)db->anchors[i].node_id));
        artex_json_obj_set(o, "asset_id", artex_json_new_number((double)db->anchors[i].asset_id));
        artex_json_arr_push(anchors, o);
    }

    artex_json_obj_set(root, "nodes", nodes);
    artex_json_obj_set(root, "edges", edges);
    artex_json_obj_set(root, "anchors", anchors);
    char *s = artex_json_stringify(root);
    artex_json_free(root);
    pthread_rwlock_unlock(&db->lock);
    return s;
}
