#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_agent.h"
#include "artex_json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

void artex_broadcaster_init(artex_broadcaster_t *bc) {
    if (!bc) return;
    memset(bc, 0, sizeof(*bc));
    pthread_mutex_init(&bc->mu, NULL);
}

void artex_broadcaster_destroy(artex_broadcaster_t *bc) {
    if (!bc) return;
    pthread_mutex_destroy(&bc->mu);
}

int artex_broadcaster_add(artex_broadcaster_t *bc, int fd, int64_t task_id) {
    if (!bc || fd < 0) return -1;
    pthread_mutex_lock(&bc->mu);
    int rc = -1;
    if (bc->count < ARTEX_MAX_SSE_SUBS) {
        bc->fds[bc->count] = fd;
        bc->task_ids[bc->count] = task_id;
        bc->count++;
        rc = 0;
    }
    pthread_mutex_unlock(&bc->mu);
    return rc;
}

void artex_broadcaster_remove(artex_broadcaster_t *bc, int fd) {
    if (!bc || fd < 0) return;
    pthread_mutex_lock(&bc->mu);
    for (size_t i = 0; i < bc->count; i++) {
        if (bc->fds[i] == fd) {
            bc->fds[i] = bc->fds[bc->count - 1];
            bc->task_ids[i] = bc->task_ids[bc->count - 1];
            bc->count--;
            break;
        }
    }
    pthread_mutex_unlock(&bc->mu);
}

void artex_broadcaster_publish(artex_broadcaster_t *bc, int64_t task_id,
                               const char *event_name, const char *json_data) {
    if (!bc || !event_name || !json_data) return;
    artex_strbuf_t sb;
    artex_sb_init(&sb);
    artex_sb_appendf(&sb, "event: %s\ndata: %s\n\n", event_name, json_data);

    pthread_mutex_lock(&bc->mu);
    for (size_t i = 0; i < bc->count; ) {
        if (bc->task_ids[i] == 0 || bc->task_ids[i] == task_id) {
            ssize_t w = send(bc->fds[i], sb.data, sb.len, MSG_NOSIGNAL);
            if (w <= 0) {
                bc->fds[i] = bc->fds[bc->count - 1];
                bc->task_ids[i] = bc->task_ids[bc->count - 1];
                bc->count--;
                continue;
            }
        }
        i++;
    }
    pthread_mutex_unlock(&bc->mu);
    artex_sb_free(&sb);
}

static void emit_activity(artex_engine_t *eng, int64_t task_id, int64_t node_id,
                          const char *worker, const char *kind, const char *tool,
                          bool is_err, const char *summary, const char *detail) {
    artex_activity_t a;
    memset(&a, 0, sizeof(a));
    a.exploration_id = task_id;
    a.node_id = node_id;
    artex_strlcpy(a.worker, worker ? worker : "", sizeof(a.worker));
    artex_strlcpy(a.kind, kind ? kind : "info", sizeof(a.kind));
    artex_strlcpy(a.tool, tool ? tool : "", sizeof(a.tool));
    a.is_error = is_err;
    artex_strlcpy(a.summary, summary ? summary : "", sizeof(a.summary));
    artex_strlcpy(a.detail, detail ? detail : "", sizeof(a.detail));
    int64_t aid = artex_db_add_activity(eng->db, &a);

    artex_json_val_t *ev = artex_json_new_object();
    artex_json_obj_set(ev, "id", artex_json_new_number((double)aid));
    artex_json_obj_set(ev, "task_id", artex_json_new_number((double)task_id));
    artex_json_obj_set(ev, "worker", artex_json_new_string(a.worker));
    artex_json_obj_set(ev, "kind", artex_json_new_string(a.kind));
    artex_json_obj_set(ev, "summary", artex_json_new_string(a.summary));
    char *js = artex_json_stringify(ev);
    artex_json_free(ev);
    if (js) {
        artex_broadcaster_publish(&eng->bc, task_id, "activity", js);
        free(js);
    }
}

static bool dispatch_llm_actions(artex_engine_t *eng, int64_t task_id, int64_t owner_node_id,
                                 const char *worker_name, const char *text,
                                 char **out_reply, bool *out_recorded_fact) {
    if (out_reply) *out_reply = NULL;
    if (out_recorded_fact) *out_recorded_fact = false;
    if (!text || !text[0]) return false;

    /* Accept raw JSON object or fenced ```json ... ``` */
    const char *start = text;
    const char *fence = strstr(text, "```json");
    if (fence) {
        start = fence + 7;
    } else {
        while (*start == ' ' || *start == '\t' || *start == '\n' || *start == '\r') start++;
    }
    if (*start != '{') return false;

    const char *end = strrchr(start, '}');
    if (!end || end <= start) return false;
    size_t jlen = (size_t)(end - start + 1);

    artex_json_val_t *root = artex_json_parse(start, jlen);
    if (!root || root->type != ARTEX_JSON_OBJECT) {
        artex_json_free(root);
        return false;
    }

    bool did_action = false;
    const artex_json_val_t *actions = artex_json_get(root, "actions");
    if (actions && actions->type == ARTEX_JSON_ARRAY) {
        for (size_t i = 0; i < actions->u.arr.count; i++) {
            const artex_json_val_t *item = actions->u.arr.items[i];
            if (!item || item->type != ARTEX_JSON_OBJECT) continue;
            const char *tname = artex_json_get_str(item, "action", "");
            if (!tname[0]) tname = artex_json_get_str(item, "tool", "");
            if (!tname[0]) continue;
            const artex_json_val_t *args = artex_json_get(item, "args");
            if (!args) args = artex_json_get(item, "input");
            char *args_str = args ? artex_json_stringify(args) : strdup("{}");
            char *tres = artex_tool_execute(eng->db, eng->traffic, task_id, owner_node_id, worker_name, tname, args_str);
            free(args_str);
            free(tres);
            if (strcmp(tname, "record_fact") == 0 && out_recorded_fact) *out_recorded_fact = true;
            did_action = true;
        }
    } else {
        const char *tname = artex_json_get_str(root, "action", "");
        if (!tname[0]) tname = artex_json_get_str(root, "tool", "");
        if (tname[0]) {
            const artex_json_val_t *args = artex_json_get(root, "args");
            if (!args) args = artex_json_get(root, "input");
            char *args_str = args ? artex_json_stringify(args) : strdup("{}");
            char *tres = artex_tool_execute(eng->db, eng->traffic, task_id, owner_node_id, worker_name, tname, args_str);
            free(args_str);
            free(tres);
            if (strcmp(tname, "record_fact") == 0 && out_recorded_fact) *out_recorded_fact = true;
            did_action = true;
        }
    }

    const char *rep = artex_json_get_str(root, "reply", "");
    if (!rep[0]) rep = artex_json_get_str(root, "summary", "");
    if (rep[0] && out_reply) *out_reply = strdup(rep);

    artex_json_free(root);
    return did_action;
}

static void run_planner_round(artex_engine_t *eng, int64_t task_id) {
    artex_task_t t;
    if (!artex_db_get_task(eng->db, task_id, &t)) return;
    if (t.paused || strcmp(t.status, "running") != 0) return;

    int rnd = artex_db_bump_task_round(eng->db, task_id);
    char *overview = artex_db_export_task_graph_json(eng->db, task_id);

    /* Ensure at least one goal node exists */
    bool has_goal = false;
    bool all_goals_met = true;
    int goal_count = 0;
    pthread_rwlock_rdlock(&eng->db->lock);
    for (size_t i = 0; i < eng->db->node_count; i++) {
        const artex_exp_node_t *n = &eng->db->nodes[i];
        if (n->exploration_id == task_id && strcmp(n->kind, "goal") == 0) {
            has_goal = true;
            goal_count++;
            if (strcmp(n->state, "open") == 0) all_goals_met = false;
        }
    }
    pthread_rwlock_unlock(&eng->db->lock);

    if (!has_goal) {
        char in_json[1536];
        artex_json_val_t *o = artex_json_new_object();
        artex_json_obj_set(o, "goal", artex_json_new_string(t.goal));
        char *js = artex_json_stringify(o);
        artex_json_free(o);
        if (js) {
            artex_strlcpy(in_json, js, sizeof(in_json));
            free(js);
            char *r = artex_tool_execute(eng->db, eng->traffic, task_id, 0, "goals", "set_goals", in_json);
            free(r);
        }
    } else if (goal_count > 0 && all_goals_met) {
        artex_db_set_task_status(eng->db, task_id, "done", false);
        emit_activity(eng, task_id, 0, "planner", "info", "", false, "All goals met; task completed", "");
        free(overview);
        return;
    }

    /* Check if active LLM profile exists; if so invoke planner LLM round */
    artex_llm_profile_t prof;
    if (artex_db_get_active_profile(eng->db, &prof) && prof.api_key[0]) {
        artex_strbuf_t sys_sb;
        artex_sb_init(&sys_sb);
        artex_sb_append(&sys_sb, "You are the ARTEX autonomous planner. Analyze the exploration graph and propose concise next intent JSON if needed.");
        artex_sb_append(&sys_sb, artex_lang_directive(eng->cfg->lang));

        artex_strbuf_t usr_sb;
        artex_sb_init(&usr_sb);
        artex_sb_appendf(&usr_sb, "Round %d\nGoal: %s\nGraph: %s", rnd, t.goal, overview ? overview : "{}");

        artex_llm_msg_t msgs[2] = {
            {"system", sys_sb.data, "", ""},
            {"user", usr_sb.data, "", ""}
        };
        artex_llm_response_t resp = artex_llm_complete(eng->db, eng->pool, msgs, 2, NULL, 1024);
        if (resp.ok && resp.text && resp.text[0]) {
            char *clean_rep = NULL;
            bool rec_fact = false;
            dispatch_llm_actions(eng, task_id, 0, "planner", resp.text, &clean_rep, &rec_fact);
            emit_activity(eng, task_id, 0, "planner", "text", "", false, clean_rep ? clean_rep : resp.text, "");
            free(clean_rep);
        }
        artex_llm_response_free(&resp);
        artex_sb_free(&sys_sb);
        artex_sb_free(&usr_sb);
    }

    free(overview);
}

static void execute_one_intent(artex_engine_t *eng, int64_t task_id, const artex_exp_node_t *intent) {
    emit_activity(eng, task_id, intent->id, "worker-1", "info", "", false, intent->summary, intent->detail);

    artex_llm_profile_t prof;
    if (artex_db_get_active_profile(eng->db, &prof) && prof.api_key[0]) {
        artex_strbuf_t sys_sb;
        artex_sb_init(&sys_sb);
        artex_sb_append(&sys_sb, "You are an ARTEX execution worker. Execute the assigned intent and summarize discovered facts.");
        artex_sb_append(&sys_sb, artex_lang_directive(eng->cfg->lang));

        artex_llm_msg_t msgs[2] = {
            {"system", sys_sb.data, "", ""},
            {"user", (char *)intent->summary, "", ""}
        };
        artex_llm_response_t resp = artex_llm_complete(eng->db, eng->pool, msgs, 2, NULL, 1024);
        if (resp.ok && resp.text && resp.text[0]) {
            char *clean_rep = NULL;
            bool rec_fact = false;
            dispatch_llm_actions(eng, task_id, intent->id, "worker-1", resp.text, &clean_rep, &rec_fact);
            const char *summary_txt = clean_rep ? clean_rep : resp.text;
            if (!rec_fact) {
                int64_t fid = artex_db_add_node(eng->db, task_id, "fact", "confirmed", 0, summary_txt, "", "worker", "worker-1");
                if (fid > 0) artex_db_add_edge(eng->db, task_id, intent->id, fid, "yields");
            }
            artex_db_update_node_state(eng->db, intent->id, "done", "");
            emit_activity(eng, task_id, intent->id, "worker-1", "result", "", false, summary_txt, "");
            free(clean_rep);
        } else {
            artex_db_update_node_state(eng->db, intent->id, "blocked", resp.error);
            emit_activity(eng, task_id, intent->id, "worker-1", "result", "", true, resp.error, "");
        }
        artex_llm_response_free(&resp);
        artex_sb_free(&sys_sb);
    }
}

static void *task_runtime_loop(void *arg) {
    artex_task_runtime_t *rt = (artex_task_runtime_t *)arg;
    artex_engine_t *eng = rt->eng;

    while (!rt->stop_requested && !eng->shutting_down) {
        artex_task_t t;
        if (!artex_db_get_task(eng->db, rt->task_id, &t)) break;
        if (strcmp(t.status, "done") == 0 || strcmp(t.status, "failed") == 0 || strcmp(t.status, "timeout") == 0) {
            break;
        }
        if (!t.paused) {
            /* Check task deadline */
            if (t.timeout_seconds > 0 && t.created_unix > 0) {
                int64_t now = (int64_t)time(NULL);
                if (now >= t.created_unix + t.timeout_seconds) {
                    artex_db_set_task_status(eng->db, rt->task_id, "timeout", false);
                    emit_activity(eng, rt->task_id, 0, "engine", "info", "", false, "Task deadline reached", "");
                    break;
                }
            }

            run_planner_round(eng, rt->task_id);

            artex_exp_node_t intent;
            if (artex_db_claim_next_intent(eng->db, rt->task_id, "worker-1", &intent)) {
                execute_one_intent(eng, rt->task_id, &intent);
            }
        }

        pthread_mutex_lock(&rt->wake_mu);
        if (!rt->woken && !rt->stop_requested && !eng->shutting_down) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += 2;
            pthread_cond_timedwait(&rt->wake_cond, &rt->wake_mu, &ts);
        }
        rt->woken = false;
        pthread_mutex_unlock(&rt->wake_mu);
    }

    rt->running = false;
    return NULL;
}

int artex_engine_init(artex_engine_t *eng, artex_db_t *db, artex_config_t *cfg,
                      artex_llm_pool_t *pool, artex_traffic_t *traffic) {
    if (!eng) return -1;
    memset(eng, 0, sizeof(*eng));
    eng->db = db;
    eng->cfg = cfg;
    eng->pool = pool;
    eng->traffic = traffic;
    eng->workers_per_task = cfg ? cfg->default_workers : 3;
    pthread_mutex_init(&eng->mu, NULL);
    artex_broadcaster_init(&eng->bc);
    return 0;
}

void artex_engine_shutdown(artex_engine_t *eng) {
    if (!eng) return;
    eng->shutting_down = true;
    pthread_mutex_lock(&eng->mu);
    for (size_t i = 0; i < eng->runtime_count; i++) {
        artex_task_runtime_t *rt = eng->runtimes[i];
        if (rt) {
            rt->stop_requested = true;
            pthread_mutex_lock(&rt->wake_mu);
            rt->woken = true;
            pthread_cond_signal(&rt->wake_cond);
            pthread_mutex_unlock(&rt->wake_mu);
        }
    }
    pthread_mutex_unlock(&eng->mu);

    for (size_t i = 0; i < eng->runtime_count; i++) {
        artex_task_runtime_t *rt = eng->runtimes[i];
        if (rt) {
            pthread_join(rt->thread, NULL);
            pthread_mutex_destroy(&rt->wake_mu);
            pthread_cond_destroy(&rt->wake_cond);
            free(rt);
        }
    }
    eng->runtime_count = 0;
    artex_broadcaster_destroy(&eng->bc);
    pthread_mutex_destroy(&eng->mu);
}

int artex_engine_start_task(artex_engine_t *eng, int64_t task_id) {
    if (!eng || task_id <= 0) return -1;
    pthread_mutex_lock(&eng->mu);
    for (size_t i = 0; i < eng->runtime_count; i++) {
        if (eng->runtimes[i] && eng->runtimes[i]->task_id == task_id && eng->runtimes[i]->running) {
            pthread_mutex_unlock(&eng->mu);
            artex_engine_notify_task(eng, task_id);
            return 0;
        }
    }
    if (eng->runtime_count >= ARTEX_MAX_TASKS) {
        pthread_mutex_unlock(&eng->mu);
        return -1;
    }
    artex_task_runtime_t *rt = (artex_task_runtime_t *)calloc(1, sizeof(artex_task_runtime_t));
    if (!rt) {
        pthread_mutex_unlock(&eng->mu);
        return -1;
    }
    rt->task_id = task_id;
    rt->eng = eng;
    rt->running = true;
    pthread_mutex_init(&rt->wake_mu, NULL);
    pthread_cond_init(&rt->wake_cond, NULL);
    eng->runtimes[eng->runtime_count++] = rt;
    pthread_create(&rt->thread, NULL, task_runtime_loop, rt);
    pthread_mutex_unlock(&eng->mu);
    return 0;
}

int artex_engine_pause_task(artex_engine_t *eng, int64_t task_id) {
    if (!eng) return -1;
    return artex_db_set_task_status(eng->db, task_id, "paused", true);
}

int artex_engine_resume_task(artex_engine_t *eng, int64_t task_id) {
    if (!eng) return -1;
    int rc = artex_db_set_task_status(eng->db, task_id, "running", false);
    if (rc == 0) {
        artex_engine_start_task(eng, task_id);
        artex_engine_notify_task(eng, task_id);
    }
    return rc;
}

int artex_engine_stop_task(artex_engine_t *eng, int64_t task_id) {
    if (!eng) return -1;
    int rc = artex_db_set_task_status(eng->db, task_id, "done", false);
    artex_engine_notify_task(eng, task_id);
    return rc;
}

void artex_engine_notify_task(artex_engine_t *eng, int64_t task_id) {
    if (!eng) return;
    pthread_mutex_lock(&eng->mu);
    for (size_t i = 0; i < eng->runtime_count; i++) {
        artex_task_runtime_t *rt = eng->runtimes[i];
        if (rt && rt->task_id == task_id) {
            pthread_mutex_lock(&rt->wake_mu);
            rt->woken = true;
            pthread_cond_signal(&rt->wake_cond);
            pthread_mutex_unlock(&rt->wake_mu);
            break;
        }
    }
    pthread_mutex_unlock(&eng->mu);
}

char *artex_mainagent_chat(artex_engine_t *eng, int64_t task_id, const char *message) {
    if (!eng || !message || !message[0]) return strdup("empty message");

    /* Rule-mode / direct command shortcuts when no LLM profile is configured */
    artex_llm_profile_t prof;
    bool has_llm = artex_db_get_active_profile(eng->db, &prof) && prof.api_key[0];
    if (!has_llm) {
        if (strncasecmp(message, "intent ", 7) == 0) {
            artex_json_val_t *o = artex_json_new_object();
            artex_json_obj_set(o, "summary", artex_json_new_string(message + 7));
            artex_json_obj_set(o, "priority", artex_json_new_number(9));
            char *js = artex_json_stringify(o);
            artex_json_free(o);
            char *tr = artex_tool_execute(eng->db, eng->traffic, task_id, 0, "mainagent", "add_intent", js);
            free(js);
            free(tr);
            artex_engine_notify_task(eng, task_id);
            char reply[600];
            snprintf(reply, sizeof(reply), "High-priority intent injected: %s", message + 7);
            emit_activity(eng, task_id, 0, "mainagent", "text", "", false, reply, "");
            return strdup(reply);
        }
        if (strncasecmp(message, "hint ", 5) == 0) {
            artex_json_val_t *o = artex_json_new_object();
            artex_json_obj_set(o, "text", artex_json_new_string(message + 5));
            char *js = artex_json_stringify(o);
            artex_json_free(o);
            char *tr = artex_tool_execute(eng->db, eng->traffic, task_id, 0, "mainagent", "add_hint", js);
            free(js);
            free(tr);
            artex_engine_notify_task(eng, task_id);
            char reply[600];
            snprintf(reply, sizeof(reply), "Hint recorded for planner: %s", message + 5);
            emit_activity(eng, task_id, 0, "mainagent", "text", "", false, reply, "");
            return strdup(reply);
        }

        size_t assets = 0, open_intents = 0, findings = 0;
        pthread_rwlock_rdlock(&eng->db->lock);
        assets = eng->db->asset_count;
        for (size_t i = 0; i < eng->db->node_count; i++) {
            const artex_exp_node_t *n = &eng->db->nodes[i];
            if (n->exploration_id != task_id) continue;
            if (strcmp(n->kind, "intent") == 0 && strcmp(n->state, "open") == 0) open_intents++;
            if (strcmp(n->kind, "finding") == 0 && strcmp(n->state, "confirmed") == 0) findings++;
        }
        pthread_rwlock_unlock(&eng->db->lock);
        char reply[512];
        snprintf(reply, sizeof(reply),
                 "(Rule mode, no LLM configured) Assets: %zu, Open intents: %zu, Confirmed findings: %zu. Commands: 'intent <text>' or 'hint <text>'.",
                 assets, open_intents, findings);
        emit_activity(eng, task_id, 0, "mainagent", "text", "", false, reply, "");
        return strdup(reply);
    }

    char *overview = artex_db_export_task_graph_json(eng->db, task_id);
    artex_strbuf_t sys_sb;
    artex_sb_init(&sys_sb);
    artex_sb_append(&sys_sb, "You are the ARTEX human-in-the-loop main agent. Answer based strictly on the exploration graph.");
    artex_sb_append(&sys_sb, artex_lang_directive(eng->cfg->lang));

    artex_strbuf_t usr_sb;
    artex_sb_init(&usr_sb);
    artex_sb_appendf(&usr_sb, "Message: %s\nGraph: %s", message, overview ? overview : "{}");
    free(overview);

    artex_llm_msg_t msgs[2] = {
        {"system", sys_sb.data, "", ""},
        {"user", usr_sb.data, "", ""}
    };
    artex_llm_response_t resp = artex_llm_complete(eng->db, eng->pool, msgs, 2, NULL, 1024);
    char *reply = NULL;
    if (resp.ok && resp.text && resp.text[0]) {
        char *clean_rep = NULL;
        bool rec_fact = false;
        if (dispatch_llm_actions(eng, task_id, 0, "mainagent", resp.text, &clean_rep, &rec_fact)) {
            artex_engine_notify_task(eng, task_id);
        }
        reply = clean_rep ? clean_rep : strdup(resp.text);
    } else {
        reply = strdup(resp.error);
    }
    artex_llm_response_free(&resp);
    artex_sb_free(&sys_sb);
    artex_sb_free(&usr_sb);
    emit_activity(eng, task_id, 0, "mainagent", "text", "", false, reply, "");
    return reply;
}
