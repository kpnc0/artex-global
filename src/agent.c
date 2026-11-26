#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_agent.h"
#include "artex_json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *make_ok_json(const char *msg, int64_t id) {
    artex_json_val_t *o = artex_json_new_object();
    artex_json_obj_set(o, "ok", artex_json_new_bool(true));
    if (id > 0) artex_json_obj_set(o, "id", artex_json_new_number((double)id));
    if (msg) artex_json_obj_set(o, "message", artex_json_new_string(msg));
    char *s = artex_json_stringify(o);
    artex_json_free(o);
    return s;
}

static char *make_err_json(const char *err) {
    artex_json_val_t *o = artex_json_new_object();
    artex_json_obj_set(o, "ok", artex_json_new_bool(false));
    artex_json_obj_set(o, "error", artex_json_new_string(err ? err : "error"));
    char *s = artex_json_stringify(o);
    artex_json_free(o);
    return s;
}

static int64_t find_begin_node(artex_db_t *db, int64_t exp_id) {
    int64_t bid = 0;
    pthread_rwlock_rdlock(&db->lock);
    for (size_t i = 0; i < db->node_count; i++) {
        if (db->nodes[i].exploration_id == exp_id && strcmp(db->nodes[i].kind, "begin") == 0) {
            bid = db->nodes[i].id;
            break;
        }
    }
    pthread_rwlock_unlock(&db->lock);
    return bid;
}

static char *exec_bash(artex_traffic_t *tr, const char *cmd) {
    if (!cmd || !cmd[0]) return make_err_json("command required");

    char full_cmd[2048];
    if (tr && tr->addr[0]) {
        snprintf(full_cmd, sizeof(full_cmd), "HTTP_PROXY=http://%s http_proxy=http://%s %s 2>&1",
                 tr->addr, tr->addr, cmd);
    } else {
        snprintf(full_cmd, sizeof(full_cmd), "%s 2>&1", cmd);
    }

    FILE *fp = popen(full_cmd, "r");
    if (!fp) return make_err_json("popen failed");

    artex_strbuf_t out;
    artex_sb_init(&out);
    char buf[1024];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
        if (out.len < 65536) artex_sb_append_len(&out, buf, n);
    }
    int status = pclose(fp);

    artex_obs_class_t obs = artex_guard_post_tool("Bash", out.data, status != 0);
    artex_json_val_t *o = artex_json_new_object();
    artex_json_obj_set(o, "ok", artex_json_new_bool(status == 0));
    artex_json_obj_set(o, "exit_code", artex_json_new_number((double)status));
    artex_json_obj_set(o, "observer", artex_json_new_string(
        obs == ARTEX_OBS_BLOCKED ? "blocked" : (obs == ARTEX_OBS_ERROR ? "error" : "ok")));
    artex_json_obj_set(o, "output", artex_json_new_string(out.data ? out.data : ""));
    char *s = artex_json_stringify(o);
    artex_json_free(o);
    artex_sb_free(&out);
    return s;
}

char *artex_tool_execute(artex_db_t *db, artex_traffic_t *tr, int64_t task_id,
                         int64_t owner_node_id, const char *worker_name,
                         const char *tool_name, const char *input_json) {
    if (!db || !tool_name) return make_err_json("invalid arguments");

    /* Guard pre-tool check */
    artex_guard_decision_t dec = artex_guard_pre_tool(db, task_id, tool_name, input_json);
    if (dec.action == ARTEX_GUARD_DENY) {
        char msg[384];
        artex_guard_system_block_msg(dec.message, msg, sizeof(msg));
        return make_err_json(msg);
    }
    if (dec.action == ARTEX_GUARD_ASK) {
        artex_json_val_t *o = artex_json_new_object();
        artex_json_obj_set(o, "ok", artex_json_new_bool(false));
        artex_json_obj_set(o, "pending_id", artex_json_new_number((double)dec.pending_id));
        artex_json_obj_set(o, "error", artex_json_new_string("approval required"));
        char *s = artex_json_stringify(o);
        artex_json_free(o);
        return s;
    }

    artex_json_val_t *in = (input_json && input_json[0]) ? artex_json_parse(input_json, strlen(input_json)) : artex_json_new_object();
    if (!in) return make_err_json("invalid tool input JSON");

    char *res = NULL;

    if (strcmp(tool_name, "graph_overview") == 0) {
        res = artex_db_export_task_graph_json(db, task_id);
    } else if (strcmp(tool_name, "set_goals") == 0) {
        const artex_json_val_t *goals = artex_json_get(in, "goals");
        int64_t begin_id = find_begin_node(db, task_id);
        int added = 0;
        if (goals && goals->type == ARTEX_JSON_ARRAY) {
            for (size_t i = 0; i < goals->u.arr.count; i++) {
                const artex_json_val_t *g = goals->u.arr.items[i];
                const char *txt = (g->type == ARTEX_JSON_STRING) ? g->u.str : artex_json_get_str(g, "text", "");
                if (txt[0]) {
                    int64_t gid = artex_db_add_node(db, task_id, "goal", "open", 5, txt, "", "goals", worker_name);
                    if (gid > 0 && begin_id > 0) artex_db_add_edge(db, task_id, begin_id, gid, "spawns");
                    added++;
                }
            }
        } else {
            const char *txt = artex_json_get_str(in, "goal", "");
            if (txt[0]) {
                int64_t gid = artex_db_add_node(db, task_id, "goal", "open", 5, txt, "", "goals", worker_name);
                if (gid > 0 && begin_id > 0) artex_db_add_edge(db, task_id, begin_id, gid, "spawns");
                added++;
            }
        }
        res = make_ok_json("goals recorded", added);
    } else if (strcmp(tool_name, "prove_goal") == 0) {
        int64_t gid = artex_json_get_i64(in, "goal_id", 0);
        int64_t proof_id = artex_json_get_i64(in, "proof_id", owner_node_id);
        if (gid > 0) {
            artex_db_update_node_state(db, gid, "met", "");
            if (proof_id > 0) artex_db_add_edge(db, task_id, proof_id, gid, "proves");
            res = make_ok_json("goal met", gid);
        } else {
            res = make_err_json("goal_id required");
        }
    } else if (strcmp(tool_name, "goal_met") == 0) {
        artex_db_set_task_status(db, task_id, "done", false);
        res = make_ok_json("task marked done", task_id);
    } else if (strcmp(tool_name, "add_intent") == 0) {
        const char *sum = artex_json_get_str(in, "summary", "");
        const char *det = artex_json_get_str(in, "detail", "");
        int prio = (int)artex_json_get_i64(in, "priority", 5);
        int64_t parent = artex_json_get_i64(in, "parent_id", find_begin_node(db, task_id));
        if (!sum[0]) {
            res = make_err_json("summary required");
        } else {
            int64_t iid = artex_db_add_node(db, task_id, "intent", "open", prio, sum, det, worker_name, worker_name);
            if (iid > 0 && parent > 0) {
                artex_db_add_edge(db, task_id, parent, iid, "derived_from");
            }
            res = make_ok_json("intent added", iid);
        }
    } else if (strcmp(tool_name, "record_fact") == 0) {
        const char *sum = artex_json_get_str(in, "summary", "");
        const char *det = artex_json_get_str(in, "detail", "");
        int64_t parent = artex_json_get_i64(in, "parent_id", owner_node_id > 0 ? owner_node_id : find_begin_node(db, task_id));
        if (!sum[0]) {
            res = make_err_json("summary required");
        } else {
            int64_t fid = artex_db_add_node(db, task_id, "fact", "confirmed", 0, sum, det, worker_name, worker_name);
            if (fid > 0 && parent > 0) artex_db_add_edge(db, task_id, parent, fid, "yields");
            res = make_ok_json("fact recorded", fid);
        }
    } else if (strcmp(tool_name, "report_finding") == 0) {
        const char *sum = artex_json_get_str(in, "summary", "");
        const char *det = artex_json_get_str(in, "detail", "");
        const char *vc = artex_json_get_str(in, "vulnclass", "");
        const char *sev = artex_json_get_str(in, "severity", "medium");
        const char *poc = artex_json_get_str(in, "poc", "");
        int64_t parent = artex_json_get_i64(in, "parent_id", owner_node_id > 0 ? owner_node_id : find_begin_node(db, task_id));
        if (!sum[0]) {
            res = make_err_json("summary required");
        } else {
            int64_t fid = artex_db_add_finding(db, task_id, sum, det, vc, sev, poc, worker_name);
            if (fid > 0 && parent > 0) artex_db_add_edge(db, task_id, parent, fid, "yields");
            res = make_ok_json("finding reported", fid);
        }
    } else if (strcmp(tool_name, "add_hint") == 0) {
        const char *txt = artex_json_get_str(in, "text", "");
        if (!txt[0]) txt = artex_json_get_str(in, "summary", "");
        int64_t parent = find_begin_node(db, task_id);
        int64_t hid = artex_db_add_node(db, task_id, "hint", "active", 8, txt, "", "human", worker_name);
        if (hid > 0 && parent > 0) artex_db_add_edge(db, task_id, parent, hid, "spawns");
        res = make_ok_json("hint recorded", hid);
    } else if (strcmp(tool_name, "set_constraints") == 0) {
        const char *kind = artex_json_get_str(in, "type", "deny");
        const char *txt = artex_json_get_str(in, "text", "");
        int64_t cid = artex_db_add_constraint(db, task_id, kind, txt, worker_name);
        res = make_ok_json("constraint added", cid);
    } else if (strcmp(tool_name, "insert_assets") == 0) {
        artex_asset_t a;
        memset(&a, 0, sizeof(a));
        artex_strlcpy(a.type, artex_json_get_str(in, "type", "service"), sizeof(a.type));
        artex_strlcpy(a.domain, artex_json_get_str(in, "domain", ""), sizeof(a.domain));
        artex_strlcpy(a.root_domain, artex_json_get_str(in, "root_domain", ""), sizeof(a.root_domain));
        artex_strlcpy(a.ip, artex_json_get_str(in, "ip", ""), sizeof(a.ip));
        a.port = (int)artex_json_get_i64(in, "port", 0);
        artex_strlcpy(a.url, artex_json_get_str(in, "url", ""), sizeof(a.url));
        artex_strlcpy(a.service_type, artex_json_get_str(in, "service_type", a.url[0] ? "http" : "other"), sizeof(a.service_type));
        artex_strlcpy(a.service_name, artex_json_get_str(in, "service_name", ""), sizeof(a.service_name));
        artex_strlcpy(a.method, artex_json_get_str(in, "method", ""), sizeof(a.method));
        a.status_code = (int)artex_json_get_i64(in, "status_code", 0);
        artex_strlcpy(a.page_title, artex_json_get_str(in, "page_title", ""), sizeof(a.page_title));
        artex_strlcpy(a.technologies, artex_json_get_str(in, "technologies", ""), sizeof(a.technologies));
        int64_t aid = artex_db_upsert_asset(db, &a, owner_node_id, task_id);
        res = make_ok_json("asset upserted", aid);
    } else if (strcmp(tool_name, "list_assets") == 0) {
        const char *q = artex_json_get_str(in, "q", "");
        artex_asset_t *list = (artex_asset_t *)calloc(128, sizeof(artex_asset_t));
        size_t n = list ? artex_db_search_assets_dsl(db, q, list, 128) : 0;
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
        res = artex_json_stringify(arr);
        artex_json_free(arr);
    } else if (strcmp(tool_name, "add_task_scope") == 0) {
        const char *kind = artex_json_get_str(in, "kind", "subdomain");
        const char *val = artex_json_get_str(in, "value", "");
        const char *reason = artex_json_get_str(in, "reason", "");
        int64_t sid = artex_db_add_task_scope(db, task_id, kind, val, "manual", reason);
        res = make_ok_json("task scope added", sid);
    } else if (strcmp(tool_name, "traffic_search") == 0) {
        const char *host = artex_json_get_str(in, "host", "");
        const char *q = artex_json_get_str(in, "body_contains", "");
        artex_traffic_exchange_t *exs = (artex_traffic_exchange_t *)calloc(20, sizeof(artex_traffic_exchange_t));
        size_t n = (tr && exs) ? artex_traffic_search(tr, host, q, exs, 20) : 0;
        artex_json_val_t *arr = artex_json_new_array();
        for (size_t i = 0; i < n; i++) {
            artex_json_val_t *o = artex_json_new_object();
            artex_json_obj_set(o, "id", artex_json_new_number((double)exs[i].id));
            artex_json_obj_set(o, "method", artex_json_new_string(exs[i].method));
            artex_json_obj_set(o, "url", artex_json_new_string(exs[i].url));
            artex_json_obj_set(o, "status", artex_json_new_number((double)exs[i].status));
            artex_json_obj_set(o, "resp_len", artex_json_new_number((double)exs[i].resp_len));
            artex_json_arr_push(arr, o);
        }
        free(exs);
        res = artex_json_stringify(arr);
        artex_json_free(arr);
    } else if (strcmp(tool_name, "traffic_get") == 0) {
        int64_t tid = artex_json_get_i64(in, "id", 0);
        artex_traffic_exchange_t ex;
        if (tr && artex_traffic_get(tr, tid, &ex)) {
            artex_json_val_t *o = artex_json_new_object();
            artex_json_obj_set(o, "id", artex_json_new_number((double)ex.id));
            artex_json_obj_set(o, "host", artex_json_new_string(ex.host));
            artex_json_obj_set(o, "method", artex_json_new_string(ex.method));
            artex_json_obj_set(o, "url", artex_json_new_string(ex.url));
            artex_json_obj_set(o, "status", artex_json_new_number((double)ex.status));
            artex_json_obj_set(o, "req_preview", artex_json_new_string(ex.req_preview));
            artex_json_obj_set(o, "resp_preview", artex_json_new_string(ex.resp_preview));
            res = artex_json_stringify(o);
            artex_json_free(o);
        } else {
            res = make_err_json("exchange not found");
        }
    } else if (strcmp(tool_name, "Bash") == 0) {
        const char *cmd = artex_json_get_str(in, "command", "");
        res = exec_bash(tr, cmd);
    } else {
        res = make_err_json("unknown tool");
    }

    artex_json_free(in);
    return res;
}
