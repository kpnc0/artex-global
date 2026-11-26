#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_agent.h"
#include "artex_crypto.h"
#include "artex_db.h"
#include "artex_guard.h"
#include "artex_gui.h"
#include "artex_json.h"
#include "artex_llm.h"
#include "artex_server.h"
#include "artex_traffic.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void cleanup_dir(const char *dir) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    int rc = system(cmd);
    (void)rc;
}

static void test_json(void) {
    const char *raw = "{\"a\":42,\"b\":\"hello\\nworld\",\"c\":[true,null,{\"x\":3.5}]}";
    artex_json_val_t *v = artex_json_parse(raw, strlen(raw));
    assert(v != NULL);
    assert(artex_json_get_i64(v, "a", 0) == 42);
    assert(strcmp(artex_json_get_str(v, "b", ""), "hello\nworld") == 0);
    const artex_json_val_t *arr = artex_json_get(v, "c");
    assert(arr && arr->type == ARTEX_JSON_ARRAY && arr->u.arr.count == 3);
    assert(artex_json_get_bool(arr->u.arr.items[0], "", false) == false);
    assert(arr->u.arr.items[0]->u.b == true);
    assert(artex_json_get_double(arr->u.arr.items[2], "x", 0.0) == 3.5);
    char *s = artex_json_stringify(v);
    assert(s != NULL);
    artex_json_val_t *v2 = artex_json_parse(s, strlen(s));
    assert(v2 != NULL && artex_json_get_i64(v2, "a", 0) == 42);
    free(s);
    artex_json_free(v2);
    artex_json_free(v);
    printf("[PASS] test_json\n");
}

static void test_crypto_and_jwt(void) {
    char hash[256];
    assert(artex_password_hash("SuperSecret123!", hash, sizeof(hash)) == 0);
    assert(artex_password_verify("SuperSecret123!", hash) == true);
    assert(artex_password_verify("WrongPass", hash) == false);

    uint8_t base[32];
    memset(base, 0xAB, sizeof(base));
    uint8_t skey[ARTEX_SHA256_LEN];
    artex_derive_signing_key(base, sizeof(base), hash, skey);

    char tok[512];
    assert(artex_jwt_sign_hs256(skey, sizeof(skey), "ARTEX", 3600, tok, sizeof(tok)) == 0);
    char sub[64] = {0};
    assert(artex_jwt_verify_hs256(tok, skey, sizeof(skey), sub, sizeof(sub)) == true);
    assert(strcmp(sub, "ARTEX") == 0);

    /* Changing password hash invalidates prior tokens */
    uint8_t skey2[ARTEX_SHA256_LEN];
    artex_derive_signing_key(base, sizeof(base), "different_hash", skey2);
    assert(artex_jwt_verify_hs256(tok, skey2, sizeof(skey2), NULL, 0) == false);
    printf("[PASS] test_crypto_and_jwt\n");
}

static void test_dual_graph_and_persistence(void) {
    const char *dir = "/tmp/artex_test_db";
    cleanup_dir(dir);

    artex_db_t db;
    assert(artex_db_open(&db, dir) == 0);

    int64_t cid = artex_db_create_company(&db, "Acme Corp");
    assert(cid > 0);
    assert(artex_db_add_company_scope(&db, cid, "domain", "acme.local", "authorized") > 0);

    int64_t tid = artex_db_create_task(&db, "Acme Audit", "Test acme.local", "Identify auth flaws", 3600, 600, true);
    assert(tid > 0);

    int64_t gid = artex_db_add_node(&db, tid, "goal", "open", 5, "Verify admin access", "", "goals", "goals");
    int64_t iid = artex_db_add_node(&db, tid, "intent", "open", 9, "Probe /admin endpoint", "", "planner", "planner");
    int64_t fid = artex_db_add_node(&db, tid, "fact", "confirmed", 0, "HTTP 401 on /admin", "", "worker", "worker-1");
    int64_t vid = artex_db_add_finding(&db, tid, "Missing rate limit on /login", "Brute force possible", "auth", "high", "POST /login x100 -> 200", "worker-1");
    assert(gid > 0 && iid > 0 && fid > 0 && vid > 0);

    assert(artex_db_add_edge(&db, tid, db.nodes[0].id, gid, "spawns") == 0);
    assert(artex_db_add_edge(&db, tid, gid, iid, "derived_from") == 0);
    assert(artex_db_add_edge(&db, tid, iid, fid, "yields") == 0);
    assert(artex_db_add_edge(&db, tid, iid, vid, "yields") == 0);

    artex_asset_t a;
    memset(&a, 0, sizeof(a));
    artex_strlcpy(a.type, "service", sizeof(a.type));
    artex_strlcpy(a.domain, "api.acme.local", sizeof(a.domain));
    artex_strlcpy(a.root_domain, "acme.local", sizeof(a.root_domain));
    artex_strlcpy(a.ip, "10.10.20.30", sizeof(a.ip));
    a.port = 8080;
    artex_strlcpy(a.url, "http://api.acme.local:8080", sizeof(a.url));
    artex_strlcpy(a.service_type, "http", sizeof(a.service_type));
    artex_strlcpy(a.technologies, "nginx,go", sizeof(a.technologies));
    int64_t aid = artex_db_upsert_asset(&db, &a, iid, tid);
    assert(aid > 0);

    /* Dedup + DSL search */
    int64_t aid2 = artex_db_upsert_asset(&db, &a, fid, tid);
    assert(aid == aid2);

    artex_asset_t found[8];
    size_t n = artex_db_search_assets_dsl(&db, "domain=acme.local tech:nginx", found, 8);
    assert(n == 1 && found[0].company_id == cid);
    assert(strcmp(found[0].c_segment, "10.10.20.0/24") == 0);

    /* Guard check */
    artex_guard_decision_t g1 = artex_guard_pre_tool(&db, tid, "Bash", "{\"command\":\"rm -rf /\"}");
    assert(g1.action == ARTEX_GUARD_DENY);
    artex_guard_decision_t g2 = artex_guard_pre_tool(&db, tid, "Bash", "{\"command\":\"curl http://api.acme.local:8080\"}");
    assert(g2.action == ARTEX_GUARD_ALLOW);
    assert(artex_guard_post_tool("Bash", "HTTP/1.1 403 Forbidden WAF", false) == ARTEX_OBS_BLOCKED);

    /* Report check */
    char *md = artex_report_markdown(&db, tid, "en");
    assert(md != NULL && strstr(md, "Missing rate limit on /login") != NULL);
    free(md);

    artex_db_close(&db);

    /* Reopen and verify persistence */
    assert(artex_db_open(&db, dir) == 0);
    assert(db.task_count == 1 && db.asset_count == 1 && db.node_count >= 5 && db.edge_count >= 4);
    artex_db_close(&db);
    cleanup_dir(dir);
    printf("[PASS] test_dual_graph_and_persistence\n");
}

static void test_traffic_and_gui_headless(void) {
    const char *dir = "/tmp/artex_test_gui";
    cleanup_dir(dir);

    artex_traffic_t tr;
    assert(artex_traffic_start(&tr, dir, "") == 0);
    int64_t ex1 = artex_traffic_record(&tr, "api.acme.local", "POST", "http://api.acme.local/login", 200, "user=admin", 10, "ok", 2);
    assert(ex1 > 0);
    artex_traffic_exchange_t hits[4];
    assert(artex_traffic_search(&tr, "acme.local", "admin", hits, 4) == 1);
    assert(artex_traffic_delete_host(&tr, "api.acme.local") == 1);
    artex_traffic_stop(&tr);

    artex_db_t db;
    assert(artex_db_open(&db, dir) == 0);
    int64_t tid = artex_db_create_task(&db, "GUI Mission", "", "Test GUI", 0, 600, true);
    int64_t bid = db.nodes[0].id;
    int64_t gid = artex_db_add_node(&db, tid, "goal", "met", 5, "Goal met", "", "goals", "goals");
    int64_t iid1 = artex_db_add_node(&db, tid, "intent", "done", 8, "Intent 1", "", "planner", "planner");
    int64_t iid2 = artex_db_add_node(&db, tid, "intent", "blocked", 6, "Intent 2", "", "planner", "planner");
    int64_t fid = artex_db_add_node(&db, tid, "fact", "confirmed", 0, "Fact A", "", "worker", "worker-1");
    artex_db_add_edge(&db, tid, bid, gid, "spawns");
    artex_db_add_edge(&db, tid, gid, iid1, "derived_from");
    artex_db_add_edge(&db, tid, gid, iid2, "derived_from");
    artex_db_add_edge(&db, tid, iid1, fid, "yields");

    RInitDesc desc;
    memset(&desc, 0, sizeof(desc));
    desc.headless = R_TRUE;
    desc.backend = R_BACKEND_NULL;
    assert(Rinit_ex(&desc) == R_TRUE);

    Rid graph = Rnode_graph_create();
    artex_gui_set_render_distance(0.0f); /* disable culling for full structural check */
    int links = artex_gui_build_dag(graph, &db);
    assert(links == 4);

    artex_gui_context_t *ctx = artex_gui_get_context();
    assert(ctx != NULL && ctx->total_items == 5);

    /* Select goal (idx 1) and test vim hjkl navigation */
    int goal_rn = ctx->items[1].rnode;
    assert(goal_rn != 0);
    artex_gui_select_node(graph, goal_rn);
    assert(ctx->selected_id == (uint32_t)gid);

    /* l -> first child (iid1) */
    assert(artex_gui_handle_key(graph, R_KEY_L, 0) == true);
    assert(ctx->selected_id == (uint32_t)iid1);

    /* j -> next sibling (iid2) */
    assert(artex_gui_handle_key(graph, R_KEY_J, 0) == true);
    assert(ctx->selected_id == (uint32_t)iid2);

    /* k -> previous sibling (iid1) */
    assert(artex_gui_handle_key(graph, R_KEY_K, 0) == true);
    assert(ctx->selected_id == (uint32_t)iid1);

    /* h -> parent (gid) */
    assert(artex_gui_handle_key(graph, R_KEY_H, 0) == true);
    assert(ctx->selected_id == (uint32_t)gid);

    /* f <id> + Enter -> jump to fid */
    assert(artex_gui_handle_key(graph, R_KEY_F, 0) == true);
    assert(artex_gui_is_find_active() == true);
    char idbuf[16];
    snprintf(idbuf, sizeof(idbuf), "%lld", (long long)fid);
    for (size_t i = 0; idbuf[i]; i++) {
        assert(artex_gui_handle_key(graph, (RKey)(R_KEY_0 + (idbuf[i] - '0')), 0) == true);
    }
    assert(artex_gui_handle_key(graph, R_KEY_ENTER, 0) == true);
    assert(artex_gui_is_find_active() == false);
    assert(ctx->selected_id == (uint32_t)fid);

    /* Vertical toggle & Focus ("See only this" / "See all") */
    artex_gui_toggle_vertical_view(graph, &db);
    assert(artex_gui_is_vertical_view() == true);
    artex_gui_focus_node(graph, &db, (uint32_t)iid1);
    assert(artex_gui_get_context()->total_items == 2); /* iid1 + fid */
    artex_gui_reset_focus(graph, &db);
    assert(artex_gui_get_context()->total_items == 5);

    artex_gui_cleanup_context();
    Rshutdown();
    artex_db_close(&db);
    cleanup_dir(dir);
    printf("[PASS] test_traffic_and_gui_headless\n");
}

static void test_http_server_and_engine(void) {
    const char *dir = "/tmp/artex_test_srv";
    cleanup_dir(dir);

    artex_config_t cfg;
    artex_config_init(&cfg);
    artex_strlcpy(cfg.addr, "127.0.0.1:18787", sizeof(cfg.addr));
    artex_strlcpy(cfg.proxy_addr, "", sizeof(cfg.proxy_addr));
    artex_strlcpy(cfg.data_dir, dir, sizeof(cfg.data_dir));
    artex_strlcpy(cfg.setup_token_env, "test-setup-token-1234", sizeof(cfg.setup_token_env));

    artex_db_t db;
    assert(artex_db_open(&db, dir) == 0);
    artex_llm_pool_t pool;
    artex_llm_pool_init(&pool);
    artex_traffic_t tr;
    assert(artex_traffic_start(&tr, dir, "") == 0);
    artex_engine_t eng;
    assert(artex_engine_init(&eng, &db, &cfg, &pool, &tr) == 0);
    artex_server_t srv;
    assert(artex_server_start(&srv, &cfg, &db, &eng, &tr) == 0);

    int status = 0;
    char *body = NULL;
    char err[128] = {0};

    /* 1. Init auth with setup token */
    assert(artex_http_post_json("http://127.0.0.1:18787/api/auth/init", NULL, NULL, NULL, NULL,
                                "{\"setup_token\":\"test-setup-token-1234\",\"password\":\"StrongPass99\"}",
                                5, &status, &body, err, sizeof(err)) == 0);
    assert(status == 200 && body != NULL);
    artex_json_val_t *authv = artex_json_parse(body, strlen(body));
    assert(authv != NULL);
    const char *tok = artex_json_get_str(authv, "token", "");
    assert(tok[0] != '\0');
    char bearer[600];
    snprintf(bearer, sizeof(bearer), "Bearer %s", tok);
    free(body);
    artex_json_free(authv);

    /* 2. Create task */
    assert(artex_http_post_json("http://127.0.0.1:18787/api/tasks", "Authorization", bearer, NULL, NULL,
                                "{\"name\":\"Demo\",\"goal\":\"Find IDOR\"}",
                                5, &status, &body, err, sizeof(err)) == 0);
    assert(status == 201 && body != NULL);
    artex_json_val_t *tv = artex_json_parse(body, strlen(body));
    int64_t tid = artex_json_get_i64(tv, "id", 0);
    assert(tid > 0);
    free(body);
    artex_json_free(tv);

    /* 3. MainAgent rule-mode chat intent injection */
    char chat_url[128];
    snprintf(chat_url, sizeof(chat_url), "http://127.0.0.1:18787/api/tasks/%lld/chat", (long long)tid);
    assert(artex_http_post_json(chat_url, "Authorization", bearer, NULL, NULL,
                                "{\"message\":\"intent Check /api/users/1\"}",
                                5, &status, &body, err, sizeof(err)) == 0);
    assert(status == 200 && body != NULL && strstr(body, "Check /api/users/1") != NULL);
    free(body);

    artex_server_stop(&srv);
    artex_engine_shutdown(&eng);
    artex_traffic_stop(&tr);
    artex_llm_pool_destroy(&pool);
    artex_db_close(&db);
    cleanup_dir(dir);
    printf("[PASS] test_http_server_and_engine\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    test_json();
    test_crypto_and_jwt();
    test_dual_graph_and_persistence();
    test_traffic_and_gui_headless();
    test_http_server_and_engine();
    printf("ALL TESTS PASSED\n");
    return 0;
}
