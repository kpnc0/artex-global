#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_agent.h"
#include "artex_db.h"
#include "artex_guard.h"
#include "artex_gui.h"
#include "artex_json.h"
#include "artex_llm.h"
#include "artex_server.h"
#include "artex_traffic.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void print_banner(const char *addr) {
    printf(
        "\n    _    ____ _____ _______  __\n"
        "   / \\  |  _ \\_   _| ____\\ \\/ /\n"
        "  / _ \\ | |_) || | |  _|  \\  /\n"
        " / ___ \\|  _ < | | | |___ /  \\\n"
        "/_/   \\_\\_| \\_\\|_| |_____/_/\\_\\\n\n"
        "  AI autonomous penetration testing system (C11 single binary)\n"
        "  version %s  -  listening on %s\n\n",
        ARTEX_VERSION, addr);
}

static void print_usage(const char *prog) {
    printf(
        "ARTEX v%s — Autonomous Penetration Testing System (Single C11 Binary + Raven GUI)\n\n"
        "Usage:\n"
        "  %s [serve] [options]         Start backend HTTP API, engine, proxy, and/or Raven GUI\n"
        "  %s gui [options]             Launch Raven 2D Dual-Graph Explorer\n"
        "  %s task <subcmd> ...         Manage tasks (create|list|report)\n"
        "  %s graph <subcmd> ...        Inspect/mutate exploration graph (node|edge|export)\n"
        "  %s asset <subcmd> ...        Manage assets (add|search)\n"
        "  %s guard check <tool> <json> Evaluate guard/intercept rules\n\n"
        "Options:\n"
        "  -addr <host:port>            HTTP API listen address (default: %s)\n"
        "  -data <dir>                  Data directory for JSONL stores (default: %s)\n"
        "  -proxy <host:port>           Recording proxy listen address (empty = off, default: %s)\n"
        "  --headless                   Run server/engine without launching Raven GUI\n"
        "  --task <id>                  Filter GUI to a specific task ID\n"
        "  --render-distance <n>        GUI render distance radius (default: %.0f, 0 = all)\n"
        "  -v, --version                Print version\n"
        "  -h, --help                   Show this help\n",
        ARTEX_VERSION, prog, prog, prog, prog, prog, prog,
        ARTEX_DEFAULT_ADDR, ARTEX_DEFAULT_DATA_DIR, ARTEX_DEFAULT_PROXY,
        (double)ARTEX_GUI_DEFAULT_RENDER_DISTANCE);
}

static void bootstrap_env_llm(artex_db_t *db, const artex_config_t *cfg) {
    if (!cfg->llm_api_key[0]) return;
    artex_llm_profile_t existing;
    if (artex_db_get_active_profile(db, &existing) && existing.api_key[0]) return;

    artex_llm_profile_t p;
    memset(&p, 0, sizeof(p));
    artex_strlcpy(p.name, "env-default", sizeof(p.name));
    artex_strlcpy(p.format, cfg->llm_provider[0] ? cfg->llm_provider : "openai", sizeof(p.format));
    artex_strlcpy(p.base_url, cfg->llm_base_url, sizeof(p.base_url));
    artex_strlcpy(p.proxy, cfg->llm_proxy, sizeof(p.proxy));
    artex_strlcpy(p.model, cfg->llm_model[0] ? cfg->llm_model : "gpt-4o", sizeof(p.model));
    artex_strlcpy(p.api_key, cfg->llm_api_key, sizeof(p.api_key));
    p.context_window_k = 128;
    p.max_tokens = 4096;
    p.is_default = true;
    artex_db_save_profile(db, &p);
}

static int run_runtime(artex_config_t *cfg, bool with_gui, bool headless_server) {
    artex_db_t db;
    if (artex_db_open(&db, cfg->data_dir) != 0) {
        fprintf(stderr, "error: failed to open data dir '%s'\n", cfg->data_dir);
        return 1;
    }
    bootstrap_env_llm(&db, cfg);

    artex_llm_pool_t pool;
    artex_llm_pool_init(&pool);

    artex_traffic_t traffic;
    if (artex_traffic_start(&traffic, cfg->data_dir, cfg->proxy_addr) != 0) {
        artex_log("traffic", "failed to bind proxy at %s (continuing without proxy)", cfg->proxy_addr);
    } else if (cfg->proxy_addr[0]) {
        artex_log("traffic", "recording proxy listening on %s", cfg->proxy_addr);
    }

    artex_engine_t eng;
    artex_engine_init(&eng, &db, cfg, &pool, &traffic);

    /* Restore running tasks */
    for (size_t i = 0; i < db.task_count; i++) {
        if (strcmp(db.tasks[i].status, "running") == 0 && !db.tasks[i].paused) {
            artex_db_reset_running_intents(&db, db.tasks[i].id);
            artex_engine_start_task(&eng, db.tasks[i].id);
        }
    }

    artex_server_t srv;
    bool srv_started = false;
    if (headless_server || !with_gui) {
        print_banner(cfg->addr);
        if (artex_server_start(&srv, cfg, &db, &eng, &traffic) != 0) {
            fprintf(stderr, "error: failed to bind HTTP server on %s\n", cfg->addr);
            artex_engine_shutdown(&eng);
            artex_traffic_stop(&traffic);
            artex_llm_pool_destroy(&pool);
            artex_db_close(&db);
            return 1;
        }
        srv_started = true;
        artex_log("server", "ARTEX %s listening on %s (data=%s)", ARTEX_VERSION, cfg->addr, cfg->data_dir);
    }

    int rc = 0;
    if (with_gui) {
        rc = artex_gui_run(&db);
    } else {
        signal(SIGINT, on_signal);
        signal(SIGTERM, on_signal);
        while (!g_stop) {
            struct timespec ts = {0, 200000000L};
            nanosleep(&ts, NULL);
        }
        artex_log("server", "shutting down...");
    }

    if (srv_started) artex_server_stop(&srv);
    artex_engine_shutdown(&eng);
    artex_traffic_stop(&traffic);
    artex_llm_pool_destroy(&pool);
    artex_db_close(&db);
    return rc;
}

int main(int argc, char **argv) {
    artex_config_t cfg;
    artex_config_load(&cfg, NULL);

    bool gui_mode = false;
    bool headless_mode = false;
    int idx = 1;

    if (idx < argc) {
        if (strcmp(argv[idx], "-h") == 0 || strcmp(argv[idx], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[idx], "-v") == 0 || strcmp(argv[idx], "--version") == 0 || strcmp(argv[idx], "version") == 0) {
            printf("artex %s\n", ARTEX_VERSION);
            return 0;
        }
        if (strcmp(argv[idx], "gui") == 0) {
            gui_mode = true;
            idx++;
        } else if (strcmp(argv[idx], "serve") == 0) {
            headless_mode = true;
            idx++;
        } else if (strcmp(argv[idx], "task") == 0 || strcmp(argv[idx], "graph") == 0 ||
                   strcmp(argv[idx], "asset") == 0 || strcmp(argv[idx], "guard") == 0) {
            const char *cmd = argv[idx++];
            const char *pos[16];
            int npos = 0;
            for (int j = idx; j < argc; j++) {
                if ((strcmp(argv[j], "-data") == 0 || strcmp(argv[j], "--data") == 0) && j + 1 < argc) {
                    artex_strlcpy(cfg.data_dir, argv[++j], sizeof(cfg.data_dir));
                } else if (npos < 16) {
                    pos[npos++] = argv[j];
                }
            }
            artex_db_t db;
            if (artex_db_open(&db, cfg.data_dir) != 0) return 1;

            int rc = 0;
            if (strcmp(cmd, "task") == 0 && npos >= 1) {
                const char *sub = pos[0];
                if (strcmp(sub, "create") == 0 && npos >= 2) {
                    int64_t id = artex_db_create_task(&db, pos[1], "", pos[1], 0, ARTEX_MIN_HEARTBEAT_SEC, true);
                    printf("task #%lld created\n", (long long)id);
                } else if (strcmp(sub, "list") == 0) {
                    for (size_t i = 0; i < db.task_count; i++) {
                        printf("#%lld [%s] %s\n", (long long)db.tasks[i].id, db.tasks[i].status, db.tasks[i].goal);
                    }
                } else if (strcmp(sub, "report") == 0 && npos >= 2) {
                    char *md = artex_report_markdown(&db, strtoll(pos[1], NULL, 10), cfg.lang);
                    if (md) { printf("%s", md); free(md); }
                    else rc = 1;
                } else {
                    rc = 1;
                }
            } else if (strcmp(cmd, "graph") == 0 && npos >= 1) {
                const char *sub = pos[0];
                if (strcmp(sub, "export") == 0) {
                    int64_t tid = (npos >= 2) ? strtoll(pos[1], NULL, 10) : 0;
                    char *js = artex_db_export_task_graph_json(&db, tid);
                    if (js) { printf("%s\n", js); free(js); }
                } else if (strcmp(sub, "node") == 0 && npos >= 4) {
                    int64_t tid = strtoll(pos[1], NULL, 10);
                    const char *kind = pos[2];
                    const char *sum = pos[3];
                    int64_t nid = artex_db_add_node(&db, tid, kind, "open", 5, sum, "", "cli", "cli");
                    printf("node #%lld added\n", (long long)nid);
                } else {
                    rc = 1;
                }
            } else if (strcmp(cmd, "asset") == 0 && npos >= 1) {
                const char *sub = pos[0];
                if (strcmp(sub, "add") == 0 && npos >= 3) {
                    artex_asset_t a;
                    memset(&a, 0, sizeof(a));
                    artex_strlcpy(a.type, pos[1], sizeof(a.type));
                    if (strcmp(a.type, "ip") == 0) artex_strlcpy(a.ip, pos[2], sizeof(a.ip));
                    else if (strcmp(a.type, "service") == 0 || strcmp(a.type, "endpoint") == 0) artex_strlcpy(a.url, pos[2], sizeof(a.url));
                    else artex_strlcpy(a.domain, pos[2], sizeof(a.domain));
                    int64_t aid = artex_db_upsert_asset(&db, &a, 0, 0);
                    printf("asset #%lld recorded\n", (long long)aid);
                } else if (strcmp(sub, "search") == 0) {
                    const char *q = (npos >= 2) ? pos[1] : "";
                    artex_asset_t *list = (artex_asset_t *)calloc(128, sizeof(artex_asset_t));
                    size_t n = list ? artex_db_search_assets_dsl(&db, q, list, 128) : 0;
                    for (size_t i = 0; i < n; i++) {
                        printf("#%lld [%s] domain=%s ip=%s url=%s\n",
                               (long long)list[i].id, list[i].type, list[i].domain, list[i].ip, list[i].url);
                    }
                    free(list);
                } else {
                    rc = 1;
                }
            } else if (strcmp(cmd, "guard") == 0 && npos >= 3 && strcmp(pos[0], "check") == 0) {
                artex_guard_decision_t dec = artex_guard_pre_tool(&db, 0, pos[1], pos[2]);
                printf("action=%s rule=%s msg=%s\n",
                       dec.action == ARTEX_GUARD_DENY ? "deny" : (dec.action == ARTEX_GUARD_ASK ? "ask" : "allow"),
                       dec.rule_name, dec.message);
                rc = (dec.action == ARTEX_GUARD_DENY) ? 2 : 0;
            } else {
                rc = 1;
            }

            artex_db_close(&db);
            return rc;
        }
    }

    while (idx < argc) {
        if ((strcmp(argv[idx], "-addr") == 0 || strcmp(argv[idx], "--addr") == 0) && idx + 1 < argc) {
            artex_strlcpy(cfg.addr, argv[++idx], sizeof(cfg.addr));
        } else if ((strcmp(argv[idx], "-data") == 0 || strcmp(argv[idx], "--data") == 0) && idx + 1 < argc) {
            artex_strlcpy(cfg.data_dir, argv[++idx], sizeof(cfg.data_dir));
        } else if ((strcmp(argv[idx], "-proxy") == 0 || strcmp(argv[idx], "--proxy") == 0) && idx + 1 < argc) {
            artex_strlcpy(cfg.proxy_addr, argv[++idx], sizeof(cfg.proxy_addr));
        } else if (strcmp(argv[idx], "--headless") == 0) {
            headless_mode = true;
        } else if (strcmp(argv[idx], "--gui") == 0) {
            gui_mode = true;
        } else if (strcmp(argv[idx], "--task") == 0 && idx + 1 < argc) {
            artex_gui_set_task_filter(strtoll(argv[++idx], NULL, 10));
        } else if (strcmp(argv[idx], "--render-distance") == 0 && idx + 1 < argc) {
            artex_gui_set_render_distance(strtof(argv[++idx], NULL));
        } else {
            fprintf(stderr, "error: unrecognized option '%s'\n", argv[idx]);
            return 1;
        }
        idx++;
    }

    /* Default: if neither --headless nor gui explicitly passed, run server headless if DISPLAY unset, else GUI */
    if (!gui_mode && !headless_mode) {
        const char *disp = getenv("DISPLAY");
        const char *wayl = getenv("WAYLAND_DISPLAY");
        if ((disp && disp[0]) || (wayl && wayl[0])) {
            gui_mode = true;
        } else {
            headless_mode = true;
        }
    }

    return run_runtime(&cfg, gui_mode, headless_mode);
}
