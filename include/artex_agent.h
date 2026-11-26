#ifndef ARTEX_AGENT_H
#define ARTEX_AGENT_H

#include "artex.h"
#include "artex_db.h"
#include "artex_guard.h"
#include "artex_llm.h"
#include "artex_traffic.h"
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARTEX_MAX_SSE_SUBS 32

typedef struct {
    pthread_mutex_t mu;
    int fds[ARTEX_MAX_SSE_SUBS];
    int64_t task_ids[ARTEX_MAX_SSE_SUBS];
    size_t count;
} artex_broadcaster_t;

void artex_broadcaster_init(artex_broadcaster_t *bc);
void artex_broadcaster_destroy(artex_broadcaster_t *bc);
int artex_broadcaster_add(artex_broadcaster_t *bc, int fd, int64_t task_id);
void artex_broadcaster_remove(artex_broadcaster_t *bc, int fd);
void artex_broadcaster_publish(artex_broadcaster_t *bc, int64_t task_id,
                               const char *event_name, const char *json_data);

typedef struct artex_engine artex_engine_t;

typedef struct {
    int64_t task_id;
    artex_engine_t *eng;
    pthread_t thread;
    bool running;
    bool stop_requested;
    pthread_mutex_t wake_mu;
    pthread_cond_t wake_cond;
    bool woken;
} artex_task_runtime_t;

struct artex_engine {
    artex_db_t *db;
    artex_config_t *cfg;
    artex_llm_pool_t *pool;
    artex_traffic_t *traffic;
    artex_broadcaster_t bc;
    pthread_mutex_t mu;
    artex_task_runtime_t *runtimes[ARTEX_MAX_TASKS];
    size_t runtime_count;
    bool shutting_down;
    int workers_per_task;
};

int artex_engine_init(artex_engine_t *eng, artex_db_t *db, artex_config_t *cfg,
                      artex_llm_pool_t *pool, artex_traffic_t *traffic);
void artex_engine_shutdown(artex_engine_t *eng);

int artex_engine_start_task(artex_engine_t *eng, int64_t task_id);
int artex_engine_pause_task(artex_engine_t *eng, int64_t task_id);
int artex_engine_resume_task(artex_engine_t *eng, int64_t task_id);
int artex_engine_stop_task(artex_engine_t *eng, int64_t task_id);
void artex_engine_notify_task(artex_engine_t *eng, int64_t task_id);

/* Tool execution & Human-in-the-loop MainAgent chat */
char *artex_tool_execute(artex_db_t *db, artex_traffic_t *tr, int64_t task_id,
                         int64_t owner_node_id, const char *worker_name,
                         const char *tool_name, const char *input_json);

char *artex_mainagent_chat(artex_engine_t *eng, int64_t task_id, const char *message);

/* Deliverable report generation (Markdown / HTML) */
char *artex_report_markdown(artex_db_t *db, int64_t task_id, const char *lang);

/* Notifications dispatch */
int artex_notify_dispatch_finding(artex_db_t *db, int64_t task_id, int64_t finding_node_id, const char *lang);

#ifdef __cplusplus
}
#endif

#endif /* ARTEX_AGENT_H */
