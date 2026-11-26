#ifndef ARTEX_DB_H
#define ARTEX_DB_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARTEX_MAX_COMPANIES 256
#define ARTEX_MAX_SCOPES 1024
#define ARTEX_MAX_ASSETS 4096
#define ARTEX_MAX_TASKS 256
#define ARTEX_MAX_NODES 8192
#define ARTEX_MAX_EDGES 16384
#define ARTEX_MAX_ANCHORS 16384
#define ARTEX_MAX_CONSTRAINTS 1024
#define ARTEX_MAX_TASK_SCOPES 1024
#define ARTEX_MAX_ACTIVITY 16384
#define ARTEX_MAX_PROFILES 64
#define ARTEX_MAX_SETTINGS 256
#define ARTEX_MAX_INTERCEPT_RULES 256
#define ARTEX_MAX_INTERCEPT_PENDING 512
#define ARTEX_MAX_AUDIT 2048
#define ARTEX_MAX_NOTIFY_CHANNELS 64

typedef struct {
    int64_t id;
    char name[128];
    char nkey[128];
    char created_at[32];
} artex_company_t;

typedef struct {
    int64_t id;
    int64_t company_id;
    char kind[24]; /* domain, ip, cidr, icp, keyword */
    char raw[256];
    char value[256];
    char reason[256];
} artex_company_scope_t;

typedef struct {
    int64_t id;
    char type[24]; /* root_domain, ip, subdomain, app, service, endpoint */
    int64_t company_id;
    char company_source[16]; /* explicit, scope */
    int64_t task_ids[32];
    size_t task_id_count;
    char domain[256];
    char root_domain[256];
    char ip[64];
    char c_segment[64];
    int port;
    char url[512];
    char service_type[16]; /* http, other */
    char service_name[64];
    char method[16];
    int status_code;
    char page_title[256];
    char technologies[256];
    char created_at[32];
    char last_seen[32];
} artex_asset_t;

typedef struct {
    int64_t id;
    char name[128];
    char description[1024];
    char goal[1024];
    char status[24]; /* running, paused, done, failed, timeout */
    bool paused;
    bool queued;
    int timeout_seconds;
    int plan_heartbeat_seconds;
    bool coverage_enabled;
    int64_t round_no;
    int64_t llm_profile_ids[8];
    size_t llm_profile_count;
    int64_t created_unix;
    int64_t first_run_unix;
    int64_t deadline_unix;
    char created_at[32];
    char completed_at[32];
} artex_task_t;

typedef struct {
    int64_t id;
    int64_t exploration_id;
    char kind[24]; /* begin, goal, intent, fact, finding, hint, digest */
    char state[24];
    int priority; /* 0..10 */
    char summary[512];
    char detail[2048];
    char vulnclass[128];
    char severity[24]; /* critical, high, medium, low, info */
    char poc[2048];
    char origin[64];
    char owner[64];
    char blocked_reason[512];
    char delete_reason[512];
    int64_t source_task_id;
    char created_at[32];
    char updated_at[32];
} artex_exp_node_t;

typedef struct {
    int64_t exploration_id;
    int64_t src_id;
    int64_t dst_id;
    char rel[24]; /* spawns, derived_from, yields, proves, covers */
    char created_at[32];
} artex_exp_edge_t;

typedef struct {
    int64_t node_id;
    int64_t asset_id;
} artex_exp_anchor_t;

typedef struct {
    int64_t id;
    int64_t exploration_id;
    char kind[16]; /* allow, deny */
    char text[512];
    char origin[64];
    char created_at[32];
} artex_constraint_t;

typedef struct {
    int64_t id;
    int64_t exploration_id;
    char kind[24]; /* root_domain, subdomain, ip, cidr, company */
    char value[256];
    char source[24]; /* manual, auto, company */
    char reason[256];
} artex_task_scope_t;

typedef struct {
    int64_t id;
    int64_t exploration_id;
    int64_t node_id;
    char worker[64];
    char kind[32]; /* thinking, tool_use, tool_result, text, result, info, intercept_request */
    char tool[64];
    char tool_use_id[64];
    bool is_error;
    char summary[512];
    char detail[2048];
    int input_tokens;
    int output_tokens;
    int cache_read_tokens;
    char created_at[32];
} artex_activity_t;

typedef struct {
    int64_t id;
    char name[128];
    char format[32]; /* openai, anthropic, openai-responses */
    char base_url[512];
    char proxy[256];
    char model[128];
    char api_key[256];
    int priority;
    int context_window_k;
    int max_tokens;
    bool streaming;
    bool is_default;
    bool pool_exclude;
} artex_llm_profile_t;

typedef struct {
    char key[128];
    char value[1024];
} artex_setting_t;

typedef struct {
    int64_t id;
    char name[128];
    char tool_pattern[128];
    char arg_pattern[256];
    bool is_regex;
    char action[16]; /* allow, deny, ask */
    int priority;
    bool enabled;
    bool builtin;
    char message[256];
} artex_intercept_rule_t;

typedef struct {
    int64_t id;
    int64_t task_id;
    char tool[64];
    char input_json[1024];
    char rule_name[128];
    char status[16]; /* pending, approved, denied, timeout */
    char reason[256];
    char created_at[32];
} artex_intercept_pending_t;

typedef struct {
    int64_t id;
    int64_t ts;
    char tool[64];
    char action[16]; /* allow, block */
    char reason[256];
    char command[512];
} artex_audit_entry_t;

typedef struct {
    int64_t id;
    char name[128];
    char kind[32]; /* webhook, dingtalk, feishu, wecom, telegram */
    char url[512];
    bool enabled;
} artex_notify_channel_t;

typedef struct {
    char data_dir[512];
    char journal_path[560];
    pthread_rwlock_t lock;
    uint64_t revision;
    int64_t next_id;
    bool suppress_journal;

    artex_company_t *companies;
    size_t company_count;

    artex_company_scope_t *company_scopes;
    size_t company_scope_count;

    artex_asset_t *assets;
    size_t asset_count;

    artex_task_t *tasks;
    size_t task_count;

    artex_exp_node_t *nodes;
    size_t node_count;

    artex_exp_edge_t *edges;
    size_t edge_count;

    artex_exp_anchor_t *anchors;
    size_t anchor_count;

    artex_constraint_t *constraints;
    size_t constraint_count;

    artex_task_scope_t *task_scopes;
    size_t task_scope_count;

    artex_activity_t *activities;
    size_t activity_count;

    artex_llm_profile_t *profiles;
    size_t profile_count;

    artex_setting_t *settings;
    size_t setting_count;

    artex_intercept_rule_t *intercept_rules;
    size_t intercept_rule_count;

    artex_intercept_pending_t *intercept_pending;
    size_t intercept_pending_count;

    artex_audit_entry_t *audits;
    size_t audit_count;

    artex_notify_channel_t *notify_channels;
    size_t notify_channel_count;
} artex_db_t;

/* Lifecycle */
int artex_db_open(artex_db_t *db, const char *data_dir);
int artex_db_reload(artex_db_t *db);
void artex_db_close(artex_db_t *db);
uint64_t artex_db_revision(artex_db_t *db);

/* Settings */
int artex_db_set_setting(artex_db_t *db, const char *key, const char *value);
bool artex_db_get_setting(artex_db_t *db, const char *key, char *out, size_t out_sz);

/* Companies & Scopes */
int64_t artex_db_create_company(artex_db_t *db, const char *name);
int64_t artex_db_add_company_scope(artex_db_t *db, int64_t company_id, const char *kind,
                                   const char *raw, const char *reason);

/* Assets & DSL search */
int64_t artex_db_upsert_asset(artex_db_t *db, const artex_asset_t *in, int64_t owner_exp_node_id, int64_t task_id);
size_t artex_db_search_assets_dsl(artex_db_t *db, const char *dsl, artex_asset_t *out, size_t max_out);
void artex_calc_c_segment(const char *ip, char *out, size_t out_sz);

/* Tasks & Explorations */
int64_t artex_db_create_task(artex_db_t *db, const char *name, const char *description,
                             const char *goal, int timeout_sec, int heartbeat_sec, bool coverage_enabled);
bool artex_db_get_task(artex_db_t *db, int64_t task_id, artex_task_t *out);
int artex_db_set_task_status(artex_db_t *db, int64_t task_id, const char *status, bool paused);
int artex_db_bump_task_round(artex_db_t *db, int64_t task_id);

/* Exploration Nodes, Edges, Anchors, Constraints, Task Scopes */
int64_t artex_db_add_node(artex_db_t *db, int64_t exp_id, const char *kind, const char *state,
                          int priority, const char *summary, const char *detail,
                          const char *origin, const char *owner);
int64_t artex_db_add_finding(artex_db_t *db, int64_t exp_id, const char *summary, const char *detail,
                             const char *vulnclass, const char *severity, const char *poc, const char *owner);
int artex_db_update_node_state(artex_db_t *db, int64_t node_id, const char *new_state, const char *reason);
int artex_db_claim_next_intent(artex_db_t *db, int64_t exp_id, const char *worker_name, artex_exp_node_t *out);
int artex_db_reset_running_intents(artex_db_t *db, int64_t exp_id);
int artex_db_add_edge(artex_db_t *db, int64_t exp_id, int64_t src_id, int64_t dst_id, const char *rel);
int artex_db_add_anchor(artex_db_t *db, int64_t node_id, int64_t asset_id);
int64_t artex_db_add_constraint(artex_db_t *db, int64_t exp_id, const char *kind, const char *text, const char *origin);
int64_t artex_db_add_task_scope(artex_db_t *db, int64_t exp_id, const char *kind, const char *value,
                                const char *source, const char *reason);

/* Activity */
int64_t artex_db_add_activity(artex_db_t *db, const artex_activity_t *act);

/* LLM Profiles */
int64_t artex_db_save_profile(artex_db_t *db, const artex_llm_profile_t *prof);
int artex_db_set_active_profile(artex_db_t *db, int64_t profile_id);
bool artex_db_get_active_profile(artex_db_t *db, artex_llm_profile_t *out);

/* Intercept Rules, Pending, Audit, Notify */
int64_t artex_db_add_intercept_rule(artex_db_t *db, const artex_intercept_rule_t *rule);
int64_t artex_db_create_intercept_pending(artex_db_t *db, int64_t task_id, const char *tool,
                                          const char *input_json, const char *rule_name);
int artex_db_decide_intercept_pending(artex_db_t *db, int64_t pending_id, const char *status, const char *reason);
int64_t artex_db_add_audit(artex_db_t *db, const char *tool, const char *action, const char *reason, const char *cmd);
int64_t artex_db_add_notify_channel(artex_db_t *db, const char *name, const char *kind, const char *url, bool enabled);

/* JSON export helpers for API / CLI */
char *artex_db_export_task_graph_json(artex_db_t *db, int64_t task_id);

#ifdef __cplusplus
}
#endif

#endif /* ARTEX_DB_H */
