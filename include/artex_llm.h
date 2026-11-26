#ifndef ARTEX_LLM_H
#define ARTEX_LLM_H

#include "artex_db.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char role[16];     /* system, user, assistant, tool */
    char *content;     /* heap-allocated */
    char tool_call_id[64];
    char tool_name[64];
} artex_llm_msg_t;

typedef struct {
    char id[64];
    char name[64];
    char *arguments_json; /* heap-allocated */
} artex_llm_tool_call_t;

typedef struct {
    bool ok;
    int http_status;
    char *text; /* heap-allocated */
    artex_llm_tool_call_t *tool_calls;
    size_t tool_call_count;
    int input_tokens;
    int output_tokens;
    int cache_read_tokens;
    char error[512];
} artex_llm_response_t;

typedef struct {
    int64_t profile_id;
    int consecutive_failures;
    int64_t cooldown_until_unix;
    char last_error[256];
} artex_llm_health_entry_t;

typedef struct {
    pthread_mutex_t mu;
    artex_llm_health_entry_t entries[ARTEX_MAX_PROFILES];
    size_t count;
    int failure_threshold;
    int cooldown_sec;
    int hard_cooldown_sec;
    uint64_t rr_counter;
} artex_llm_pool_t;

void artex_llm_pool_init(artex_llm_pool_t *pool);
void artex_llm_pool_destroy(artex_llm_pool_t *pool);
void artex_llm_pool_pass(artex_llm_pool_t *pool, int64_t profile_id);
bool artex_llm_pool_trip(artex_llm_pool_t *pool, int64_t profile_id, const char *err, bool hard);
bool artex_llm_pool_is_open(artex_llm_pool_t *pool, int64_t profile_id);

/* Execute a completion call through the failover pool (OpenAI / Anthropic / OpenAI-Responses) */
artex_llm_response_t artex_llm_complete(artex_db_t *db, artex_llm_pool_t *pool,
                                        const artex_llm_msg_t *msgs, size_t msg_count,
                                        const char *tools_json, int max_tokens);
void artex_llm_response_free(artex_llm_response_t *resp);

/* Low-level HTTP/1.1 POST helper over POSIX sockets */
int artex_http_post_json(const char *url, const char *auth_header_name, const char *auth_header_val,
                         const char *extra_header_name, const char *extra_header_val,
                         const char *body_json, int timeout_sec,
                         int *out_status, char **out_body, char *err_buf, size_t err_sz);

#ifdef __cplusplus
}
#endif

#endif /* ARTEX_LLM_H */
