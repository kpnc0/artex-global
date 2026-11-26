#ifndef ARTEX_GUARD_H
#define ARTEX_GUARD_H

#include "artex_db.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ARTEX_GUARD_ALLOW = 0,
    ARTEX_GUARD_DENY  = 1,
    ARTEX_GUARD_ASK   = 2
} artex_guard_action_t;

typedef struct {
    artex_guard_action_t action;
    char rule_name[128];
    char message[256];
    int64_t pending_id;
} artex_guard_decision_t;

typedef enum {
    ARTEX_OBS_OK      = 0,
    ARTEX_OBS_BLOCKED = 1, /* 403 / WAF / rate-limit / 429 / captcha */
    ARTEX_OBS_ERROR   = 2
} artex_obs_class_t;

/* PreToolUse evaluation against DB intercept rules + built-in safety boundaries */
artex_guard_decision_t artex_guard_pre_tool(artex_db_t *db, int64_t task_id,
                                            const char *tool_name, const char *input_json);

/* PostToolUse Observer failure attribution (WAF/403/429 vs execution error vs ok) */
artex_obs_class_t artex_guard_post_tool(const char *tool_name, const char *output, bool is_error);

/* Platform-governance block framing (distinguishes platform block from target WAF) */
void artex_guard_system_block_msg(const char *reason, char *out, size_t out_sz);

/* Pattern helper supporting simple wildcards (*) and case-insensitive substring */
bool artex_match_pattern(const char *pattern, const char *text, bool regex_mode);

#ifdef __cplusplus
}
#endif

#endif /* ARTEX_GUARD_H */
