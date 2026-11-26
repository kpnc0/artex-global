#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_guard.h"
#include "artex_json.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static bool ci_substr(const char *hay, const char *needle) {
    if (!hay || !needle) return false;
    if (!needle[0]) return true;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nlen) == 0) return true;
    }
    return false;
}

static bool glob_match_ci(const char *pat, const char *txt) {
    if (!pat || !txt) return false;
    if (*pat == '\0') return *txt == '\0';
    if (*pat == '*') {
        while (*pat == '*') pat++;
        if (*pat == '\0') return true;
        while (*txt) {
            if (glob_match_ci(pat, txt)) return true;
            txt++;
        }
        return glob_match_ci(pat, txt);
    }
    if (*txt == '\0') return false;
    if (*pat == '?' || tolower((unsigned char)*pat) == tolower((unsigned char)*txt)) {
        return glob_match_ci(pat + 1, txt + 1);
    }
    return false;
}

bool artex_match_pattern(const char *pattern, const char *text, bool regex_mode) {
    if (!pattern || !pattern[0]) return true;
    if (!text) return false;
    (void)regex_mode;
    if (strchr(pattern, '*') || strchr(pattern, '?')) {
        return glob_match_ci(pattern, text);
    }
    return ci_substr(text, pattern);
}

void artex_guard_system_block_msg(const char *reason, char *out, size_t out_sz) {
    snprintf(out, out_sz,
             "[ARTEX Platform Governance - Not Target Defense] Call intercepted. Reason: %s. Operation forbidden.",
             (reason && reason[0]) ? reason : "policy");
}

artex_guard_decision_t artex_guard_pre_tool(artex_db_t *db, int64_t task_id,
                                            const char *tool_name, const char *input_json) {
    artex_guard_decision_t dec;
    memset(&dec, 0, sizeof(dec));
    dec.action = ARTEX_GUARD_ALLOW;
    if (!db || !tool_name) return dec;

    char cmd_buf[1024] = {0};
    if (input_json && input_json[0]) {
        artex_json_val_t *v = artex_json_parse(input_json, strlen(input_json));
        if (v) {
            const char *c = artex_json_get_str(v, "command", "");
            if (!c[0]) c = artex_json_get_str(v, "url", "");
            if (!c[0]) c = artex_json_get_str(v, "text", "");
            artex_strlcpy(cmd_buf, c, sizeof(cmd_buf));
            artex_json_free(v);
        } else {
            artex_strlcpy(cmd_buf, input_json, sizeof(cmd_buf));
        }
    }

    /* Evaluate rules sorted by priority descending */
    pthread_rwlock_rdlock(&db->lock);
    int best_idx = -1;
    int best_prio = -1000000;
    for (size_t i = 0; i < db->intercept_rule_count; i++) {
        const artex_intercept_rule_t *r = &db->intercept_rules[i];
        if (!r->enabled) continue;
        if (!artex_match_pattern(r->tool_pattern, tool_name, false)) continue;
        const char *target = cmd_buf[0] ? cmd_buf : (input_json ? input_json : "");
        if (r->arg_pattern[0] && !artex_match_pattern(r->arg_pattern, target, r->is_regex)) continue;
        if (best_idx < 0 || r->priority > best_prio) {
            best_idx = (int)i;
            best_prio = r->priority;
        }
    }
    if (best_idx >= 0) {
        const artex_intercept_rule_t *r = &db->intercept_rules[best_idx];
        artex_strlcpy(dec.rule_name, r->name, sizeof(dec.rule_name));
        artex_strlcpy(dec.message, r->message, sizeof(dec.message));
        if (strcmp(r->action, "deny") == 0) dec.action = ARTEX_GUARD_DENY;
        else if (strcmp(r->action, "ask") == 0) dec.action = ARTEX_GUARD_ASK;
        else dec.action = ARTEX_GUARD_ALLOW;
    }
    pthread_rwlock_unlock(&db->lock);

    if (dec.action == ARTEX_GUARD_ASK) {
        dec.pending_id = artex_db_create_intercept_pending(db, task_id, tool_name, input_json, dec.rule_name);
    }

    artex_db_add_audit(db, tool_name,
                       dec.action == ARTEX_GUARD_DENY ? "block" : (dec.action == ARTEX_GUARD_ASK ? "ask" : "allow"),
                       dec.message, cmd_buf);
    return dec;
}

artex_obs_class_t artex_guard_post_tool(const char *tool_name, const char *output, bool is_error) {
    (void)tool_name;
    if (output) {
        if (ci_substr(output, "403") || ci_substr(output, "forbidden") ||
            ci_substr(output, "waf") || ci_substr(output, "rate limit") ||
            ci_substr(output, "rate-limit") || ci_substr(output, "429") ||
            ci_substr(output, "captcha") || ci_substr(output, "blocked")) {
            return ARTEX_OBS_BLOCKED;
        }
    }
    return is_error ? ARTEX_OBS_ERROR : ARTEX_OBS_OK;
}
