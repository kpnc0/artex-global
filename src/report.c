#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_agent.h"
#include "artex_json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int sev_rank(const char *s) {
    if (!s) return 4;
    if (strcmp(s, "critical") == 0) return 0;
    if (strcmp(s, "high") == 0) return 1;
    if (strcmp(s, "medium") == 0) return 2;
    if (strcmp(s, "low") == 0) return 3;
    return 4;
}

char *artex_report_markdown(artex_db_t *db, int64_t task_id, const char *lang) {
    if (!db) return NULL;
    artex_task_t task;
    if (!artex_db_get_task(db, task_id, &task)) return NULL;

    artex_strbuf_t sb;
    artex_sb_init(&sb);
    char now[32];
    artex_now_iso8601(now, sizeof(now));

    const char *nlang = artex_normalize_lang(lang);
    if (!nlang) nlang = ARTEX_DEFAULT_LANG;

    if (strcmp(nlang, "ko") == 0) {
        artex_sb_appendf(&sb, "# 침투 테스트 보고서: %s\n\n", task.name[0] ? task.name : "이름 없는 작업");
        artex_sb_appendf(&sb, "- **작업 목표**: %s\n", task.goal);
        artex_sb_appendf(&sb, "- **상태**: %s\n", task.status);
        artex_sb_appendf(&sb, "- **생성 시각**: %s\n\n## 요약\n\n", now);
    } else {
        artex_sb_appendf(&sb, "# Penetration Test Report: %s\n\n", task.name[0] ? task.name : "Unnamed Task");
        artex_sb_appendf(&sb, "- **Goal**: %s\n", task.goal);
        artex_sb_appendf(&sb, "- **Status**: %s\n", task.status);
        artex_sb_appendf(&sb, "- **Generated At**: %s\n\n## Summary\n\n", now);
    }

    pthread_rwlock_rdlock(&db->lock);
    artex_exp_node_t *findings = (artex_exp_node_t *)calloc(256, sizeof(artex_exp_node_t));
    size_t fcount = 0;
    size_t asset_cnt = 0;
    for (size_t i = 0; i < db->node_count && findings && fcount < 256; i++) {
        const artex_exp_node_t *n = &db->nodes[i];
        if (n->exploration_id == task_id && strcmp(n->kind, "finding") == 0 && strcmp(n->state, "confirmed") == 0) {
            findings[fcount++] = *n;
        }
    }
    for (size_t i = 0; i < db->asset_count; i++) {
        for (size_t k = 0; k < db->assets[i].task_id_count; k++) {
            if (db->assets[i].task_ids[k] == task_id) { asset_cnt++; break; }
        }
    }
    pthread_rwlock_unlock(&db->lock);

    for (size_t i = 0; i < fcount; i++) {
        for (size_t j = i + 1; j < fcount; j++) {
            if (sev_rank(findings[j].severity) < sev_rank(findings[i].severity)) {
                artex_exp_node_t tmp = findings[i];
                findings[i] = findings[j];
                findings[j] = tmp;
            }
        }
    }

    artex_sb_appendf(&sb, "- Confirmed Findings: **%zu**\n", fcount);
    artex_sb_appendf(&sb, "- Discovered Assets: **%zu**\n\n## Findings\n\n", asset_cnt);

    if (fcount == 0) {
        artex_sb_append(&sb, "_No confirmed findings recorded._\n");
    } else {
        for (size_t i = 0; i < fcount; i++) {
            const artex_exp_node_t *f = &findings[i];
            const char *sev = artex_severity_label(nlang, f->severity);
            artex_sb_appendf(&sb, "### %zu. [%s] %s\n\n", i + 1, sev, f->summary[0] ? f->summary : f->vulnclass);
            if (f->detail[0]) artex_sb_appendf(&sb, "%s\n\n", f->detail);
            if (f->poc[0]) artex_sb_appendf(&sb, "**PoC / Evidence:**\n\n```\n%s\n```\n\n", f->poc);
        }
    }
    free(findings);

    return sb.data;
}

int artex_notify_dispatch_finding(artex_db_t *db, int64_t task_id, int64_t finding_node_id, const char *lang) {
    if (!db) return 0;
    artex_notify_channel_t chans[ARTEX_MAX_NOTIFY_CHANNELS];
    size_t ccount = 0;
    artex_exp_node_t fnode;
    bool has_node = false;

    pthread_rwlock_rdlock(&db->lock);
    for (size_t i = 0; i < db->notify_channel_count; i++) {
        if (db->notify_channels[i].enabled) chans[ccount++] = db->notify_channels[i];
    }
    for (size_t i = 0; i < db->node_count; i++) {
        if (db->nodes[i].id == finding_node_id) { fnode = db->nodes[i]; has_node = true; break; }
    }
    pthread_rwlock_unlock(&db->lock);

    if (!has_node || ccount == 0) return 0;

    artex_json_val_t *payload = artex_json_new_object();
    artex_json_obj_set(payload, "event", artex_json_new_string("finding"));
    artex_json_obj_set(payload, "task_id", artex_json_new_number((double)task_id));
    artex_json_obj_set(payload, "severity", artex_json_new_string(artex_severity_label(lang, fnode.severity)));
    artex_json_obj_set(payload, "summary", artex_json_new_string(fnode.summary));
    char *body = artex_json_stringify(payload);
    artex_json_free(payload);

    int sent = 0;
    for (size_t i = 0; i < ccount; i++) {
        int st = 0;
        char *rb = NULL;
        char eb[128];
        if (artex_http_post_json(chans[i].url, NULL, NULL, NULL, NULL, body, 5, &st, &rb, eb, sizeof(eb)) == 0 && st >= 200 && st < 300) {
            sent++;
        }
        free(rb);
    }
    free(body);
    return sent;
}
