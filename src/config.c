#define _POSIX_C_SOURCE 200809L
#include "artex.h"
#include "artex_json.h"
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>

size_t artex_strlcpy(char *dst, const char *src, size_t dst_sz) {
    if (!dst || dst_sz == 0) return src ? strlen(src) : 0;
    if (!src) { dst[0] = '\0'; return 0; }
    size_t slen = strlen(src);
    size_t copy = (slen < dst_sz - 1) ? slen : (dst_sz - 1);
    if (copy > 0) memcpy(dst, src, copy);
    dst[copy] = '\0';
    return slen;
}

void artex_utf8_clean(const char *in, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    if (!in) { out[0] = '\0'; return; }
    size_t o = 0;
    const unsigned char *p = (const unsigned char *)in;
    while (*p && o + 1 < out_sz) {
        unsigned char c = *p++;
        if (c == 0x1B) {
            /* Strip ANSI CSI/OSC sequences */
            if (*p == '[') {
                p++;
                while (*p && (*p < 0x40 || *p > 0x7E)) p++;
                if (*p) p++;
            }
            continue;
        }
        if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') continue;
        out[o++] = (char)c;
    }
    out[o] = '\0';
}

void artex_now_iso8601(char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    time_t t = time(NULL);
    struct tm tm_utc;
    gmtime_r(&t, &tm_utc);
    strftime(out, out_sz, "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
}

int64_t artex_now_unix_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec / 1000);
}

int artex_mkdir_p(const char *path) {
    if (!path || !path[0]) return -1;
    char tmp[512];
    artex_strlcpy(tmp, path, sizeof(tmp));
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

void artex_log(const char *tag, const char *fmt, ...) {
    char ts[32];
    artex_now_iso8601(ts, sizeof(ts));
    fprintf(stderr, "%s [%s] ", ts, tag ? tag : "artex");
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

const char *artex_normalize_lang(const char *code) {
    if (!code) return NULL;
    while (*code == ' ' || *code == '\t') code++;
    char buf[16];
    size_t i = 0;
    while (code[i] && i + 1 < sizeof(buf)) {
        char c = (char)tolower((unsigned char)code[i]);
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') break;
        buf[i++] = c;
    }
    buf[i] = '\0';
    if (strcmp(buf, "en") == 0) return "en";
    if (strcmp(buf, "ko") == 0) return "ko";
    if (strcmp(buf, "zh") == 0) return "zh";
    if (strcmp(buf, "es") == 0) return "es";
    if (strcmp(buf, "ja") == 0) return "ja";
    return NULL;
}

const char *artex_lang_directive(const char *lang) {
    const char *n = artex_normalize_lang(lang);
    if (!n) n = ARTEX_DEFAULT_LANG;
    if (strcmp(n, "ko") == 0) {
        return "\n\n[Output Language] Write all user-facing summaries, findings, reports, and replies in Korean (한국어). Preserve commands, URLs, payloads, and raw logs verbatim.";
    } else if (strcmp(n, "zh") == 0) {
        return "\n\n[Output Language] 请使用中文编写所有面向用户的摘要、漏洞报告和回复；命令、URL、Payload 与原始日志保持原样。";
    } else if (strcmp(n, "es") == 0) {
        return "\n\n[Output Language] Redacta todos los resúmenes, hallazgos, informes y respuestas al usuario en español. Mantén comandos, URLs, payloads y registros sin cambios.";
    } else if (strcmp(n, "ja") == 0) {
        return "\n\n[Output Language] ユーザー向けの要約、脆弱性報告、応答はすべて日本語で記述してください。コマンド、URL、ペイロード、生ログはそのまま保持してください。";
    }
    return "\n\n[Output Language] Write all user-facing summaries, findings, reports, and replies in English. Preserve commands, URLs, payloads, and raw logs verbatim.";
}

const char *artex_severity_label(const char *lang, const char *sev) {
    const char *n = artex_normalize_lang(lang);
    if (!n) n = ARTEX_DEFAULT_LANG;
    if (!sev) sev = "info";
    if (strcmp(n, "ko") == 0) {
        if (strcmp(sev, "critical") == 0) return "치명적";
        if (strcmp(sev, "high") == 0) return "높음";
        if (strcmp(sev, "medium") == 0) return "중간";
        if (strcmp(sev, "low") == 0) return "낮음";
        return "정보";
    }
    if (strcmp(n, "zh") == 0) {
        if (strcmp(sev, "critical") == 0) return "严重";
        if (strcmp(sev, "high") == 0) return "高危";
        if (strcmp(sev, "medium") == 0) return "中危";
        if (strcmp(sev, "low") == 0) return "低危";
        return "信息";
    }
    if (strcmp(n, "es") == 0) {
        if (strcmp(sev, "critical") == 0) return "Crítica";
        if (strcmp(sev, "high") == 0) return "Alta";
        if (strcmp(sev, "medium") == 0) return "Media";
        if (strcmp(sev, "low") == 0) return "Baja";
        return "Info";
    }
    if (strcmp(n, "ja") == 0) {
        if (strcmp(sev, "critical") == 0) return "緊急";
        if (strcmp(sev, "high") == 0) return "高";
        if (strcmp(sev, "medium") == 0) return "中";
        if (strcmp(sev, "low") == 0) return "低";
        return "情報";
    }
    if (strcmp(sev, "critical") == 0) return "Critical";
    if (strcmp(sev, "high") == 0) return "High";
    if (strcmp(sev, "medium") == 0) return "Medium";
    if (strcmp(sev, "low") == 0) return "Low";
    return "Info";
}

const char *artex_status_label(const char *lang, const char *status) {
    (void)lang;
    return status ? status : "unknown";
}

void artex_config_init(artex_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    artex_strlcpy(cfg->addr, ARTEX_DEFAULT_ADDR, sizeof(cfg->addr));
    artex_strlcpy(cfg->proxy_addr, ARTEX_DEFAULT_PROXY, sizeof(cfg->proxy_addr));
    artex_strlcpy(cfg->data_dir, ARTEX_DEFAULT_DATA_DIR, sizeof(cfg->data_dir));
    artex_strlcpy(cfg->skill_dir, ARTEX_DEFAULT_SKILL_DIR, sizeof(cfg->skill_dir));
    artex_strlcpy(cfg->config_path, "config.json", sizeof(cfg->config_path));
    artex_strlcpy(cfg->lang, ARTEX_DEFAULT_LANG, sizeof(cfg->lang));
    cfg->default_workers = 3;
}

int artex_config_load(artex_config_t *cfg, const char *override_path) {
    if (!cfg) return -1;
    artex_config_init(cfg);

    const char *env_cfg = getenv("ARTEX_CONFIG");
    if (override_path && override_path[0]) {
        artex_strlcpy(cfg->config_path, override_path, sizeof(cfg->config_path));
    } else if (env_cfg && env_cfg[0]) {
        artex_strlcpy(cfg->config_path, env_cfg, sizeof(cfg->config_path));
    }

    FILE *f = fopen(cfg->config_path, "rb");
    if (f) {
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (sz > 0 && sz < 1024 * 1024) {
            char *buf = (char *)malloc((size_t)sz + 1);
            if (buf) {
                size_t rd = fread(buf, 1, (size_t)sz, f);
                buf[rd] = '\0';
                artex_json_val_t *root = artex_json_parse(buf, rd);
                if (root) {
                    const char *s = artex_json_get_str(root, "skill_dir", "");
                    if (s[0]) artex_strlcpy(cfg->skill_dir, s, sizeof(cfg->skill_dir));
                    const char *l = artex_normalize_lang(artex_json_get_str(root, "language", ""));
                    if (l) artex_strlcpy(cfg->lang, l, sizeof(cfg->lang));
                    const char *dd = artex_json_get_str(root, "data_dir", "");
                    if (dd[0]) artex_strlcpy(cfg->data_dir, dd, sizeof(cfg->data_dir));
                    artex_json_free(root);
                }
                free(buf);
            }
        }
        fclose(f);
    }

    const char *v;
    if ((v = getenv("ARTEX_DATA_DIR")) && v[0]) artex_strlcpy(cfg->data_dir, v, sizeof(cfg->data_dir));
    if ((v = getenv("ARTEX_SKILL_DIR")) && v[0]) artex_strlcpy(cfg->skill_dir, v, sizeof(cfg->skill_dir));
    if ((v = getenv("ARTEX_ADDR")) && v[0]) artex_strlcpy(cfg->addr, v, sizeof(cfg->addr));
    if ((v = getenv("ARTEX_PROXY")) && v[0]) artex_strlcpy(cfg->proxy_addr, v, sizeof(cfg->proxy_addr));
    if ((v = getenv("ARTEX_LANG")) && v[0]) {
        const char *l = artex_normalize_lang(v);
        if (l) artex_strlcpy(cfg->lang, l, sizeof(cfg->lang));
    }
    if ((v = getenv("ARTEX_CORS_ORIGINS")) && v[0]) artex_strlcpy(cfg->cors_origins, v, sizeof(cfg->cors_origins));
    if ((v = getenv("ARTEX_SETUP_TOKEN")) && v[0]) artex_strlcpy(cfg->setup_token_env, v, sizeof(cfg->setup_token_env));
    if ((v = getenv("ARTEX_ADMIN_PASSWORD")) && v[0]) artex_strlcpy(cfg->admin_password_env, v, sizeof(cfg->admin_password_env));

    if ((v = getenv("ARTEX_LLM_PROVIDER")) && v[0]) artex_strlcpy(cfg->llm_provider, v, sizeof(cfg->llm_provider));
    if ((v = getenv("ARTEX_LLM_MODEL")) && v[0]) artex_strlcpy(cfg->llm_model, v, sizeof(cfg->llm_model));
    if ((v = getenv("ARTEX_LLM_BASE_URL")) && v[0]) artex_strlcpy(cfg->llm_base_url, v, sizeof(cfg->llm_base_url));
    if ((v = getenv("ARTEX_LLM_PROXY")) && v[0]) artex_strlcpy(cfg->llm_proxy, v, sizeof(cfg->llm_proxy));

    if ((v = getenv("ARTEX_LLM_API_KEY")) && v[0]) {
        artex_strlcpy(cfg->llm_api_key, v, sizeof(cfg->llm_api_key));
    } else if ((v = getenv("ANTHROPIC_API_KEY")) && v[0]) {
        artex_strlcpy(cfg->llm_api_key, v, sizeof(cfg->llm_api_key));
        if (!cfg->llm_provider[0]) artex_strlcpy(cfg->llm_provider, "anthropic", sizeof(cfg->llm_provider));
    } else if ((v = getenv("OPENAI_API_KEY")) && v[0]) {
        artex_strlcpy(cfg->llm_api_key, v, sizeof(cfg->llm_api_key));
        if (!cfg->llm_provider[0]) artex_strlcpy(cfg->llm_provider, "openai", sizeof(cfg->llm_provider));
    }

    return 0;
}
