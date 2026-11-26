#ifndef ARTEX_H
#define ARTEX_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARTEX_VERSION "1.0.0-c"
#define ARTEX_DEFAULT_ADDR "127.0.0.1:8787"
#define ARTEX_DEFAULT_PROXY "127.0.0.1:8788"
#define ARTEX_DEFAULT_DATA_DIR "data"
#define ARTEX_DEFAULT_SKILL_DIR "skills"
#define ARTEX_DEFAULT_LANG "en"
#define ARTEX_MIN_HEARTBEAT_SEC 600

typedef struct {
    char addr[128];
    char proxy_addr[128];
    char data_dir[512];
    char skill_dir[512];
    char config_path[512];
    char lang[16];
    char cors_origins[512];
    char setup_token_env[128];
    char admin_password_env[128];
    int default_workers;
    /* Env LLM bootstrap */
    char llm_provider[32];
    char llm_model[128];
    char llm_base_url[512];
    char llm_api_key[256];
    char llm_proxy[256];
} artex_config_t;

/* Config & Path resolution */
void artex_config_init(artex_config_t *cfg);
int artex_config_load(artex_config_t *cfg, const char *override_path);
const char *artex_normalize_lang(const char *code);

/* Localized labels and output-language directive */
const char *artex_lang_directive(const char *lang);
const char *artex_severity_label(const char *lang, const char *sev);
const char *artex_status_label(const char *lang, const char *status);

/* Safe string, UTF-8, path, and time utilities */
size_t artex_strlcpy(char *dst, const char *src, size_t dst_sz);
void artex_utf8_clean(const char *in, char *out, size_t out_sz);
void artex_now_iso8601(char *out, size_t out_sz);
int64_t artex_now_unix_ms(void);
int artex_mkdir_p(const char *path);
void artex_log(const char *tag, const char *fmt, ...);

#ifdef __cplusplus
}
#endif

#endif /* ARTEX_H */
