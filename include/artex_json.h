#ifndef ARTEX_JSON_H
#define ARTEX_JSON_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} artex_strbuf_t;

void artex_sb_init(artex_strbuf_t *sb);
void artex_sb_free(artex_strbuf_t *sb);
int artex_sb_reserve(artex_strbuf_t *sb, size_t extra);
int artex_sb_append_len(artex_strbuf_t *sb, const char *s, size_t n);
int artex_sb_append(artex_strbuf_t *sb, const char *s);
int artex_sb_append_char(artex_strbuf_t *sb, char c);
int artex_sb_appendf(artex_strbuf_t *sb, const char *fmt, ...);
int artex_sb_append_json_str(artex_strbuf_t *sb, const char *s);

typedef enum {
    ARTEX_JSON_NULL = 0,
    ARTEX_JSON_BOOL,
    ARTEX_JSON_NUMBER,
    ARTEX_JSON_STRING,
    ARTEX_JSON_ARRAY,
    ARTEX_JSON_OBJECT
} artex_json_type_t;

typedef struct artex_json_val artex_json_val_t;

typedef struct {
    char *key;
    artex_json_val_t *val;
} artex_json_kv_t;

struct artex_json_val {
    artex_json_type_t type;
    union {
        bool b;
        double num;
        char *str;
        struct {
            artex_json_val_t **items;
            size_t count;
            size_t cap;
        } arr;
        struct {
            artex_json_kv_t *kvs;
            size_t count;
            size_t cap;
        } obj;
    } u;
};

artex_json_val_t *artex_json_new_null(void);
artex_json_val_t *artex_json_new_bool(bool b);
artex_json_val_t *artex_json_new_number(double num);
artex_json_val_t *artex_json_new_string(const char *s);
artex_json_val_t *artex_json_new_array(void);
artex_json_val_t *artex_json_new_object(void);
void artex_json_free(artex_json_val_t *v);

artex_json_val_t *artex_json_parse(const char *input, size_t len);
char *artex_json_stringify(const artex_json_val_t *v);
int artex_json_write_sb(artex_strbuf_t *sb, const artex_json_val_t *v);

int artex_json_obj_set(artex_json_val_t *obj, const char *key, artex_json_val_t *val);
int artex_json_arr_push(artex_json_val_t *arr, artex_json_val_t *val);

const artex_json_val_t *artex_json_get(const artex_json_val_t *obj, const char *key);
const char *artex_json_get_str(const artex_json_val_t *obj, const char *key, const char *def);
int64_t artex_json_get_i64(const artex_json_val_t *obj, const char *key, int64_t def);
double artex_json_get_double(const artex_json_val_t *obj, const char *key, double def);
bool artex_json_get_bool(const artex_json_val_t *obj, const char *key, bool def);

#ifdef __cplusplus
}
#endif

#endif /* ARTEX_JSON_H */
