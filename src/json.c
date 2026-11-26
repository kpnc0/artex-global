#define _POSIX_C_SOURCE 200809L
#include "artex_json.h"
#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void artex_sb_init(artex_strbuf_t *sb) {
    if (!sb) return;
    sb->cap = 256;
    sb->len = 0;
    sb->data = (char *)malloc(sb->cap);
    if (sb->data) sb->data[0] = '\0';
    else sb->cap = 0;
}

void artex_sb_free(artex_strbuf_t *sb) {
    if (!sb) return;
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

int artex_sb_reserve(artex_strbuf_t *sb, size_t extra) {
    if (!sb) return -1;
    if (sb->len + extra + 1 <= sb->cap) return 0;
    size_t ncap = sb->cap ? sb->cap : 256;
    while (ncap < sb->len + extra + 1) {
        if (ncap > (SIZE_MAX / 2)) return -1;
        ncap *= 2;
    }
    char *p = (char *)realloc(sb->data, ncap);
    if (!p) return -1;
    sb->data = p;
    sb->cap = ncap;
    return 0;
}

int artex_sb_append_len(artex_strbuf_t *sb, const char *s, size_t n) {
    if (!sb) return -1;
    if (n == 0) return 0;
    if (artex_sb_reserve(sb, n) != 0) return -1;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

int artex_sb_append(artex_strbuf_t *sb, const char *s) {
    if (!s) return 0;
    return artex_sb_append_len(sb, s, strlen(s));
}

int artex_sb_append_char(artex_strbuf_t *sb, char c) {
    return artex_sb_append_len(sb, &c, 1);
}

int artex_sb_appendf(artex_strbuf_t *sb, const char *fmt, ...) {
    if (!sb || !fmt) return -1;
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int needed = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (needed < 0) {
        va_end(ap2);
        return -1;
    }
    if (artex_sb_reserve(sb, (size_t)needed) != 0) {
        va_end(ap2);
        return -1;
    }
    vsnprintf(sb->data + sb->len, (size_t)needed + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)needed;
    return 0;
}

int artex_sb_append_json_str(artex_strbuf_t *sb, const char *s) {
    if (!sb) return -1;
    if (!s) s = "";
    if (artex_sb_append_char(sb, '"') != 0) return -1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        switch (c) {
            case '"':  if (artex_sb_append(sb, "\\\"") != 0) return -1; break;
            case '\\': if (artex_sb_append(sb, "\\\\") != 0) return -1; break;
            case '\b': if (artex_sb_append(sb, "\\b") != 0) return -1; break;
            case '\f': if (artex_sb_append(sb, "\\f") != 0) return -1; break;
            case '\n': if (artex_sb_append(sb, "\\n") != 0) return -1; break;
            case '\r': if (artex_sb_append(sb, "\\r") != 0) return -1; break;
            case '\t': if (artex_sb_append(sb, "\\t") != 0) return -1; break;
            default:
                if (c < 0x20) {
                    if (artex_sb_appendf(sb, "\\u%04x", (unsigned)c) != 0) return -1;
                } else {
                    if (artex_sb_append_char(sb, (char)c) != 0) return -1;
                }
                break;
        }
    }
    return artex_sb_append_char(sb, '"');
}

static artex_json_val_t *alloc_val(artex_json_type_t t) {
    artex_json_val_t *v = (artex_json_val_t *)calloc(1, sizeof(artex_json_val_t));
    if (v) v->type = t;
    return v;
}

artex_json_val_t *artex_json_new_null(void) { return alloc_val(ARTEX_JSON_NULL); }
artex_json_val_t *artex_json_new_bool(bool b) {
    artex_json_val_t *v = alloc_val(ARTEX_JSON_BOOL);
    if (v) v->u.b = b;
    return v;
}
artex_json_val_t *artex_json_new_number(double num) {
    artex_json_val_t *v = alloc_val(ARTEX_JSON_NUMBER);
    if (v) v->u.num = num;
    return v;
}
artex_json_val_t *artex_json_new_string(const char *s) {
    artex_json_val_t *v = alloc_val(ARTEX_JSON_STRING);
    if (!v) return NULL;
    v->u.str = strdup(s ? s : "");
    if (!v->u.str) { free(v); return NULL; }
    return v;
}
artex_json_val_t *artex_json_new_array(void) { return alloc_val(ARTEX_JSON_ARRAY); }
artex_json_val_t *artex_json_new_object(void) { return alloc_val(ARTEX_JSON_OBJECT); }

void artex_json_free(artex_json_val_t *v) {
    if (!v) return;
    switch (v->type) {
        case ARTEX_JSON_STRING:
            free(v->u.str);
            break;
        case ARTEX_JSON_ARRAY:
            for (size_t i = 0; i < v->u.arr.count; i++) artex_json_free(v->u.arr.items[i]);
            free(v->u.arr.items);
            break;
        case ARTEX_JSON_OBJECT:
            for (size_t i = 0; i < v->u.obj.count; i++) {
                free(v->u.obj.kvs[i].key);
                artex_json_free(v->u.obj.kvs[i].val);
            }
            free(v->u.obj.kvs);
            break;
        default:
            break;
    }
    free(v);
}

int artex_json_obj_set(artex_json_val_t *obj, const char *key, artex_json_val_t *val) {
    if (!obj || obj->type != ARTEX_JSON_OBJECT || !key || !val) return -1;
    for (size_t i = 0; i < obj->u.obj.count; i++) {
        if (strcmp(obj->u.obj.kvs[i].key, key) == 0) {
            artex_json_free(obj->u.obj.kvs[i].val);
            obj->u.obj.kvs[i].val = val;
            return 0;
        }
    }
    if (obj->u.obj.count >= obj->u.obj.cap) {
        size_t ncap = obj->u.obj.cap ? obj->u.obj.cap * 2 : 8;
        artex_json_kv_t *p = (artex_json_kv_t *)realloc(obj->u.obj.kvs, ncap * sizeof(artex_json_kv_t));
        if (!p) return -1;
        obj->u.obj.kvs = p;
        obj->u.obj.cap = ncap;
    }
    char *kdup = strdup(key);
    if (!kdup) return -1;
    obj->u.obj.kvs[obj->u.obj.count].key = kdup;
    obj->u.obj.kvs[obj->u.obj.count].val = val;
    obj->u.obj.count++;
    return 0;
}

int artex_json_arr_push(artex_json_val_t *arr, artex_json_val_t *val) {
    if (!arr || arr->type != ARTEX_JSON_ARRAY || !val) return -1;
    if (arr->u.arr.count >= arr->u.arr.cap) {
        size_t ncap = arr->u.arr.cap ? arr->u.arr.cap * 2 : 8;
        artex_json_val_t **p = (artex_json_val_t **)realloc(arr->u.arr.items, ncap * sizeof(artex_json_val_t *));
        if (!p) return -1;
        arr->u.arr.items = p;
        arr->u.arr.cap = ncap;
    }
    arr->u.arr.items[arr->u.arr.count++] = val;
    return 0;
}

const artex_json_val_t *artex_json_get(const artex_json_val_t *obj, const char *key) {
    if (!obj || obj->type != ARTEX_JSON_OBJECT || !key) return NULL;
    for (size_t i = 0; i < obj->u.obj.count; i++) {
        if (strcmp(obj->u.obj.kvs[i].key, key) == 0) return obj->u.obj.kvs[i].val;
    }
    return NULL;
}

const char *artex_json_get_str(const artex_json_val_t *obj, const char *key, const char *def) {
    const artex_json_val_t *v = artex_json_get(obj, key);
    if (!v || v->type != ARTEX_JSON_STRING || !v->u.str) return def;
    return v->u.str;
}

int64_t artex_json_get_i64(const artex_json_val_t *obj, const char *key, int64_t def) {
    const artex_json_val_t *v = artex_json_get(obj, key);
    if (!v || v->type != ARTEX_JSON_NUMBER) return def;
    return (int64_t)v->u.num;
}

double artex_json_get_double(const artex_json_val_t *obj, const char *key, double def) {
    const artex_json_val_t *v = artex_json_get(obj, key);
    if (!v || v->type != ARTEX_JSON_NUMBER) return def;
    return v->u.num;
}

bool artex_json_get_bool(const artex_json_val_t *obj, const char *key, bool def) {
    const artex_json_val_t *v = artex_json_get(obj, key);
    if (!v || v->type != ARTEX_JSON_BOOL) return def;
    return v->u.b;
}

typedef struct {
    const char *p;
    const char *end;
    int depth;
} jparser_t;

static void skip_ws(jparser_t *jp) {
    while (jp->p < jp->end && (*jp->p == ' ' || *jp->p == '\t' || *jp->p == '\n' || *jp->p == '\r')) {
        jp->p++;
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int append_utf8_cp(artex_strbuf_t *sb, uint32_t cp) {
    if (cp == 0) return 0; /* strip NUL for safety */
    if (cp < 0x80) {
        return artex_sb_append_char(sb, (char)cp);
    } else if (cp < 0x800) {
        char buf[2] = { (char)(0xC0 | (cp >> 6)), (char)(0x80 | (cp & 0x3F)) };
        return artex_sb_append_len(sb, buf, 2);
    } else if (cp < 0x10000) {
        char buf[3] = {
            (char)(0xE0 | (cp >> 12)),
            (char)(0x80 | ((cp >> 6) & 0x3F)),
            (char)(0x80 | (cp & 0x3F))
        };
        return artex_sb_append_len(sb, buf, 3);
    } else if (cp <= 0x10FFFF) {
        char buf[4] = {
            (char)(0xF0 | (cp >> 18)),
            (char)(0x80 | ((cp >> 12) & 0x3F)),
            (char)(0x80 | ((cp >> 6) & 0x3F)),
            (char)(0x80 | (cp & 0x3F))
        };
        return artex_sb_append_len(sb, buf, 4);
    }
    return 0;
}

static char *parse_raw_string(jparser_t *jp) {
    if (jp->p >= jp->end || *jp->p != '"') return NULL;
    jp->p++;
    artex_strbuf_t sb;
    artex_sb_init(&sb);
    while (jp->p < jp->end) {
        char c = *jp->p++;
        if (c == '"') {
            return sb.data;
        }
        if (c == '\\') {
            if (jp->p >= jp->end) { artex_sb_free(&sb); return NULL; }
            char e = *jp->p++;
            switch (e) {
                case '"':  artex_sb_append_char(&sb, '"'); break;
                case '\\': artex_sb_append_char(&sb, '\\'); break;
                case '/':  artex_sb_append_char(&sb, '/'); break;
                case 'b':  artex_sb_append_char(&sb, '\b'); break;
                case 'f':  artex_sb_append_char(&sb, '\f'); break;
                case 'n':  artex_sb_append_char(&sb, '\n'); break;
                case 'r':  artex_sb_append_char(&sb, '\r'); break;
                case 't':  artex_sb_append_char(&sb, '\t'); break;
                case 'u': {
                    if (jp->p + 4 > jp->end) { artex_sb_free(&sb); return NULL; }
                    uint32_t cp = 0;
                    for (int i = 0; i < 4; i++) {
                        int hv = hex_val(jp->p[i]);
                        if (hv < 0) { artex_sb_free(&sb); return NULL; }
                        cp = (cp << 4) | (uint32_t)hv;
                    }
                    jp->p += 4;
                    if (cp >= 0xD800 && cp <= 0xDBFF && jp->p + 6 <= jp->end && jp->p[0] == '\\' && jp->p[1] == 'u') {
                        uint32_t lo = 0;
                        bool ok = true;
                        for (int i = 0; i < 4; i++) {
                            int hv = hex_val(jp->p[2 + i]);
                            if (hv < 0) { ok = false; break; }
                            lo = (lo << 4) | (uint32_t)hv;
                        }
                        if (ok && lo >= 0xDC00 && lo <= 0xDFFF) {
                            jp->p += 6;
                            cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                        }
                    }
                    append_utf8_cp(&sb, cp);
                    break;
                }
                default:
                    artex_sb_free(&sb);
                    return NULL;
            }
        } else {
            artex_sb_append_char(&sb, c);
        }
    }
    artex_sb_free(&sb);
    return NULL;
}

static artex_json_val_t *parse_value(jparser_t *jp);

static artex_json_val_t *parse_array(jparser_t *jp) {
    jp->p++; /* '[' */
    artex_json_val_t *arr = artex_json_new_array();
    if (!arr) return NULL;
    skip_ws(jp);
    if (jp->p < jp->end && *jp->p == ']') {
        jp->p++;
        return arr;
    }
    while (jp->p < jp->end) {
        artex_json_val_t *elem = parse_value(jp);
        if (!elem) { artex_json_free(arr); return NULL; }
        if (artex_json_arr_push(arr, elem) != 0) {
            artex_json_free(elem);
            artex_json_free(arr);
            return NULL;
        }
        skip_ws(jp);
        if (jp->p < jp->end && *jp->p == ',') {
            jp->p++;
            continue;
        }
        if (jp->p < jp->end && *jp->p == ']') {
            jp->p++;
            return arr;
        }
        break;
    }
    artex_json_free(arr);
    return NULL;
}

static artex_json_val_t *parse_object(jparser_t *jp) {
    jp->p++; /* '{' */
    artex_json_val_t *obj = artex_json_new_object();
    if (!obj) return NULL;
    skip_ws(jp);
    if (jp->p < jp->end && *jp->p == '}') {
        jp->p++;
        return obj;
    }
    while (jp->p < jp->end) {
        skip_ws(jp);
        char *key = parse_raw_string(jp);
        if (!key) { artex_json_free(obj); return NULL; }
        skip_ws(jp);
        if (jp->p >= jp->end || *jp->p != ':') {
            free(key);
            artex_json_free(obj);
            return NULL;
        }
        jp->p++;
        artex_json_val_t *val = parse_value(jp);
        if (!val) {
            free(key);
            artex_json_free(obj);
            return NULL;
        }
        int rc = artex_json_obj_set(obj, key, val);
        free(key);
        if (rc != 0) {
            artex_json_free(val);
            artex_json_free(obj);
            return NULL;
        }
        skip_ws(jp);
        if (jp->p < jp->end && *jp->p == ',') {
            jp->p++;
            continue;
        }
        if (jp->p < jp->end && *jp->p == '}') {
            jp->p++;
            return obj;
        }
        break;
    }
    artex_json_free(obj);
    return NULL;
}

static artex_json_val_t *parse_value(jparser_t *jp) {
    if (jp->depth > 128) return NULL;
    jp->depth++;
    skip_ws(jp);
    if (jp->p >= jp->end) { jp->depth--; return NULL; }

    artex_json_val_t *res = NULL;
    char c = *jp->p;
    if (c == '"') {
        char *s = parse_raw_string(jp);
        if (s) {
            res = alloc_val(ARTEX_JSON_STRING);
            if (res) res->u.str = s;
            else free(s);
        }
    } else if (c == '{') {
        res = parse_object(jp);
    } else if (c == '[') {
        res = parse_array(jp);
    } else if (c == 't' && jp->p + 4 <= jp->end && memcmp(jp->p, "true", 4) == 0) {
        jp->p += 4;
        res = artex_json_new_bool(true);
    } else if (c == 'f' && jp->p + 5 <= jp->end && memcmp(jp->p, "false", 5) == 0) {
        jp->p += 5;
        res = artex_json_new_bool(false);
    } else if (c == 'n' && jp->p + 4 <= jp->end && memcmp(jp->p, "null", 4) == 0) {
        jp->p += 4;
        res = artex_json_new_null();
    } else if (c == '-' || (c >= '0' && c <= '9')) {
        char buf[64];
        size_t n = 0;
        const char *start = jp->p;
        while (jp->p < jp->end && n + 1 < sizeof(buf)) {
            char ch = *jp->p;
            if ((ch >= '0' && ch <= '9') || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E') {
                buf[n++] = ch;
                jp->p++;
            } else {
                break;
            }
        }
        buf[n] = '\0';
        char *endp = NULL;
        double d = strtod(buf, &endp);
        if (endp && endp != buf && *endp == '\0' && isfinite(d)) {
            res = artex_json_new_number(d);
        } else {
            jp->p = start;
        }
    }
    jp->depth--;
    return res;
}

artex_json_val_t *artex_json_parse(const char *input, size_t len) {
    if (!input) return NULL;
    if (len == 0) len = strlen(input);
    jparser_t jp = { input, input + len, 0 };
    artex_json_val_t *v = parse_value(&jp);
    if (!v) return NULL;
    skip_ws(&jp);
    if (jp.p != jp.end) {
        artex_json_free(v);
        return NULL;
    }
    return v;
}

int artex_json_write_sb(artex_strbuf_t *sb, const artex_json_val_t *v) {
    if (!sb) return -1;
    if (!v) return artex_sb_append(sb, "null");
    switch (v->type) {
        case ARTEX_JSON_NULL:
            return artex_sb_append(sb, "null");
        case ARTEX_JSON_BOOL:
            return artex_sb_append(sb, v->u.b ? "true" : "false");
        case ARTEX_JSON_NUMBER: {
            double d = v->u.num;
            if (isfinite(d) && floor(d) == d && d >= -9007199254740992.0 && d <= 9007199254740992.0) {
                return artex_sb_appendf(sb, "%.0f", d);
            }
            return artex_sb_appendf(sb, "%.15g", d);
        }
        case ARTEX_JSON_STRING:
            return artex_sb_append_json_str(sb, v->u.str);
        case ARTEX_JSON_ARRAY:
            if (artex_sb_append_char(sb, '[') != 0) return -1;
            for (size_t i = 0; i < v->u.arr.count; i++) {
                if (i > 0 && artex_sb_append_char(sb, ',') != 0) return -1;
                if (artex_json_write_sb(sb, v->u.arr.items[i]) != 0) return -1;
            }
            return artex_sb_append_char(sb, ']');
        case ARTEX_JSON_OBJECT:
            if (artex_sb_append_char(sb, '{') != 0) return -1;
            for (size_t i = 0; i < v->u.obj.count; i++) {
                if (i > 0 && artex_sb_append_char(sb, ',') != 0) return -1;
                if (artex_sb_append_json_str(sb, v->u.obj.kvs[i].key) != 0) return -1;
                if (artex_sb_append_char(sb, ':') != 0) return -1;
                if (artex_json_write_sb(sb, v->u.obj.kvs[i].val) != 0) return -1;
            }
            return artex_sb_append_char(sb, '}');
    }
    return -1;
}

char *artex_json_stringify(const artex_json_val_t *v) {
    artex_strbuf_t sb;
    artex_sb_init(&sb);
    if (artex_json_write_sb(&sb, v) != 0) {
        artex_sb_free(&sb);
        return NULL;
    }
    return sb.data;
}
