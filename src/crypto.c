#define _POSIX_C_SOURCE 200809L
#include "artex_crypto.h"
#include "artex_json.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static const uint32_t K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx_t;

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (int i = 0, j = 0; i < 16; i++, j += 4) {
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) | (uint32_t)data[j + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROTR(m[i - 15], 7) ^ ROTR(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = ROTR(m[i - 2], 17) ^ ROTR(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K[i] + m[i];
        uint32_t S0 = ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += (uint64_t)ctx->datalen * 8;
    for (int j = 0; j < 8; j++) {
        ctx->data[63 - j] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xFFU);
    }
    sha256_transform(ctx, ctx->data);
    for (int j = 0; j < 8; j++) {
        hash[j * 4 + 0] = (uint8_t)((ctx->state[j] >> 24) & 0xFFU);
        hash[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xFFU);
        hash[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xFFU);
        hash[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xFFU);
    }
}

void artex_sha256(const uint8_t *data, size_t len, uint8_t out[ARTEX_SHA256_LEN]) {
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    if (data && len > 0) sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

void artex_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t out[ARTEX_SHA256_LEN]) {
    uint8_t k_pad[64];
    uint8_t tk[32];
    if (key_len > 64) {
        artex_sha256(key, key_len, tk);
        key = tk;
        key_len = 32;
    }
    memset(k_pad, 0, sizeof(k_pad));
    if (key && key_len > 0) memcpy(k_pad, key, key_len);

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }

    uint8_t inner[32];
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, 64);
    if (msg && msg_len > 0) sha256_update(&ctx, msg, msg_len);
    sha256_final(&ctx, inner);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, 64);
    sha256_update(&ctx, inner, 32);
    sha256_final(&ctx, out);
}

void artex_pbkdf2_sha256(const char *password, size_t pw_len,
                         const uint8_t *salt, size_t salt_len,
                         uint32_t iterations, uint8_t *out, size_t out_len) {
    if (!password) password = "";
    if (!out || out_len == 0) return;
    uint32_t block = 1;
    size_t off = 0;
    uint8_t *salt_buf = (uint8_t *)malloc(salt_len + 4);
    if (!salt_buf) return;
    if (salt && salt_len > 0) memcpy(salt_buf, salt, salt_len);

    while (off < out_len) {
        salt_buf[salt_len + 0] = (uint8_t)((block >> 24) & 0xFFU);
        salt_buf[salt_len + 1] = (uint8_t)((block >> 16) & 0xFFU);
        salt_buf[salt_len + 2] = (uint8_t)((block >> 8) & 0xFFU);
        salt_buf[salt_len + 3] = (uint8_t)(block & 0xFFU);

        uint8_t u[32], t[32];
        artex_hmac_sha256((const uint8_t *)password, pw_len, salt_buf, salt_len + 4, u);
        memcpy(t, u, 32);
        for (uint32_t i = 1; i < iterations; i++) {
            artex_hmac_sha256((const uint8_t *)password, pw_len, u, 32, u);
            for (int j = 0; j < 32; j++) t[j] ^= u[j];
        }
        size_t take = (out_len - off < 32) ? (out_len - off) : 32;
        memcpy(out + off, t, take);
        off += take;
        block++;
    }
    free(salt_buf);
}

bool artex_consttime_eq(const void *a, const void *b, size_t len) {
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= pa[i] ^ pb[i];
    return diff == 0;
}

int artex_random_bytes(uint8_t *buf, size_t len) {
    if (!buf || len == 0) return -1;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r <= 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}

int artex_random_token(char *out, size_t len) {
    static const char chars[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    if (!out || len == 0) return -1;
    uint8_t *rnd = (uint8_t *)malloc(len);
    if (!rnd) return -1;
    if (artex_random_bytes(rnd, len) != 0) {
        free(rnd);
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        out[i] = chars[rnd[i] % (sizeof(chars) - 1)];
    }
    out[len] = '\0';
    free(rnd);
    return 0;
}

static const char B64URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t artex_b64url_encode(const uint8_t *in, size_t in_len, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return 0;
    size_t o = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < in_len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < in_len) v |= (uint32_t)in[i + 2];

        if (o + 1 < out_sz) out[o++] = B64URL[(v >> 18) & 0x3F];
        if (o + 1 < out_sz) out[o++] = B64URL[(v >> 12) & 0x3F];
        if (i + 1 < in_len && o + 1 < out_sz) out[o++] = B64URL[(v >> 6) & 0x3F];
        if (i + 2 < in_len && o + 1 < out_sz) out[o++] = B64URL[v & 0x3F];
    }
    out[o] = '\0';
    return o;
}

static int b64url_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

int artex_b64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_sz, size_t *out_len) {
    if (!in || !out) return -1;
    while (in_len > 0 && in[in_len - 1] == '=') in_len--;
    size_t o = 0;
    uint32_t val = 0;
    int bits = -8;
    for (size_t i = 0; i < in_len; i++) {
        int d = b64url_val(in[i]);
        if (d < 0) return -1;
        val = (val << 6) | (uint32_t)d;
        bits += 6;
        if (bits >= 0) {
            if (o >= out_sz) return -1;
            out[o++] = (uint8_t)((val >> bits) & 0xFFU);
            bits -= 8;
        }
    }
    if (out_len) *out_len = o;
    return 0;
}

int artex_password_hash(const char *password, char *out, size_t out_sz) {
    if (!password || !out || out_sz < 120) return -1;
    uint8_t salt[16], dk[32];
    if (artex_random_bytes(salt, sizeof(salt)) != 0) return -1;
    const uint32_t iters = 10000;
    artex_pbkdf2_sha256(password, strlen(password), salt, sizeof(salt), iters, dk, sizeof(dk));
    char b_salt[32], b_dk[64];
    artex_b64url_encode(salt, sizeof(salt), b_salt, sizeof(b_salt));
    artex_b64url_encode(dk, sizeof(dk), b_dk, sizeof(b_dk));
    int n = snprintf(out, out_sz, "$pbkdf2-sha256$%u$%s$%s", iters, b_salt, b_dk);
    return (n > 0 && (size_t)n < out_sz) ? 0 : -1;
}

bool artex_password_verify(const char *password, const char *stored_hash) {
    if (!password || !stored_hash) return false;
    if (strncmp(stored_hash, "$pbkdf2-sha256$", 15) != 0) return false;
    const char *p = stored_hash + 15;
    char *endp = NULL;
    unsigned long iters = strtoul(p, &endp, 10);
    if (!endp || *endp != '$' || iters == 0 || iters > 1000000UL) return false;
    const char *s1 = endp + 1;
    const char *s2 = strchr(s1, '$');
    if (!s2) return false;
    uint8_t salt[32], expected[32], actual[32];
    size_t salt_len = 0, exp_len = 0;
    if (artex_b64url_decode(s1, (size_t)(s2 - s1), salt, sizeof(salt), &salt_len) != 0) return false;
    if (artex_b64url_decode(s2 + 1, strlen(s2 + 1), expected, sizeof(expected), &exp_len) != 0) return false;
    if (exp_len != 32) return false;
    artex_pbkdf2_sha256(password, strlen(password), salt, salt_len, (uint32_t)iters, actual, 32);
    return artex_consttime_eq(actual, expected, 32);
}

int artex_jwt_sign_hs256(const uint8_t *key, size_t key_len,
                         const char *subject, int64_t ttl_seconds,
                         char *token_out, size_t token_out_sz) {
    if (!key || key_len == 0 || !token_out || token_out_sz < 128) return -1;
    const char *hdr = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    int64_t now = (int64_t)time(NULL);
    int64_t exp = now + ttl_seconds;
    char payload[256];
    snprintf(payload, sizeof(payload), "{\"sub\":\"%s\",\"iat\":%lld,\"exp\":%lld}",
             subject ? subject : "ARTEX", (long long)now, (long long)exp);

    char h64[128], p64[512];
    artex_b64url_encode((const uint8_t *)hdr, strlen(hdr), h64, sizeof(h64));
    artex_b64url_encode((const uint8_t *)payload, strlen(payload), p64, sizeof(p64));

    char signing_input[700];
    snprintf(signing_input, sizeof(signing_input), "%s.%s", h64, p64);

    uint8_t mac[32];
    artex_hmac_sha256(key, key_len, (const uint8_t *)signing_input, strlen(signing_input), mac);
    char s64[64];
    artex_b64url_encode(mac, sizeof(mac), s64, sizeof(s64));

    int n = snprintf(token_out, token_out_sz, "%s.%s", signing_input, s64);
    return (n > 0 && (size_t)n < token_out_sz) ? 0 : -1;
}

bool artex_jwt_verify_hs256(const char *token, const uint8_t *key, size_t key_len,
                            char *subject_out, size_t subject_out_sz) {
    if (!token || !key || key_len == 0) return false;
    const char *dot1 = strchr(token, '.');
    if (!dot1) return false;
    const char *dot2 = strchr(dot1 + 1, '.');
    if (!dot2 || strchr(dot2 + 1, '.') != NULL) return false;

    size_t si_len = (size_t)(dot2 - token);
    uint8_t expected_mac[32], got_mac[32];
    size_t got_len = 0;
    if (artex_b64url_decode(dot2 + 1, strlen(dot2 + 1), got_mac, sizeof(got_mac), &got_len) != 0 || got_len != 32) {
        return false;
    }
    artex_hmac_sha256(key, key_len, (const uint8_t *)token, si_len, expected_mac);
    if (!artex_consttime_eq(expected_mac, got_mac, 32)) return false;

    uint8_t pbuf[1024];
    size_t plen = 0;
    if (artex_b64url_decode(dot1 + 1, (size_t)(dot2 - (dot1 + 1)), pbuf, sizeof(pbuf) - 1, &plen) != 0) {
        return false;
    }
    pbuf[plen] = '\0';
    artex_json_val_t *claims = artex_json_parse((const char *)pbuf, plen);
    if (!claims) return false;
    int64_t exp = artex_json_get_i64(claims, "exp", 0);
    const char *sub = artex_json_get_str(claims, "sub", "");
    int64_t now = (int64_t)time(NULL);
    bool valid = (exp == 0 || now <= exp);
    if (valid && subject_out && subject_out_sz > 0) {
        snprintf(subject_out, subject_out_sz, "%s", sub);
    }
    artex_json_free(claims);
    return valid;
}

void artex_derive_signing_key(const uint8_t *base_key, size_t base_len,
                              const char *pass_hash, uint8_t out[ARTEX_SHA256_LEN]) {
    if (!pass_hash || pass_hash[0] == '\0') {
        artex_sha256(base_key, base_len, out);
        return;
    }
    artex_hmac_sha256(base_key, base_len, (const uint8_t *)pass_hash, strlen(pass_hash), out);
}
