#ifndef ARTEX_CRYPTO_H
#define ARTEX_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARTEX_SHA256_LEN 32

void artex_sha256(const uint8_t *data, size_t len, uint8_t out[ARTEX_SHA256_LEN]);
void artex_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t out[ARTEX_SHA256_LEN]);
void artex_pbkdf2_sha256(const char *password, size_t pw_len,
                         const uint8_t *salt, size_t salt_len,
                         uint32_t iterations, uint8_t *out, size_t out_len);

bool artex_consttime_eq(const void *a, const void *b, size_t len);
int artex_random_bytes(uint8_t *buf, size_t len);
int artex_random_token(char *out, size_t len);

/* Salted password hashing: $pbkdf2-sha256$<iter>$<b64salt>$<b64hash> */
int artex_password_hash(const char *password, char *out, size_t out_sz);
bool artex_password_verify(const char *password, const char *stored_hash);

/* Base64URL without padding */
size_t artex_b64url_encode(const uint8_t *in, size_t in_len, char *out, size_t out_sz);
int artex_b64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_sz, size_t *out_len);

/* HS256 JWT */
int artex_jwt_sign_hs256(const uint8_t *key, size_t key_len,
                         const char *subject, int64_t ttl_seconds,
                         char *token_out, size_t token_out_sz);
bool artex_jwt_verify_hs256(const char *token, const uint8_t *key, size_t key_len,
                            char *subject_out, size_t subject_out_sz);

/* Derive per-password-hash signing key: HMAC-SHA256(base_key, hash) */
void artex_derive_signing_key(const uint8_t *base_key, size_t base_len,
                              const char *pass_hash, uint8_t out[ARTEX_SHA256_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* ARTEX_CRYPTO_H */
