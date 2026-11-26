#ifndef ARTEX_SERVER_H
#define ARTEX_SERVER_H

#include "artex.h"
#include "artex_db.h"
#include "artex_agent.h"
#include "artex_crypto.h"
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    artex_config_t *cfg;
    artex_db_t *db;
    artex_engine_t *eng;
    artex_traffic_t *traffic;

    int listen_fd;
    bool running;
    pthread_t accept_thread;

    uint8_t jwt_key[64];
    size_t jwt_key_len;
    char setup_token[64];
    pthread_mutex_t auth_mu;
    int failed_logins;
    int64_t login_lockout_until;
} artex_server_t;

int artex_server_start(artex_server_t *srv, artex_config_t *cfg, artex_db_t *db,
                       artex_engine_t *eng, artex_traffic_t *traffic);
void artex_server_stop(artex_server_t *srv);

#ifdef __cplusplus
}
#endif

#endif /* ARTEX_SERVER_H */
