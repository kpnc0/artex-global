#ifndef ARTEX_TRAFFIC_H
#define ARTEX_TRAFFIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <pthread.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARTEX_MAX_TRAFFIC_EXCHANGES 4096

typedef struct {
    int64_t id;
    int64_t ts;
    char host[256];
    char method[16];
    char url[512];
    int status;
    size_t req_len;
    size_t resp_len;
    char req_preview[512];
    char resp_preview[1024];
} artex_traffic_exchange_t;

typedef struct {
    char dir[512];
    char addr[128];
    char index_path[560];
    int listen_fd;
    bool running;
    pthread_t accept_thread;
    pthread_mutex_t mu;
    int64_t next_id;
    artex_traffic_exchange_t *items;
    size_t count;
    size_t cap;
} artex_traffic_t;

int artex_traffic_start(artex_traffic_t *tr, const char *data_dir, const char *listen_addr);
void artex_traffic_stop(artex_traffic_t *tr);

int64_t artex_traffic_record(artex_traffic_t *tr, const char *host, const char *method,
                             const char *url, int status,
                             const char *req_data, size_t req_len,
                             const char *resp_data, size_t resp_len);
size_t artex_traffic_search(artex_traffic_t *tr, const char *host, const char *q,
                            artex_traffic_exchange_t *out, size_t max_out);
bool artex_traffic_get(artex_traffic_t *tr, int64_t id, artex_traffic_exchange_t *out);
size_t artex_traffic_delete_host(artex_traffic_t *tr, const char *host);

#ifdef __cplusplus
}
#endif

#endif /* ARTEX_TRAFFIC_H */
