#ifndef OPMSG_HTTP_H
#define OPMSG_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <switch.h>
#include "core.h"

#define OPMSG_HTTP_RESP_CAP 0x8000U /* 32 KiB */

typedef enum OpmsgHttpResult {
    OPMSG_HTTP_OK        = 0,
    OPMSG_HTTP_CANCELLED = 1,
    OPMSG_HTTP_TIMEOUT   = 2,
    OPMSG_HTTP_ERR_NET   = 3,
    OPMSG_HTTP_ERR_TLS   = 4,
    OPMSG_HTTP_ERR_PARSE = 5,
    OPMSG_HTTP_ERR_LARGE = 6
} OpmsgHttpResult;

typedef struct OpmsgHttpResponse {
    int         status;
    const char *body;
    size_t      body_len;
} OpmsgHttpResponse;

/* Initializes bsd:u (using a static page-aligned transfer buffer) and ssl. */
bool opmsg_http_init(void);

/* Tears down ssl and bsd:u. */
void opmsg_http_exit(void);

/* Returns true if bsd:u and ssl are currently initialized. */
bool opmsg_http_is_ready(void);

/*
 * Performs an HTTPS GET or POST against cfg->host:cfg->port + cfg->base_path + path_and_query.
 * Sends Authorization: Bearer <bearer_override> when bearer_override is non-NULL and non-empty,
 * otherwise Authorization: Bearer <cfg->token> (never logged).
 * If idempotency_key is non-NULL, includes Idempotency-Key header.
 * If cancel_flag is non-NULL and becomes true while waiting on the response, returns OPMSG_HTTP_CANCELLED.
 * Response body pointers remain valid until the next call to opmsg_http_request.
 */
OpmsgHttpResult opmsg_http_request(
    const OpmsgConfig *cfg,
    const char *method,
    const char *path_and_query,
    const char *req_body,
    size_t req_body_len,
    const char *idempotency_key,
    const char *bearer_override,
    uint32_t timeout_ms,
    const volatile bool *cancel_flag,
    OpmsgHttpResponse *out_resp
);

#endif /* OPMSG_HTTP_H */
