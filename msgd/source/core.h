#ifndef OPMSG_CORE_H
#define OPMSG_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "opmsg.h"

#ifdef __cplusplus
extern "C" {
#endif

#define OPMSG_URL_MAX        256
#define OPMSG_HOST_MAX       128
#define OPMSG_TOKEN_MAX      4096
#define OPMSG_MAX_EVENTS     16
#define OPMSG_SEND_QUEUE_MAX 4
#define OPMSG_DEFAULT_QR_N   6

typedef struct OpmsgConfig {
    char     base_url[OPMSG_URL_MAX];
    char     host[OPMSG_HOST_MAX];
    char     base_path[OPMSG_URL_MAX];
    uint16_t port;
    char     token[OPMSG_TOKEN_MAX];
    bool     home_registration;
    char     community_key[65]; /* Populated only on the poller copy. */
} OpmsgConfig;

bool opmsg_home_key_path(const char *base, const uint8_t hash[16], char *out, size_t cap);
bool opmsg_create_home_key(const char *path, const uint8_t bytes[32]);
bool opmsg_alert_path(const char *base, const uint8_t hash[16], char *out, size_t cap);
bool opmsg_load_installation(const char *file, char key[65]);
bool opmsg_installation_current(const char *file, const char key[65]);
bool opmsg_attach_installation(const OpmsgConfig *cfg, const char *method, const char *path);

typedef struct OpmsgEvent {
    char     message_id[OPMSG_ID_MAX];
    char     from_peer_id[OPMSG_PEER_ID_MAX];
    char     from_username[OPMSG_USERNAME_MAX];
    char     preview[OPMSG_PREVIEW_MAX];
    uint64_t from_nsa_id;
    char     sent_at[OPMSG_TIMESTAMP_MAX];
} OpmsgEvent;

typedef struct OpmsgOvlnPayload {
    uint8_t bytes[OPMSG_OVLN_DATA_SIZE];
} OpmsgOvlnPayload;

OPMSG_STATIC_ASSERT(sizeof(OpmsgOvlnPayload) == 0x50, "OpmsgOvlnPayload must be 0x50 bytes");

typedef struct OpmsgThread {
    char         peer_id[OPMSG_PEER_ID_MAX];
    OpmsgMessage msgs[OPMSG_MAX_MESSAGES];
    uint32_t     count;
    bool         valid;
} OpmsgThread;

typedef struct OpmsgPendingSend {
    char     peer_id[OPMSG_PEER_ID_MAX];
    char     body[OPMSG_SEND_BODY_MAX];
    uint64_t idempotency_seq;
} OpmsgPendingSend;

typedef struct OpmsgCommunitySignal {
    char grant[33];
    uint64_t sequence;
    bool notify;
} OpmsgCommunitySignal;

bool opmsg_community_advance(OpmsgCommunitySignal *cursor, const OpmsgCommunitySignal *next);

typedef struct OpmsgCache {
    OpmsgCommunitySignal community;
    OpmsgStatus       status;
    OpmsgConversation convs[OPMSG_MAX_CONVERSATIONS];
    uint32_t          conv_count;
    OpmsgThread       threads[OPMSG_MAX_CONVERSATIONS];
    OpmsgPendingSend  send_queue[OPMSG_SEND_QUEUE_MAX];
    uint32_t          send_head;
    uint32_t          send_count;
    uint64_t          next_idemp_seq;
    char              requested_peer[OPMSG_PEER_ID_MAX];
    char              seen_ids[16][OPMSG_ID_MAX];
    uint32_t          seen_pos;
    bool              seeded;
} OpmsgCache;

/* Copies at most dst_cap-1 bytes of UTF-8 without splitting a multi-byte sequence. */
size_t opmsg_utf8_copy(char *dst, size_t dst_cap, const char *src, size_t src_len);

/* Parses an https:// URL into host, port (default 443), and normalized base path (no trailing '/'). */
bool opmsg_parse_url(
    const char *url,
    char *host, size_t host_cap,
    uint16_t *port,
    char *base_path, size_t path_cap
);

/* Percent-encodes a path segment or query parameter value. Returns written length, or 0 on overflow/empty. */
size_t opmsg_url_encode(const char *src, char *dst, size_t dst_cap);

/* Parses an HTTP/1.x response, decoding chunked transfer encoding into decode_buf if present. */
bool opmsg_http_parse_response(
    const char *raw, size_t raw_len,
    int *out_status,
    const char **out_body, size_t *out_body_len,
    char *decode_buf, size_t decode_cap
);

/* Initializes out with OPMSG_DEFAULT_BASE_URL and an empty token. */
void opmsg_config_set_default(OpmsgConfig *out);

/* Parses msg_token.json allowing an empty token (e.g. base_url-only staging override). */
bool opmsg_parse_config_json(const char *json, size_t len, OpmsgConfig *out);

/* Parses msg_token.json. Requires non-empty token; defaults base_url if omitted. */
bool opmsg_parse_token_json(const char *json, size_t len, OpmsgConfig *out);

/* Parses {"token":"<rs256-jwt>", ...} from POST /_openpak/chat/device-token. */
bool opmsg_parse_device_token_json(const char *json, size_t len, char *out_token, size_t out_cap);

/* Loads quick-reply presets (1 per line, trims whitespace, skips empty and '#' lines). */
size_t opmsg_parse_quick_replies(
    const char *text, size_t len,
    char out[][OPMSG_QUICK_REPLY_MAX], size_t max_items
);

/* Fills the built-in default quick-reply presets. */
size_t opmsg_default_quick_replies(char out[][OPMSG_QUICK_REPLY_MAX], size_t max_items);

/* JSON parsers for /_openpak/chat endpoints. */
bool opmsg_parse_conversations_json(
    const char *json, size_t len,
    OpmsgConversation *out, size_t max_out, size_t *out_count
);

bool opmsg_parse_messages_json(
    const char *json, size_t len,
    OpmsgMessage *out, size_t max_out, size_t *out_count
);

bool opmsg_home_preview(const char *json, size_t len, OpmsgEvent *out);
bool opmsg_parse_events_json(
    const char *json, size_t len,
    OpmsgEvent *out, size_t max_out, size_t *out_count,
    char *out_latest_id, size_t latest_id_cap,
    int32_t *out_unread_count, OpmsgCommunitySignal *community
);

/* Builds {"body":"..."} JSON payload. Returns bytes written (excluding NUL), or 0 on error. */
size_t opmsg_build_send_body_json(const char *body, char *out, size_t out_cap);

/* Packs an ovln:snd tag 10001 payload (0x50 bytes): "<username>\n<preview>" + nsa_id.
 * Uses *fallback_seq (incremented) when nsa_id == 0. */
void opmsg_build_ovln_payload(
    OpmsgOvlnPayload *out,
    const char *from_username,
    const char *preview,
    uint64_t from_nsa_id,
    uint64_t *fallback_seq
);

/* In-memory cache operations (caller provides thread synchronization). */
void opmsg_cache_init(OpmsgCache *c);
void opmsg_cache_clear_data(OpmsgCache *c);
void opmsg_cache_recompute_unread(OpmsgCache *c);
void opmsg_cache_set_conversations(OpmsgCache *c, const OpmsgConversation *convs, size_t count);
void opmsg_cache_set_messages(OpmsgCache *c, const char *peer_id, const OpmsgMessage *msgs, size_t count);
uint32_t opmsg_cache_get_messages(OpmsgCache *c, const char *peer_id, OpmsgMessage *out, uint32_t max_out, bool *out_found);
void opmsg_cache_append_message(OpmsgCache *c, const char *peer_id, const OpmsgMessage *msg);
void opmsg_cache_mark_read(OpmsgCache *c, const char *peer_id);

/*
 * Records an incoming event. Updates latest_id and returns true if the event is new
 * (not previously seen) and the cache has already been seeded (so a toast should fire).
 */
bool opmsg_cache_apply_event(OpmsgCache *c, const OpmsgEvent *ev);
void opmsg_cache_mark_seen(OpmsgCache *c, const char *message_id);
bool opmsg_cache_is_seen(const OpmsgCache *c, const char *message_id);

/* Outgoing send queue operations. */
uint32_t opmsg_cache_enqueue_send(OpmsgCache *c, const char *peer_id, const char *body);
bool opmsg_cache_dequeue_send(OpmsgCache *c, OpmsgPendingSend *out);

#ifdef __cplusplus
}
#endif

#endif /* OPMSG_CORE_H */
