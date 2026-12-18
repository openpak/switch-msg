/*
 * openpak-msgd: opt-in boot2 sysmodule (title 0x01FE000000000F01).
 *
 * Maintains HTTPS polling against /_openpak/chat endpoints, emits native overlayDisp
 * top-left notifications via ovln:snd (tag 10001, 0x50 bytes, no message body),
 * and serves the "opmsg" CMIF IPC interface (up to 4 concurrent sessions) to
 * openpak-msg.ovl and the native Community applet.
 *
 * Token config: sdmc:/atmosphere/config/openpak/msg_token.json
 *   {"base_url": "https://lp1.nso.nintendo.net", "token": "<scoped-dm-token>"}
 * If absent or invalid, the sysmodule stays alive quietly with authenticated=0
 * and re-checks every 15 seconds. Raw tokens are never logged.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <switch.h>

#include "core.h"
#include "http.h"
#include "opmsg.h"

/*
 * Static 256 KiB inner heap matching openpak-fetchd: avoids svcSetHeapSize's
 * 2 MiB alignment constraint in pool_partition 2 while keeping RAM usage low.
 * All large buffers (BSD tmem, HTTP response, cache, thread stack) are static BSS.
 */
#define INNER_HEAP_SIZE   0x40000U
#define POLLER_STACK_SIZE 0x10000U
#define LOG_PATH          "sdmc:/atmosphere/openpak-msgd.log"
#define TOKEN_RECHECK_MS  15000ULL
#define OFFLINE_RETRY_MS  5000ULL
#define ERROR_RETRY_MS    5000ULL
#define KERNEL_ERR_CLOSED 0xf601U

u32 __nx_applet_type = AppletType_None;
u32 __nx_fs_num_sessions = 1;

void __libnx_initheap(void) {
    static u8 inner_heap[INNER_HEAP_SIZE];
    extern void *fake_heap_start;
    extern void *fake_heap_end;
    fake_heap_start = inner_heap;
    fake_heap_end = inner_heap + sizeof(inner_heap);
}

void __appInit(void) {
    Result rc = smInitialize();
    if (R_FAILED(rc)) return;

    rc = setsysInitialize();
    if (R_SUCCEEDED(rc)) {
        SetSysFirmwareVersion fw;
        if (R_SUCCEEDED(setsysGetFirmwareVersion(&fw))) {
            hosversionSet(MAKEHOSVERSION(fw.major, fw.minor, fw.micro));
        }
        setsysExit();
    }

    if (R_SUCCEEDED(fsInitialize())) {
        fsdevMountSdmc();
    }
}

void __appExit(void) {
    fsdevUnmountAll();
    fsExit();
    smExit();
}

static Mutex       g_lock;
static OpmsgCache  g_cache;
static OpmsgConfig g_cfg;
static UEvent      g_wake_event;
static u8          g_poller_stack[POLLER_STACK_SIZE] __attribute__((aligned(0x1000)));
static Thread      g_poller_thread;

static volatile bool g_running = true;
static volatile bool g_wake_poller = false;
static volatile bool g_refresh_requested = false;

static OvlnSender g_ovln_sender;
static bool       g_ovln_inited = false;
static bool       g_ovln_ok = false;
static uint64_t   g_ovln_seq = 1;

/* Scratch arrays used exclusively by the poller thread. */
static OpmsgConversation g_tmp_convs[OPMSG_MAX_CONVERSATIONS];
static OpmsgMessage      g_tmp_msgs[OPMSG_MAX_MESSAGES];
static OpmsgEvent        g_tmp_events[OPMSG_MAX_EVENTS];

static u64 now_ms(void) {
    return armTicksToNs(armGetSystemTick()) / 1000000ULL;
}

static void rotate_log_if_needed(void) {
    struct stat st;
    if (stat(LOG_PATH, &st) == 0 && st.st_size > 128 * 1024) {
        remove(LOG_PATH ".1");
        rename(LOG_PATH, LOG_PATH ".1");
    }
}

static void lg(const char *fmt, ...) {
    rotate_log_if_needed();
    char line[320];
    int n = snprintf(line, sizeof(line), "[%7llu ms] ", (unsigned long long)now_ms());
    if (n < 0 || (size_t)n >= sizeof(line) - 2) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line + n, sizeof(line) - (size_t)n - 2, fmt, ap);
    va_end(ap);
    strcat(line, "\n");

    FILE *f = fopen(LOG_PATH, "ab");
    if (!f) return;
    fputs(line, f);
    fflush(f);
    fclose(f);
}

static void wake_poller(bool request_refresh) {
    if (request_refresh) g_refresh_requested = true;
    g_wake_poller = true;
    ueventSignal(&g_wake_event);
}

static void sleep_interruptible_ms(u64 ms) {
    if (ms == 0) return;
    u64 timeout_ns = (ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : ms * 1000000ULL;
    waitSingle(waiterForUEvent(&g_wake_event), timeout_ns);
}

/* ---- ovln:snd notifications ------------------------------------------------------------ */

static bool ensure_ovln_sender(void) {
    if (g_ovln_ok) return true;
    if (!g_ovln_inited) {
        Result rc = ovlnsndInitialize();
        if (R_FAILED(rc)) return false;
        g_ovln_inited = true;
    }

    OvlnSourceName src;
    memset(&src, 0, sizeof(src));
    memcpy(src.name, OPMSG_OVLN_SOURCE, strlen(OPMSG_OVLN_SOURCE));

    OvlnQueueAttribute attr;
    memset(&attr, 0, sizeof(attr));
    attr.queue_length = 4;

    Result rc = ovlnsndOpenSender(&g_ovln_sender, &src, attr);
    if (R_SUCCEEDED(rc)) {
        g_ovln_ok = true;
    }
    return g_ovln_ok;
}

static void send_dm_toast(const char *from_username, uint64_t from_nsa_id) {
    if (!ensure_ovln_sender()) return;

    OpmsgOvlnPayload payload;
    opmsg_build_ovln_payload(&payload, from_username, from_nsa_id, &g_ovln_seq);

    OvlnRawMessage msg;
    memset(&msg, 0, sizeof(msg));
    msg.tag = OPMSG_OVLN_TAG;
    msg.data_size = OPMSG_OVLN_DATA_SIZE;
    memcpy(msg.data, payload.bytes, sizeof(payload.bytes));

    OvlnSendOption opt;
    memset(&opt, 0, sizeof(opt));
    opt.enqueue_position = OvlnEnqueuePosition_Back;
    opt.overflow_option = OvlnOverflowOption_RemoveFront;

    Result rc = ovlnsndSend(&g_ovln_sender, opt, &msg);
    if (R_FAILED(rc)) {
        lg("ovlnsndSend failed rc=0x%x", rc);
    }
}

/* ---- Token loading --------------------------------------------------------------------- */

static bool reload_token_config(void) {
    FILE *f = fopen(OPMSG_TOKEN_PATH, "rb");
    if (!f) {
        mutexLock(&g_lock);
        bool was_auth = g_cache.status.authenticated != 0;
        g_cache.status.authenticated = 0;
        g_cache.status.last_error = OPMSG_ERR_NOT_AUTHENTICATED;
        if (was_auth) {
            opmsg_cache_clear_data(&g_cache);
            memset(&g_cfg, 0, sizeof(g_cfg));
            lg("token file removed; entering unauthenticated state");
        }
        mutexUnlock(&g_lock);
        return false;
    }

    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';

    OpmsgConfig parsed;
    bool ok = opmsg_parse_token_json(buf, n, &parsed);
    memset(buf, 0, sizeof(buf));

    mutexLock(&g_lock);
    if (!ok) {
        bool was_auth = g_cache.status.authenticated != 0;
        g_cache.status.authenticated = 0;
        g_cache.status.last_error = OPMSG_ERR_NOT_AUTHENTICATED;
        if (was_auth) {
            opmsg_cache_clear_data(&g_cache);
            memset(&g_cfg, 0, sizeof(g_cfg));
            lg("token file invalid; entering unauthenticated state");
        }
        mutexUnlock(&g_lock);
        return false;
    }

    bool changed = (g_cache.status.authenticated == 0) ||
                   (strcmp(parsed.base_url, g_cfg.base_url) != 0) ||
                   (strcmp(parsed.token, g_cfg.token) != 0);
    if (changed) {
        g_cfg = parsed;
        g_cache.status.authenticated = 1;
        g_cache.status.last_error = OPMSG_OK;
        opmsg_cache_clear_data(&g_cache);
        g_ovln_seq = 1;
        lg("loaded token config for host=%s port=%u", g_cfg.host, (unsigned)g_cfg.port);
    }
    mutexUnlock(&g_lock);
    memset(&parsed, 0, sizeof(parsed));
    return true;
}

/* ---- Backend sync helpers (poller thread only) ----------------------------------------- */

static uint32_t map_http_error(OpmsgHttpResult hr) {
    switch (hr) {
        case OPMSG_HTTP_OK:        return OPMSG_OK;
        case OPMSG_HTTP_ERR_PARSE: return OPMSG_ERR_PARSE;
        case OPMSG_HTTP_ERR_LARGE: return OPMSG_ERR_PARSE;
        default:                   return OPMSG_ERR_NETWORK;
    }
}

static bool handle_auth_status(int status) {
    if (status == 401 || status == 403) {
        mutexLock(&g_lock);
        g_cache.status.authenticated = 0;
        g_cache.status.last_error = OPMSG_ERR_NOT_AUTHENTICATED;
        mutexUnlock(&g_lock);
        opmsg_http_exit();
        lg("server rejected token with HTTP %d", status);
        return false;
    }
    return true;
}

static bool fetch_conversations(const OpmsgConfig *cfg) {
    OpmsgHttpResponse resp;
    OpmsgHttpResult hr = opmsg_http_request(
        cfg, "GET", "/_openpak/chat/conversations", NULL, 0, NULL, 10000, NULL, &resp
    );
    if (hr != OPMSG_HTTP_OK) {
        mutexLock(&g_lock);
        g_cache.status.last_error = map_http_error(hr);
        mutexUnlock(&g_lock);
        return false;
    }
    if (!handle_auth_status(resp.status)) return false;
    if (resp.status != 200) {
        mutexLock(&g_lock);
        g_cache.status.last_error = OPMSG_ERR_HTTP;
        mutexUnlock(&g_lock);
        return false;
    }

    size_t count = 0;
    if (!opmsg_parse_conversations_json(resp.body, resp.body_len, g_tmp_convs, OPMSG_MAX_CONVERSATIONS, &count)) {
        mutexLock(&g_lock);
        g_cache.status.last_error = OPMSG_ERR_PARSE;
        mutexUnlock(&g_lock);
        return false;
    }

    mutexLock(&g_lock);
    opmsg_cache_set_conversations(&g_cache, g_tmp_convs, count);
    g_cache.status.last_error = OPMSG_OK;
    mutexUnlock(&g_lock);
    return true;
}

static bool fetch_messages(const OpmsgConfig *cfg, const char *peer_id) {
    if (!peer_id || peer_id[0] == '\0') return false;
    char enc[OPMSG_PEER_ID_MAX * 3];
    if (opmsg_url_encode(peer_id, enc, sizeof(enc)) == 0) return false;

    char path[320];
    int n = snprintf(path, sizeof(path), "/_openpak/chat/conversations/%s/messages?limit=%u", enc, (unsigned)OPMSG_MAX_MESSAGES);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;

    OpmsgHttpResponse resp;
    OpmsgHttpResult hr = opmsg_http_request(cfg, "GET", path, NULL, 0, NULL, 10000, NULL, &resp);
    if (hr != OPMSG_HTTP_OK) {
        mutexLock(&g_lock);
        g_cache.status.last_error = map_http_error(hr);
        mutexUnlock(&g_lock);
        return false;
    }
    if (!handle_auth_status(resp.status)) return false;
    if (resp.status != 200) {
        mutexLock(&g_lock);
        g_cache.status.last_error = OPMSG_ERR_HTTP;
        mutexUnlock(&g_lock);
        return false;
    }

    size_t count = 0;
    if (!opmsg_parse_messages_json(resp.body, resp.body_len, g_tmp_msgs, OPMSG_MAX_MESSAGES, &count)) {
        mutexLock(&g_lock);
        g_cache.status.last_error = OPMSG_ERR_PARSE;
        mutexUnlock(&g_lock);
        return false;
    }

    mutexLock(&g_lock);
    opmsg_cache_set_messages(&g_cache, peer_id, g_tmp_msgs, count);
    g_cache.status.last_error = OPMSG_OK;
    mutexUnlock(&g_lock);
    return true;
}

static void drain_send_queue(const OpmsgConfig *cfg) {
    for (;;) {
        OpmsgPendingSend item;
        mutexLock(&g_lock);
        bool have = opmsg_cache_dequeue_send(&g_cache, &item);
        mutexUnlock(&g_lock);
        if (!have) break;

        char enc[OPMSG_PEER_ID_MAX * 3];
        if (opmsg_url_encode(item.peer_id, enc, sizeof(enc)) == 0) continue;

        char path[320];
        int pn = snprintf(path, sizeof(path), "/_openpak/chat/conversations/%s/messages", enc);
        if (pn <= 0 || (size_t)pn >= sizeof(path)) continue;

        char body_json[1280];
        size_t jlen = opmsg_build_send_body_json(item.body, body_json, sizeof(body_json));
        if (jlen == 0) continue;

        char idemp[64];
        snprintf(idemp, sizeof(idemp), "msgd-%llu", (unsigned long long)item.idempotency_seq);

        OpmsgHttpResponse resp;
        OpmsgHttpResult hr = opmsg_http_request(
            cfg, "POST", path, body_json, jlen, idemp, 10000, NULL, &resp
        );
        if (hr != OPMSG_HTTP_OK) {
            mutexLock(&g_lock);
            g_cache.status.last_error = map_http_error(hr);
            mutexUnlock(&g_lock);
            lg("send DM failed hr=%d", (int)hr);
            continue;
        }
        if (!handle_auth_status(resp.status)) break;
        if (resp.status >= 200 && resp.status < 300) {
            fetch_messages(cfg, item.peer_id);
            fetch_conversations(cfg);
        } else {
            mutexLock(&g_lock);
            g_cache.status.last_error = OPMSG_ERR_HTTP;
            mutexUnlock(&g_lock);
            lg("send DM HTTP %d", resp.status);
        }
    }
}

static OpmsgHttpResult poll_events(const OpmsgConfig *cfg, bool seed_only, bool *out_any_new) {
    if (out_any_new) *out_any_new = false;

    char latest[OPMSG_ID_MAX];
    mutexLock(&g_lock);
    memcpy(latest, g_cache.status.latest_id, sizeof(latest));
    mutexUnlock(&g_lock);

    char enc_after[OPMSG_ID_MAX * 3];
    enc_after[0] = '\0';
    if (latest[0] != '\0') {
        opmsg_url_encode(latest, enc_after, sizeof(enc_after));
    }

    char path[320];
    if (enc_after[0] != '\0') {
        snprintf(
            path, sizeof(path),
            "/_openpak/chat/events?after_id=%s&timeout=%s",
            enc_after, seed_only ? "0" : "20s"
        );
    } else {
        snprintf(path, sizeof(path), "/_openpak/chat/events?timeout=%s", seed_only ? "0" : "20s");
    }

    uint32_t timeout_ms = seed_only ? 10000U : 25000U;
    OpmsgHttpResponse resp;
    OpmsgHttpResult hr = opmsg_http_request(
        cfg, "GET", path, NULL, 0, NULL, timeout_ms, seed_only ? NULL : &g_wake_poller, &resp
    );
    if (hr != OPMSG_HTTP_OK) {
        return hr;
    }
    if (!handle_auth_status(resp.status)) {
        return OPMSG_HTTP_ERR_NET;
    }
    if (resp.status == 204 || resp.status == 304) {
        mutexLock(&g_lock);
        if (seed_only) g_cache.seeded = true;
        g_cache.status.last_error = OPMSG_OK;
        mutexUnlock(&g_lock);
        return OPMSG_HTTP_OK;
    }
    if (resp.status != 200) {
        mutexLock(&g_lock);
        g_cache.status.last_error = OPMSG_ERR_HTTP;
        mutexUnlock(&g_lock);
        return OPMSG_HTTP_ERR_PARSE;
    }

    size_t count = 0;
    char new_latest[OPMSG_ID_MAX];
    int32_t unread_count = -1;
    if (!opmsg_parse_events_json(
            resp.body, resp.body_len,
            g_tmp_events, OPMSG_MAX_EVENTS, &count,
            new_latest, sizeof(new_latest), &unread_count)) {
        mutexLock(&g_lock);
        g_cache.status.last_error = OPMSG_ERR_PARSE;
        mutexUnlock(&g_lock);
        return OPMSG_HTTP_ERR_PARSE;
    }

    bool any_new = false;
    bool notify_mask[OPMSG_MAX_EVENTS];
    memset(notify_mask, 0, sizeof(notify_mask));

    mutexLock(&g_lock);
    for (size_t i = 0; i < count; i++) {
        if (seed_only) {
            opmsg_cache_mark_seen(&g_cache, g_tmp_events[i].message_id);
            if (g_tmp_events[i].message_id[0] != '\0') {
                opmsg_utf8_copy(
                    g_cache.status.latest_id, sizeof(g_cache.status.latest_id),
                    g_tmp_events[i].message_id, strlen(g_tmp_events[i].message_id)
                );
            }
        } else {
            if (opmsg_cache_apply_event(&g_cache, &g_tmp_events[i])) {
                notify_mask[i] = true;
                any_new = true;
                /* If this peer's thread is cached, schedule a refresh. */
                for (int t = 0; t < OPMSG_MAX_CONVERSATIONS; t++) {
                    if (g_cache.threads[t].valid &&
                        strcmp(g_cache.threads[t].peer_id, g_tmp_events[i].from_peer_id) == 0) {
                        opmsg_utf8_copy(
                            g_cache.requested_peer, sizeof(g_cache.requested_peer),
                            g_tmp_events[i].from_peer_id, strlen(g_tmp_events[i].from_peer_id)
                        );
                        break;
                    }
                }
            }
        }
    }
    if (new_latest[0] != '\0') {
        opmsg_utf8_copy(g_cache.status.latest_id, sizeof(g_cache.status.latest_id), new_latest, strlen(new_latest));
    }
    if (unread_count >= 0) {
        g_cache.status.unread_count = (uint32_t)unread_count;
    }
    if (seed_only) {
        g_cache.seeded = true;
    }
    g_cache.status.last_error = OPMSG_OK;
    mutexUnlock(&g_lock);

    if (!seed_only) {
        for (size_t i = 0; i < count; i++) {
            if (notify_mask[i]) {
                send_dm_toast(g_tmp_events[i].from_username, g_tmp_events[i].from_nsa_id);
            }
        }
    }

    if (out_any_new) *out_any_new = any_new;
    return OPMSG_HTTP_OK;
}

static bool is_network_connected(void) {
    NifmInternetConnectionType type = 0;
    NifmInternetConnectionStatus status = 0;
    u32 strength = 0;
    Result rc = nifmGetInternetConnectionStatus(&type, &strength, &status);
    return R_SUCCEEDED(rc) && status == NifmInternetConnectionStatus_Connected;
}

static void poller_thread_main(void *arg) {
    (void)arg;
    lg("openpak-msgd poller started (tid 01FE000000000F01)");

    bool nifm_ok = false;
    while (g_running && !nifm_ok) {
        if (R_SUCCEEDED(nifmInitialize(NifmServiceType_User))) {
            nifm_ok = true;
        } else {
            sleep_interruptible_ms(2000);
        }
    }

    u64 last_token_check = 0;

    while (g_running) {
        g_wake_poller = false;
        ueventClear(&g_wake_event);

        u64 now = now_ms();
        mutexLock(&g_lock);
        bool authed = g_cache.status.authenticated != 0;
        mutexUnlock(&g_lock);

        if (!authed || g_refresh_requested || (now - last_token_check) >= TOKEN_RECHECK_MS) {
            authed = reload_token_config();
            last_token_check = now;
        }

        if (!authed) {
            g_refresh_requested = false;
            opmsg_http_exit();
            sleep_interruptible_ms(TOKEN_RECHECK_MS);
            continue;
        }

        if (!is_network_connected()) {
            mutexLock(&g_lock);
            g_cache.status.connected = 0;
            g_cache.status.last_error = OPMSG_ERR_OFFLINE;
            mutexUnlock(&g_lock);
            opmsg_http_exit();
            sleep_interruptible_ms(OFFLINE_RETRY_MS);
            continue;
        }

        mutexLock(&g_lock);
        g_cache.status.connected = 1;
        OpmsgConfig cfg = g_cfg;
        bool seeded = g_cache.seeded;
        mutexUnlock(&g_lock);

        if (!opmsg_http_init()) {
            mutexLock(&g_lock);
            g_cache.status.last_error = OPMSG_ERR_NETWORK;
            mutexUnlock(&g_lock);
            memset(&cfg, 0, sizeof(cfg));
            sleep_interruptible_ms(ERROR_RETRY_MS);
            continue;
        }

        drain_send_queue(&cfg);

        if (!seeded) {
            OpmsgHttpResult hr = poll_events(&cfg, true, NULL);
            if (hr == OPMSG_HTTP_OK) {
                fetch_conversations(&cfg);
            } else {
                memset(&cfg, 0, sizeof(cfg));
                sleep_interruptible_ms(ERROR_RETRY_MS);
                continue;
            }
        }

        if (g_refresh_requested) {
            g_refresh_requested = false;
            fetch_conversations(&cfg);
        }

        char req_peer[OPMSG_PEER_ID_MAX];
        mutexLock(&g_lock);
        memcpy(req_peer, g_cache.requested_peer, sizeof(req_peer));
        g_cache.requested_peer[0] = '\0';
        mutexUnlock(&g_lock);

        if (req_peer[0] != '\0') {
            fetch_messages(&cfg, req_peer);
        }

        mutexLock(&g_lock);
        bool more_work = (g_cache.send_count > 0) || (g_cache.requested_peer[0] != '\0') || !g_cache.status.authenticated;
        mutexUnlock(&g_lock);

        if (more_work || g_wake_poller || g_refresh_requested) {
            memset(&cfg, 0, sizeof(cfg));
            continue;
        }

        bool any_new = false;
        OpmsgHttpResult hr = poll_events(&cfg, false, &any_new);
        if (hr == OPMSG_HTTP_OK && any_new) {
            fetch_conversations(&cfg);
        } else if (hr == OPMSG_HTTP_TIMEOUT) {
            sleep_interruptible_ms(1000);
        } else if (hr != OPMSG_HTTP_OK && hr != OPMSG_HTTP_CANCELLED) {
            mutexLock(&g_lock);
            if (g_cache.status.authenticated) {
                g_cache.status.last_error = map_http_error(hr);
            }
            mutexUnlock(&g_lock);
            sleep_interruptible_ms(ERROR_RETRY_MS);
        }

        memset(&cfg, 0, sizeof(cfg));
    }

    opmsg_http_exit();
    if (g_ovln_ok) ovlnsndCloseSender(&g_ovln_sender);
    if (g_ovln_inited) ovlnsndExit();
    if (nifm_ok) nifmExit();
}

/* ---- CMIF IPC server ("opmsg") --------------------------------------------------------- */

static void write_cmif_reply(void *tls, Result res, const void *payload, u32 payload_size) {
    u32 actual_size = 16U + (u32)sizeof(CmifOutHeader) + payload_size;
    HipcRequest hipc = hipcMakeRequestInline(tls,
        .type = 0,
        .num_data_words = (actual_size + 3U) / 4U,
    );
    CmifOutHeader *out = (CmifOutHeader *)cmifGetAlignedDataStart(hipc.data_words, tls);
    out->magic = CMIF_OUT_HEADER_MAGIC;
    out->version = 0;
    out->result = res;
    out->token = 0;
    if (payload && payload_size > 0) {
        memcpy(out + 1, payload, payload_size);
    }
}

/* Returns true if a reply should be sent on the session handle, false to close the session. */
static bool handle_ipc_message(void *tls) {
    HipcParsedRequest req = hipcParseRequest(tls);

    if (req.meta.type == CmifCommandType_Close) {
        return false;
    }

    if (!req.data.data_words || req.meta.num_data_words == 0) {
        write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), NULL, 0);
        return true;
    }

    const u8 *tls_base = (const u8 *)tls;
    const u8 *data_start = (const u8 *)cmifGetAlignedDataStart(req.data.data_words, tls);
    const u8 *data_end = (const u8 *)(req.data.data_words + req.meta.num_data_words);
    if (data_end > tls_base + 0x100 || data_end < data_start + sizeof(CmifInHeader)) {
        write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), NULL, 0);
        return true;
    }

    CmifInHeader hdr;
    memcpy(&hdr, data_start, sizeof(hdr));
    if (hdr.magic != CMIF_IN_HEADER_MAGIC) {
        write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), NULL, 0);
        return true;
    }

    const u8 *in_data = data_start + sizeof(CmifInHeader);
    size_t in_avail = (size_t)(data_end - in_data);

    if (req.meta.type == CmifCommandType_Control ||
        req.meta.type == CmifCommandType_LegacyControl ||
        req.meta.type == CmifCommandType_ControlWithContext) {
        if (hdr.command_id == 3) { /* QueryPointerBufferSize */
            u16 ptr_sz = 0;
            write_cmif_reply(tls, 0, &ptr_sz, sizeof(ptr_sz));
        } else {
            write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_IncompatSysVer), NULL, 0);
        }
        return true;
    }

    if (req.meta.type != CmifCommandType_Request &&
        req.meta.type != CmifCommandType_LegacyRequest &&
        req.meta.type != CmifCommandType_RequestWithContext) {
        write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), NULL, 0);
        return true;
    }

    switch (hdr.command_id) {
        case OPMSG_CMD_GET_STATUS: {
            OpmsgStatus st;
            mutexLock(&g_lock);
            st = g_cache.status;
            mutexUnlock(&g_lock);
            write_cmif_reply(tls, 0, &st, sizeof(st));
            return true;
        }

        case OPMSG_CMD_LIST_CONVERSATIONS: {
            if (req.meta.num_recv_buffers < 1) {
                write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), NULL, 0);
                return true;
            }
            void *dst = hipcGetBufferAddress(&req.data.recv_buffers[0]);
            size_t dst_sz = hipcGetBufferSize(&req.data.recv_buffers[0]);
            uint32_t cap = (uint32_t)(dst_sz / sizeof(OpmsgConversation));
            uint32_t count = 0;

            mutexLock(&g_lock);
            count = g_cache.conv_count < cap ? g_cache.conv_count : cap;
            if (dst && count > 0) {
                memcpy(dst, g_cache.convs, (size_t)count * sizeof(OpmsgConversation));
            }
            mutexUnlock(&g_lock);

            write_cmif_reply(tls, 0, &count, sizeof(count));
            return true;
        }

        case OPMSG_CMD_LIST_MESSAGES: {
            if (in_avail < OPMSG_PEER_ID_MAX || req.meta.num_recv_buffers < 1) {
                write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), NULL, 0);
                return true;
            }
            char peer_id[OPMSG_PEER_ID_MAX];
            memcpy(peer_id, in_data, OPMSG_PEER_ID_MAX);
            peer_id[OPMSG_PEER_ID_MAX - 1] = '\0';

            void *dst = hipcGetBufferAddress(&req.data.recv_buffers[0]);
            size_t dst_sz = hipcGetBufferSize(&req.data.recv_buffers[0]);
            uint32_t cap = (uint32_t)(dst_sz / sizeof(OpmsgMessage));

            bool found = false;
            mutexLock(&g_lock);
            uint32_t count = opmsg_cache_get_messages(&g_cache, peer_id, (OpmsgMessage *)dst, cap, &found);
            if (!found && peer_id[0] != '\0') {
                opmsg_utf8_copy(g_cache.requested_peer, sizeof(g_cache.requested_peer), peer_id, strlen(peer_id));
            }
            mutexUnlock(&g_lock);

            if (!found && peer_id[0] != '\0') {
                wake_poller(false);
            }

            write_cmif_reply(tls, 0, &count, sizeof(count));
            return true;
        }

        case OPMSG_CMD_SEND_MESSAGE: {
            if (in_avail < OPMSG_PEER_ID_MAX || req.meta.num_send_buffers < 1) {
                write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), NULL, 0);
                return true;
            }
            char peer_id[OPMSG_PEER_ID_MAX];
            memcpy(peer_id, in_data, OPMSG_PEER_ID_MAX);
            peer_id[OPMSG_PEER_ID_MAX - 1] = '\0';

            const void *src = hipcGetBufferAddress(&req.data.send_buffers[0]);
            size_t src_sz = hipcGetBufferSize(&req.data.send_buffers[0]);
            char body[OPMSG_SEND_BODY_MAX];
            memset(body, 0, sizeof(body));
            if (src && src_sz > 0) {
                size_t copy = src_sz < sizeof(body) - 1 ? src_sz : sizeof(body) - 1;
                memcpy(body, src, copy);
                body[copy] = '\0';
            }

            mutexLock(&g_lock);
            uint32_t res_code = opmsg_cache_enqueue_send(&g_cache, peer_id, body);
            mutexUnlock(&g_lock);

            if (res_code == OPMSG_OK) {
                wake_poller(false);
            }

            write_cmif_reply(tls, 0, &res_code, sizeof(res_code));
            return true;
        }

        case OPMSG_CMD_MARK_READ: {
            if (in_avail < OPMSG_PEER_ID_MAX) {
                write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), NULL, 0);
                return true;
            }
            char peer_id[OPMSG_PEER_ID_MAX];
            memcpy(peer_id, in_data, OPMSG_PEER_ID_MAX);
            peer_id[OPMSG_PEER_ID_MAX - 1] = '\0';

            mutexLock(&g_lock);
            opmsg_cache_mark_read(&g_cache, peer_id);
            mutexUnlock(&g_lock);

            write_cmif_reply(tls, 0, NULL, 0);
            return true;
        }

        case OPMSG_CMD_REFRESH_NOW: {
            wake_poller(true);
            write_cmif_reply(tls, 0, NULL, 0);
            return true;
        }

        default:
            write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_NotFound), NULL, 0);
            return true;
    }
}

static void remove_session(Handle *handles, s32 *num_sessions, s32 idx) {
    if (idx < 1 || idx > *num_sessions) return;
    svcCloseHandle(handles[idx]);
    handles[idx] = handles[*num_sessions];
    handles[*num_sessions] = INVALID_HANDLE;
    (*num_sessions)--;
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    mutexInit(&g_lock);
    opmsg_cache_init(&g_cache);
    ueventCreate(&g_wake_event, false);

    Handle port_h = INVALID_HANDLE;
    Result rc = smRegisterService(&port_h, smEncodeName(OPMSG_SERVICE_NAME), false, OPMSG_MAX_SESSIONS);
    if (R_FAILED(rc)) {
        lg("smRegisterService(opmsg) failed rc=0x%x", rc);
        return 0;
    }

    rc = threadCreate(&g_poller_thread, poller_thread_main, NULL, g_poller_stack, sizeof(g_poller_stack), 48, 3);
    if (R_SUCCEEDED(rc)) {
        threadStart(&g_poller_thread);
    } else {
        lg("threadCreate(poller) failed rc=0x%x", rc);
    }

    Handle handles[1 + OPMSG_MAX_SESSIONS];
    memset(handles, 0, sizeof(handles));
    handles[0] = port_h;
    s32 num_sessions = 0;
    Handle reply_target = INVALID_HANDLE;

    while (g_running) {
        s32 idx = -1;
        Handle prev_reply = reply_target;
        rc = svcReplyAndReceive(&idx, handles, 1 + num_sessions, reply_target, UINT64_MAX);
        reply_target = INVALID_HANDLE;

        if (rc == KERNEL_ERR_CLOSED) {
            if (idx >= 1 && idx <= num_sessions) {
                remove_session(handles, &num_sessions, idx);
            } else if (prev_reply != INVALID_HANDLE) {
                for (s32 i = 1; i <= num_sessions; i++) {
                    if (handles[i] == prev_reply) {
                        remove_session(handles, &num_sessions, i);
                        break;
                    }
                }
            }
            continue;
        }
        if (R_FAILED(rc)) {
            svcSleepThread(10000000ULL);
            continue;
        }

        if (idx == 0) {
            Handle sess = INVALID_HANDLE;
            if (R_SUCCEEDED(svcAcceptSession(&sess, port_h))) {
                if (num_sessions < OPMSG_MAX_SESSIONS) {
                    handles[++num_sessions] = sess;
                } else {
                    svcCloseHandle(sess);
                }
            }
        } else if (idx >= 1 && idx <= num_sessions) {
            if (handle_ipc_message(armGetTls())) {
                reply_target = handles[idx];
            } else {
                remove_session(handles, &num_sessions, idx);
            }
        }
    }

    for (s32 i = 1; i <= num_sessions; i++) {
        svcCloseHandle(handles[i]);
    }
    svcCloseHandle(port_h);
    return 0;
}
