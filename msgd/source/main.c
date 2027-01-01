/*
 * openpak-msgd: opt-in boot2 sysmodule (title 0x01FE000000000F01).
 *
 * Maintains HTTPS polling against /_openpak/chat endpoints, emits native overlayDisp
 * top-left notifications via ovln:snd (tag 10001, 0x50 bytes, no message body),
 * and serves the "opmsg" CMIF IPC interface (up to 4 concurrent sessions) to
 * openpak-msg.ovl and the native Community applet.
 *
 * Authentication:
 *   - Default: automatic multi-profile login via acc:u1 (AccountServiceType_System).
 *     Enumerates local profiles, checks BAAS link status, fetches the selected profile's
 *     id_token via IManagerForSystemService, and exchanges it at
 *     POST /_openpak/chat/device-token for a scoped RS256 chat:dm bearer token (refreshed
 *     after 12 hours or on HTTP 401). Auto mode picks the sole linked profile or follows
 *     accountGetLastOpenedUser() when multiple linked profiles exist; clients may pin a
 *     profile (or return to Auto) via OPMSG_CMD_SELECT_PROFILE.
 *   - Optional override: sdmc:/atmosphere/config/openpak/msg_token.json
 *     {"base_url": "https://lp1.nso.nintendo.net", "token": "<scoped-dm-token>"}
 *     When token is non-empty, it overrides acc:u1 auth ("Manual token").
 *     When token is empty/omitted, base_url still overrides the default host (e.g. staging).
 *   Raw tokens are never logged.
 */
#include <stdarg.h>
#include <errno.h>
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
#define INNER_HEAP_SIZE       0x40000U
#define POLLER_STACK_SIZE     0x10000U
#define LOG_PATH              "sdmc:/atmosphere/openpak-msgd.log"
#define PROFILE_CHECK_MS      15000ULL
#define TOKEN_REFRESH_MS      (12ULL * 3600ULL * 1000ULL)
#define ACC_ASYNC_TIMEOUT_NS  (25ULL * 1000ULL * 1000ULL * 1000ULL)
#define ACC_CANCEL_WAIT_NS    (2ULL * 1000ULL * 1000ULL * 1000ULL)
#define AUTH_BACKOFF_FIRST_MS 15000ULL
#define AUTH_BACKOFF_MAX_MS   60000ULL
#define OFFLINE_RETRY_MS      5000ULL
#define ERROR_RETRY_MS        5000ULL
#define KERNEL_ERR_CLOSED     0xf601U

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
static Mutex       g_toast_lock;
static OpmsgCache  g_cache;
static OpmsgConfig g_cfg;
static UEvent      g_wake_event;
static u8          g_poller_stack[POLLER_STACK_SIZE] __attribute__((aligned(0x1000)));
static Thread      g_poller_thread;

static volatile bool g_running = true;
static volatile bool g_wake_poller = false;
static volatile bool g_refresh_requested = false;
static volatile bool g_profile_changed = false;

/* Profile & auth state protected by g_lock. */
static OpmsgProfile g_profiles[OPMSG_MAX_PROFILES];
static uint32_t     g_profile_count = 0;
static bool         g_pinned = false;
static AccountUid   g_pinned_uid = { { 0, 0 } };
static AccountUid   g_active_uid = { { 0, 0 } };
static bool         g_using_manual_token = false;
static u64          g_token_obtained_ms = 0;

/* Poller-thread-only acc:u1 and backoff state. */
static bool g_acc_inited = false;
static bool g_cmd120_unsupported = false; /* Latch acc:u1 cmd 120 ConnectionClosed on FW without it. */
static bool g_open_user_fallback; /* Poller only. Never authorize a named preview from this lookup. */
static bool g_force_reauth = false;
static u32  g_auth_fail_count = 0;
static u64  g_auth_retry_after_ms = 0;

static OvlnSender g_ovln_sender;
static bool       g_ovln_inited = false;
static bool       g_ovln_ok = false;
static uint64_t   g_ovln_seq = 1;

/* Scratch buffers used exclusively by the poller thread (kept in BSS off the stack). */
static OpmsgConversation g_tmp_convs[OPMSG_MAX_CONVERSATIONS];
static OpmsgMessage      g_tmp_msgs[OPMSG_MAX_MESSAGES];
static OpmsgEvent        g_tmp_events[OPMSG_MAX_EVENTS];
static OpmsgProfile      g_tmp_profiles[OPMSG_MAX_PROFILES];
static OpmsgConfig       g_poll_cfg;
static OpmsgConfig       g_base_cfg;
static OpmsgConfig       g_file_cfg;
static char              g_file_buf[OPMSG_TOKEN_MAX + 1024];
static char              g_id_token_buf[OPMSG_TOKEN_MAX];
static char              g_chat_token_buf[OPMSG_TOKEN_MAX];

static u64 now_ms(void) {
    return armTicksToNs(armGetSystemTick()) / 1000000ULL;
}

static size_t bounded_strlen(const char *s, size_t max_len) {
    size_t n = 0;
    while (n < max_len && s[n] != '\0') n++;
    return n;
}

static bool uid_eq(AccountUid a, AccountUid b) {
    return a.uid[0] == b.uid[0] && a.uid[1] == b.uid[1];
}

static bool is_network_connected(void) {
    NifmInternetConnectionType type = 0;
    NifmInternetConnectionStatus status = 0;
    u32 strength = 0;
    Result rc = nifmGetInternetConnectionStatus(&type, &strength, &status);
    return R_SUCCEEDED(rc) && status == NifmInternetConnectionStatus_Connected;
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
        if (R_FAILED(rc)) { lg("notification service failed rc=0x%x", rc); return false; }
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
    } else { lg("notification sender failed rc=0x%x", rc); }
    return g_ovln_ok;
}

/* Caller holds g_toast_lock and has opened the sender. */
static void send_dm_toast_locked(const char *from_username, const char *preview, uint64_t from_nsa_id) {
    OpmsgOvlnPayload payload;
    opmsg_build_ovln_payload(&payload, from_username, preview, from_nsa_id, &g_ovln_seq);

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

static void send_dm_toast(const char *from_username, const char *preview, uint64_t from_nsa_id) {
    mutexLock(&g_toast_lock);
    if (ensure_ovln_sender()) send_dm_toast_locked(from_username, preview, from_nsa_id);
    mutexUnlock(&g_toast_lock);
}

/* ---- acc:u1 BAAS & config loading (poller thread only) --------------------------------- */

static bool ensure_acc_init(void) {
    if (g_acc_inited) return true;
    Result rc = accountInitialize(AccountServiceType_System);
    if (R_SUCCEEDED(rc)) {
        g_acc_inited = true;
        lg("accountInitialize(acc:u1) succeeded");
        return true;
    }
    lg("accountInitialize(acc:u1) failed rc=0x%x", rc);
    return false;
}

/* A closed acc:u1 handle stays closed until libnx releases its service guard.
 * Retry only on the next scheduled profile check, never in the failed poll. */
static void release_closed_account(Result rc) {
    if (rc != KERNELRESULT(ConnectionClosed) || !g_acc_inited) return;
    accountExit();
    g_acc_inited = false;
    lg("account connection closed; reconnect on next profile check");
}

static Result acc_open_baas_manager(AccountUid uid, Service *out_mgr) {
    memset(out_mgr, 0, sizeof(*out_mgr));
    return serviceDispatchIn(accountGetServiceSession(), 102, uid,
        .out_num_objects = 1,
        .out_objects = out_mgr,
    );
}

static bool acc_check_profile_linked(AccountUid uid, uint64_t *out_nsa_id) {
    if (out_nsa_id) *out_nsa_id = 0;
    Service mgr;
    Result rc = acc_open_baas_manager(uid, &mgr);
    if (R_FAILED(rc)) return false;

    Result avail_rc = serviceDispatch(&mgr, 0); /* CheckAvailability */
    u64 nsa_id = 0;
    Result id_rc = serviceDispatchOut(&mgr, 1, nsa_id); /* GetAccountId */
    serviceClose(&mgr);

    if (R_SUCCEEDED(avail_rc) && R_SUCCEEDED(id_rc) && nsa_id != 0) {
        if (out_nsa_id) *out_nsa_id = nsa_id;
        return true;
    }
    return false;
}

/*
 * Waits on nn::account::detail::IAsyncContext returned by EnsureIdTokenCacheAsync.
 * (0 = GetSystemEvent, 1 = Cancel, 2 = HasDone, 3 = GetResult.)
 */
static Result acc_wait_async_context(Service *async_ctx, u64 timeout_ns) {
    Handle ev_handle = INVALID_HANDLE;
    Result rc = serviceDispatch(async_ctx, 0,
        .out_handle_attrs = { SfOutHandleAttr_HipcCopy },
        .out_handles = &ev_handle,
    );
    if (R_FAILED(rc)) {
        lg("acc IAsyncContext::GetSystemEvent failed rc=0x%x", rc);
        return rc;
    }

    Event ev;
    eventLoadRemote(&ev, ev_handle, false);
    rc = eventWait(&ev, timeout_ns);

    if (R_FAILED(rc)) {
        lg("acc IAsyncContext wait failed rc=0x%x", rc);
        serviceDispatch(async_ctx, 1); /* Cancel */
        (void)eventWait(&ev, ACC_CANCEL_WAIT_NS);
        eventClose(&ev);
        return rc;
    }
    eventClose(&ev);

    rc = serviceDispatch(async_ctx, 3); /* GetResult */
    if (R_FAILED(rc)) {
        lg("acc IAsyncContext::GetResult failed rc=0x%x", rc);
    }
    return rc;
}

static Result acc_load_id_token_cache(Service *mgr, char *out_buf, size_t out_cap) {
    memset(out_buf, 0, out_cap);
    u32 sz = 0;
    Result rc = serviceDispatchOut(mgr, 4, sz, /* LoadIdTokenCache (19.0.0+) */
        .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
        .buffers = { { out_buf, out_cap } },
    );
    if (R_FAILED(rc)) {
        lg("acc LoadIdTokenCache(4) failed rc=0x%x; trying cmd 3", rc);
        memset(out_buf, 0, out_cap);
        sz = 0;
        rc = serviceDispatchOut(mgr, 3, sz, /* LoadIdTokenCacheDeprecated */
            .buffer_attrs = { SfBufferAttr_HipcMapAlias | SfBufferAttr_Out },
            .buffers = { { out_buf, out_cap } },
        );
        if (R_FAILED(rc)) {
            lg("acc LoadIdTokenCache(3) failed rc=0x%x", rc);
            memset(out_buf, 0, out_cap);
            return rc;
        }
    }
    out_buf[out_cap - 1] = '\0';
    if (sz < out_cap) {
        out_buf[sz] = '\0';
    }
    return 0;
}

static Result acc_set_system_program_id(Service *mgr) {
    /*
     * IManagerForSystemService::SetSystemProgramIdentification (CMIF cmd 100):
     *   in raw:  u64 pid_placeholder (with in_send_pid = true)
     *   in buf:  16-byte SystemProgramIdentification (HipcPointer | In | FixedSize)
     * Required on HOS before EnsureIdTokenCacheAsync / LoadIdTokenCache, which
     * otherwise return 0x527c (nn::account 2124-0041).
     */
    struct {
        u64 program_id;
        u32 flags;
        u32 reserved;
    } sys_prog_id = { 0x0100000000001000ULL, 0, 0 };
    u64 pid_placeholder = 0;
    return serviceDispatchIn(mgr, 100, pid_placeholder,
        .in_send_pid = true,
        .buffer_attrs = { SfBufferAttr_In | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize },
        .buffers = { { &sys_prog_id, sizeof(sys_prog_id) } },
    );
}

static bool acc_fetch_id_token(AccountUid uid, char *out_buf, size_t out_cap, bool allow_cache) {
    memset(out_buf, 0, out_cap);
    Service mgr;
    Result rc = acc_open_baas_manager(uid, &mgr);
    if (R_FAILED(rc)) {
        lg("acc GetBaasAccountManagerForSystemService failed rc=0x%x", rc);
        return false;
    }

    rc = acc_set_system_program_id(&mgr);
    if (R_FAILED(rc)) {
        lg("acc SetSystemProgramIdentification failed rc=0x%x", rc);
        serviceClose(&mgr);
        return false;
    }

    if (allow_cache) {
        rc = acc_load_id_token_cache(&mgr, out_buf, out_cap);
        if (R_SUCCEEDED(rc) && out_buf[0] != '\0') {
            serviceClose(&mgr);
            lg("acc id_token loaded from cache (len=%u)", (unsigned)strlen(out_buf));
            return true;
        }
        memset(out_buf, 0, out_cap);
    }

    Service async_ctx;
    memset(&async_ctx, 0, sizeof(async_ctx));
    rc = serviceDispatch(&mgr, 2, /* EnsureIdTokenCacheAsync */
        .out_num_objects = 1,
        .out_objects = &async_ctx,
    );
    if (R_SUCCEEDED(rc)) {
        rc = acc_wait_async_context(&async_ctx, ACC_ASYNC_TIMEOUT_NS);
        serviceClose(&async_ctx);
    } else {
        lg("acc EnsureIdTokenCacheAsync failed rc=0x%x", rc);
    }

    if (R_FAILED(rc)) {
        serviceClose(&mgr);
        return false;
    }

    rc = acc_load_id_token_cache(&mgr, out_buf, out_cap);
    serviceClose(&mgr);
    if (R_FAILED(rc) || out_buf[0] == '\0') {
        if (R_SUCCEEDED(rc)) {
            lg("acc LoadIdTokenCache returned empty token");
        }
        memset(out_buf, 0, out_cap);
        return false;
    }
    lg("acc id_token fetched (len=%u)", (unsigned)strlen(out_buf));
    return true;
}

static void record_auth_failure(void) {
    g_auth_fail_count++;
    u64 backoff = AUTH_BACKOFF_FIRST_MS;
    if (g_auth_fail_count == 2) backoff = 30000ULL;
    else if (g_auth_fail_count >= 3) backoff = AUTH_BACKOFF_MAX_MS;
    g_auth_retry_after_ms = now_ms() + backoff;
}

static void registration_state(const char *state);

/* Only query the application PID. Never hold a session across a poll. */
static uint64_t running_application(void) {
    u64 pid = 0;
    Result rc = pmdmntInitialize();
    if (R_FAILED(rc)) return 0;
    rc = pmdmntGetApplicationProcessId(&pid);
    pmdmntExit();
    return R_SUCCEEDED(rc) ? pid : 0;
}

/* Keep application queries separate from account enumeration and token work. */
static Result query_open_users(unsigned command, AccountUid *users, bool *connected) {
    Service session = {0};
    Result rc = smGetService(&session, "acc:u1");
    *connected = R_SUCCEEDED(rc);
    if (!*connected) return rc;
    rc = serviceDispatch(&session, command,
        .buffer_attrs = { SfBufferAttr_HipcPointer | SfBufferAttr_Out },
        .buffers = { { users, sizeof(*users) * ACC_USER_LIST_SIZE } });
    serviceClose(&session);
    return rc;
}

static int playing_user(AccountUid *out) {
    static Result last_error;
    static int last_mode = -1;
    AccountUid users[ACC_USER_LIST_SIZE] = {0};
    *out = (AccountUid){0};
    g_open_user_fallback = false;
    if (!g_acc_inited || !hosversionAtLeast(10, 0, 0)) return -1;
    bool connected = false;
    Result rc = KERNELRESULT(ConnectionClosed);
    if (!g_cmd120_unsupported) {
        rc = query_open_users(120, users, &connected);
        if (connected && rc == KERNELRESULT(ConnectionClosed)) {
            g_cmd120_unsupported = true;
        }
    }
    if (g_cmd120_unsupported) {
        /* ListOpenUsers includes applets. While an application is running,
         * require the same nonzero PID on both sides of the lookup. If the
         * app opened one player, return 1 (strictly that player); if it opened
         * multiple players, return count > 1 (suppress); if it opened none
         * (e.g. homebrew or title screens) or on HOME, return 0 so the poller
         * follows accountGetLastOpenedUser() (or a sole/pinned linked profile). */
        uint64_t pid = running_application();
        if (!pid) {
            if (last_mode != 1) lg("active player: HOME menu");
            last_mode = 1;
            return 0;
        }
        memset(users, 0, sizeof(users));
        rc = query_open_users(3, users, &connected);
        if (pid != running_application()) return -1;
        g_open_user_fallback = true;
    }
    if (R_FAILED(rc)) {
        if (last_mode != 2 || last_error != rc)
            lg("active player %s failed rc=0x%x", connected ? "query" : "session", rc);
        last_error = rc;
        last_mode = 2;
        return -1;
    }
    int count = 0;
    for (size_t i = 0; i < ACC_USER_LIST_SIZE; ++i) {
        if (!accountUidIsValid(&users[i])) continue;
        *out = users[i];
        ++count;
    }
    if (count != 1) *out = (AccountUid){0};
    int mode = g_open_user_fallback ? (count == 1 ? 3 : (count == 0 ? 4 : 5)) : 0;
    if (mode != last_mode)
        lg("active player: %s", mode == 0 ? "application query available" :
           mode == 3 ? "single open player during application" :
           mode == 4 ? "application without open user" : "multiple open players");
    last_mode = mode;
    return count;
}

static bool idle_player_matches(AccountUid player) {
    AccountUid expected = {0};
    bool pinned = false;
    AccountUid pinned_uid = {0};
    uint32_t linked_count = 0;
    AccountUid first_linked = {0};
    AccountUid linked_uids[OPMSG_MAX_PROFILES];
    uint32_t n = 0;

    mutexLock(&g_lock);
    pinned = g_pinned;
    pinned_uid = g_pinned_uid;
    for (uint32_t i = 0; i < g_profile_count && i < OPMSG_MAX_PROFILES; i++) {
        if (g_profiles[i].linked) {
            AccountUid u = {{ g_profiles[i].uid[0], g_profiles[i].uid[1] }};
            linked_uids[n++] = u;
            if (linked_count == 0) first_linked = u;
            linked_count++;
        }
    }
    mutexUnlock(&g_lock);

    if (linked_count == 0) return false;
    if (pinned) {
        for (uint32_t i = 0; i < n; i++) {
            if (uid_eq(linked_uids[i], pinned_uid)) {
                expected = pinned_uid;
                break;
            }
        }
    } else {
        AccountUid last = {0};
        if (R_SUCCEEDED(accountGetLastOpenedUser(&last)) && accountUidIsValid(&last)) {
            for (uint32_t i = 0; i < n; i++) {
                if (uid_eq(linked_uids[i], last)) {
                    expected = last;
                    break;
                }
            }
        } else {
            expected = first_linked;
        }
    }
    return accountUidIsValid(&expected) && uid_eq(expected, player);
}

static bool still_playing(AccountUid player) {
    AccountUid current = {0};
    int opened = playing_user(&current);
    return (opened == 1 && uid_eq(current, player)) ||
           (opened == 0 && idle_player_matches(player));
}

/*
 * Enumerates local profiles via acc:u1, updates g_profiles under g_lock, and selects
 * the target profile (unless manual_override is true, in which case no profile is active).
 */
static bool refresh_profiles(
    bool manual_override,
    AccountUid *out_target_uid,
    char out_target_nick[OPMSG_NICKNAME_MAX]
) {
    if (out_target_uid) *out_target_uid = (AccountUid){ { 0, 0 } };
    if (out_target_nick) out_target_nick[0] = '\0';

    memset(g_tmp_profiles, 0, sizeof(g_tmp_profiles));
    AccountUid uids[ACC_USER_LIST_SIZE];
    memset(uids, 0, sizeof(uids));
    s32 total = 0;
    Result rc = accountListAllUsers(uids, ACC_USER_LIST_SIZE, &total);
    if (R_FAILED(rc)) {
        lg("accountListAllUsers failed rc=0x%x", rc);
        release_closed_account(rc);
        mutexLock(&g_lock);
        memset(g_profiles, 0, sizeof(g_profiles));
        g_profile_count = 0;
        g_cache.status.profile_count = 0;
        if (!manual_override) g_cache.status.active_nickname[0] = 0;
        mutexUnlock(&g_lock);
        return false;
    }
    if (total < 0) total = 0;
    uint32_t count = (uint32_t)total;
    if (count > OPMSG_MAX_PROFILES) count = OPMSG_MAX_PROFILES;

    uint32_t linked_count = 0;
    int first_linked = -1;
    for (uint32_t i = 0; i < count; i++) {
        g_tmp_profiles[i].uid[0] = uids[i].uid[0];
        g_tmp_profiles[i].uid[1] = uids[i].uid[1];

        AccountProfile prof;
        if (R_SUCCEEDED(accountGetProfile(&prof, uids[i]))) {
            AccountProfileBase base;
            memset(&base, 0, sizeof(base));
            if (R_SUCCEEDED(accountProfileGet(&prof, NULL, &base))) {
                size_t nlen = bounded_strlen(base.nickname, sizeof(base.nickname));
                opmsg_utf8_copy(
                    g_tmp_profiles[i].nickname, sizeof(g_tmp_profiles[i].nickname),
                    base.nickname, nlen
                );
            }
            accountProfileClose(&prof);
        }
        if (g_tmp_profiles[i].nickname[0] == '\0') {
            snprintf(g_tmp_profiles[i].nickname, sizeof(g_tmp_profiles[i].nickname), "User %u", (unsigned)(i + 1));
        }

        uint64_t nsa_id = 0;
        if (acc_check_profile_linked(uids[i], &nsa_id)) {
            g_tmp_profiles[i].linked = 1;
            g_tmp_profiles[i].nsa_id = nsa_id;
            if (first_linked < 0) first_linked = (int)i;
            linked_count++;
        }
    }

    bool pinned = false;
    AccountUid pinned_uid = { { 0, 0 } };
    mutexLock(&g_lock);
    pinned = g_pinned;
    pinned_uid = g_pinned_uid;
    mutexUnlock(&g_lock);

    int target_idx = -1;
    if (!manual_override && linked_count > 0) {
        AccountUid playing = {0};
        int opened = playing_user(&playing);
        if (opened != 0) {
            pinned = false;
            for (uint32_t i = 0; i < count; i++) {
                if (opened == 1 && g_tmp_profiles[i].linked && uid_eq(uids[i], playing)) {
                    target_idx = (int)i;
                    break;
                }
            }
        } else if (pinned) {
            for (uint32_t i = 0; i < count; i++) {
                if (g_tmp_profiles[i].linked && uid_eq(uids[i], pinned_uid)) {
                    target_idx = (int)i;
                    break;
                }
            }
        } else {
            AccountUid last = { { 0, 0 } };
            if (R_SUCCEEDED(accountGetLastOpenedUser(&last)) && accountUidIsValid(&last)) {
                for (uint32_t i = 0; i < count; i++) {
                    if (g_tmp_profiles[i].linked && uid_eq(uids[i], last)) {
                        target_idx = (int)i;
                        break;
                    }
                }
            } else {
                target_idx = first_linked;
            }
        }

        if (opened < 0) registration_state("active player lookup failed");
        else if (opened > 1) registration_state("multiple active players");
        else if (target_idx < 0) registration_state("active player not linked");
    } else if (!manual_override) {
        registration_state("no linked profiles");
    }

    if (target_idx >= 0) {
        g_tmp_profiles[target_idx].active = 1;
        if (out_target_uid) *out_target_uid = uids[target_idx];
        if (out_target_nick) {
            memcpy(out_target_nick, g_tmp_profiles[target_idx].nickname, OPMSG_NICKNAME_MAX);
        }
    }

    mutexLock(&g_lock);
    memcpy(g_profiles, g_tmp_profiles, sizeof(g_profiles));
    g_profile_count = count;
    g_cache.status.profile_count = count;
    if (!manual_override) {
        g_cache.status.pinned = pinned ? 1U : 0U;
        if (target_idx >= 0) {
            memcpy(g_cache.status.active_nickname, g_tmp_profiles[target_idx].nickname, OPMSG_NICKNAME_MAX);
        } else {
            g_cache.status.active_nickname[0] = '\0';
        }
    }
    mutexUnlock(&g_lock);

    return target_idx >= 0;
}

/* Reads optional msg_token.json into g_base_cfg. Returns true if a manual token is present. */
static bool load_override_config(void) {
    opmsg_config_set_default(&g_base_cfg);

    FILE *f = fopen(OPMSG_TOKEN_PATH, "rb");
    if (!f) return false;

    size_t n = fread(g_file_buf, 1, sizeof(g_file_buf) - 1, f);
    fclose(f);
    g_file_buf[n] = '\0';

    bool ok = opmsg_parse_config_json(g_file_buf, n, &g_file_cfg);
    memset(g_file_buf, 0, sizeof(g_file_buf));
    if (!ok) {
        memset(&g_file_cfg, 0, sizeof(g_file_cfg));
        return false;
    }

    g_base_cfg = g_file_cfg;
    bool has_token = (g_base_cfg.token[0] != '\0');
    memset(&g_file_cfg, 0, sizeof(g_file_cfg));
    return has_token;
}

static bool exchange_device_token(
    const OpmsgConfig *base_cfg,
    AccountUid uid,
    const char *nickname,
    bool reset_cache,
    u64 now
) {
    bool tried_cache = !g_force_reauth;
    if (!acc_fetch_id_token(uid, g_id_token_buf, sizeof(g_id_token_buf), tried_cache)) {
        record_auth_failure();
        return false;
    }

    if (!opmsg_http_init()) {
        memset(g_id_token_buf, 0, sizeof(g_id_token_buf));
        record_auth_failure();
        lg("opmsg_http_init failed during device-token exchange");
        return false;
    }

    OpmsgHttpResponse resp;
    OpmsgHttpResult hr = opmsg_http_request(
        base_cfg, "POST", "/_openpak/chat/device-token",
        NULL, 0, NULL, g_id_token_buf, 10000, NULL, &resp
    );
    memset(g_id_token_buf, 0, sizeof(g_id_token_buf));

    if (hr == OPMSG_HTTP_OK && (resp.status == 401 || resp.status == 403) && tried_cache) {
        lg("cached acc id_token rejected (HTTP %d); refreshing via EnsureIdTokenCacheAsync", resp.status);
        if (!acc_fetch_id_token(uid, g_id_token_buf, sizeof(g_id_token_buf), false)) {
            record_auth_failure();
            return false;
        }
        hr = opmsg_http_request(
            base_cfg, "POST", "/_openpak/chat/device-token",
            NULL, 0, NULL, g_id_token_buf, 10000, NULL, &resp
        );
        memset(g_id_token_buf, 0, sizeof(g_id_token_buf));
    }

    if (hr != OPMSG_HTTP_OK) {
        record_auth_failure();
        lg("device-token exchange failed hr=%d", (int)hr);
        return false;
    }
    if (resp.status != 200) {
        record_auth_failure();
        lg("device-token exchange HTTP %d", resp.status);
        return false;
    }

    memset(g_chat_token_buf, 0, sizeof(g_chat_token_buf));
    if (!opmsg_parse_device_token_json(resp.body, resp.body_len, g_chat_token_buf, sizeof(g_chat_token_buf))) {
        memset(g_chat_token_buf, 0, sizeof(g_chat_token_buf));
        record_auth_failure();
        lg("device-token response parse failed");
        return false;
    }

    u64 obtained_at = now_ms();
    (void)now;
    mutexLock(&g_lock);
    g_cfg = *base_cfg;
    opmsg_utf8_copy(g_cfg.token, sizeof(g_cfg.token), g_chat_token_buf, strlen(g_chat_token_buf));
    g_using_manual_token = false;
    g_active_uid = uid;
    g_token_obtained_ms = obtained_at;
    g_cache.status.authenticated = 1;
    g_cache.status.connected = 1;
    g_cache.status.last_error = OPMSG_OK;
    if (nickname) {
        opmsg_utf8_copy(
            g_cache.status.active_nickname, sizeof(g_cache.status.active_nickname),
            nickname, strlen(nickname)
        );
    }
    if (reset_cache) {
        opmsg_cache_clear_data(&g_cache);
    }
    mutexUnlock(&g_lock);

    memset(g_chat_token_buf, 0, sizeof(g_chat_token_buf));
    g_auth_fail_count = 0;
    g_auth_retry_after_ms = 0;
    g_force_reauth = false;
    lg("signed in via acc:u1 BAAS");
    return true;
}

static bool sync_auth_and_profile(bool immediate_retry) {
    u64 now = now_ms();
    bool has_manual = load_override_config();

    if (has_manual) {
        if (ensure_acc_init()) {
            refresh_profiles(true, NULL, NULL);
        }
        mutexLock(&g_lock);
        bool changed = !g_using_manual_token ||
                       (g_cache.status.authenticated == 0) ||
                       (strcmp(g_base_cfg.base_url, g_cfg.base_url) != 0) ||
                       (strcmp(g_base_cfg.token, g_cfg.token) != 0);
        if (changed) {
            g_cfg = g_base_cfg;
            g_using_manual_token = true;
            g_active_uid = (AccountUid){ { 0, 0 } };
            g_token_obtained_ms = now;
            g_cache.status.authenticated = 1;
            g_cache.status.last_error = OPMSG_OK;
            g_cache.status.pinned = 0;
            opmsg_utf8_copy(
                g_cache.status.active_nickname, sizeof(g_cache.status.active_nickname),
                "Manual token", 12
            );
            opmsg_cache_clear_data(&g_cache);
            lg("loaded manual token override host=%s port=%u", g_cfg.host, (unsigned)g_cfg.port);
        }
        mutexUnlock(&g_lock);
        memset(&g_base_cfg, 0, sizeof(g_base_cfg));
        g_force_reauth = false;
        g_auth_fail_count = 0;
        g_auth_retry_after_ms = 0;
        return true;
    }

    /* Leaving manual override mode clears the previous manual session cleanly. */
    mutexLock(&g_lock);
    bool was_manual = g_using_manual_token;
    if (was_manual) {
        g_using_manual_token = false;
        g_active_uid = (AccountUid){ { 0, 0 } };
        g_cache.status.authenticated = 0;
        g_cache.status.active_nickname[0] = '\0';
        memset(g_cfg.token, 0, sizeof(g_cfg.token));
        opmsg_cache_clear_data(&g_cache);
        lg("manual token removed; switching to acc:u1 auto-login");
    }
    bool was_authed = (g_cache.status.authenticated != 0);
    AccountUid prev_uid = g_active_uid;
    char prev_url[OPMSG_URL_MAX];
    memcpy(prev_url, g_cfg.base_url, sizeof(prev_url));
    u64 obtained = g_token_obtained_ms;
    mutexUnlock(&g_lock);

    if (!ensure_acc_init()) {
        mutexLock(&g_lock);
        g_cache.status.authenticated = 0;
        g_cache.status.last_error = OPMSG_ERR_NOT_AUTHENTICATED;
        g_cache.status.profile_count = 0;
        g_cache.status.active_nickname[0] = '\0';
        mutexUnlock(&g_lock);
        memset(&g_base_cfg, 0, sizeof(g_base_cfg));
        return false;
    }

    AccountUid target_uid = { { 0, 0 } };
    char target_nick[OPMSG_NICKNAME_MAX];
    bool found_target = refresh_profiles(false, &target_uid, target_nick);

    if (!found_target) {
        mutexLock(&g_lock);
        if (was_authed || accountUidIsValid(&prev_uid)) {
            memset(g_cfg.token, 0, sizeof(g_cfg.token));
            g_active_uid = (AccountUid){ { 0, 0 } };
            g_cache.status.authenticated = 0;
            opmsg_cache_clear_data(&g_cache);
            lg("no linked target profile; clearing session");
        }
        g_cache.status.last_error = OPMSG_ERR_NOT_AUTHENTICATED;
        mutexUnlock(&g_lock);
        memset(&g_base_cfg, 0, sizeof(g_base_cfg));
        return false;
    }

    bool uid_changed = !uid_eq(target_uid, prev_uid);
    bool url_changed = (strcmp(g_base_cfg.base_url, prev_url) != 0);
    bool token_expired = was_authed && (now >= obtained) && ((now - obtained) >= TOKEN_REFRESH_MS);
    bool need_exchange = !was_authed || uid_changed || url_changed || token_expired || g_force_reauth;

    if (!need_exchange) {
        memset(&g_base_cfg, 0, sizeof(g_base_cfg));
        return true;
    }

    if (uid_changed || url_changed) {
        mutexLock(&g_lock);
        memset(g_cfg.token, 0, sizeof(g_cfg.token));
        g_active_uid = (AccountUid){ { 0, 0 } };
        g_cache.status.authenticated = 0;
        g_cache.status.last_error = OPMSG_ERR_NOT_AUTHENTICATED;
        opmsg_cache_clear_data(&g_cache);
        mutexUnlock(&g_lock);
        was_authed = false;
        g_auth_fail_count = 0;
        g_auth_retry_after_ms = 0;
        if (uid_changed && accountUidIsValid(&prev_uid)) {
            lg("switching active profile");
        }
    }

    if (!is_network_connected()) {
        mutexLock(&g_lock);
        g_cache.status.connected = 0;
        g_cache.status.last_error = OPMSG_ERR_OFFLINE;
        mutexUnlock(&g_lock);
        opmsg_http_exit();
        memset(&g_base_cfg, 0, sizeof(g_base_cfg));
        return was_authed;
    }

    if (!immediate_retry && now < g_auth_retry_after_ms) {
        memset(&g_base_cfg, 0, sizeof(g_base_cfg));
        return was_authed;
    }

    bool ok = exchange_device_token(&g_base_cfg, target_uid, target_nick, !was_authed || uid_changed || url_changed, now);
    memset(&g_base_cfg, 0, sizeof(g_base_cfg));
    if (!ok && !was_authed) {
        mutexLock(&g_lock);
        g_cache.status.authenticated = 0;
        g_cache.status.last_error = OPMSG_ERR_NOT_AUTHENTICATED;
        mutexUnlock(&g_lock);
        return false;
    }
    return ok || was_authed;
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
        u64 now = now_ms();
        mutexLock(&g_lock);
        bool manual = g_using_manual_token;
        u64 age = (now >= g_token_obtained_ms) ? (now - g_token_obtained_ms) : 0;
        g_cache.status.authenticated = 0;
        opmsg_community_advance(&g_cache.community, NULL);
        g_cache.status.last_error = OPMSG_ERR_NOT_AUTHENTICATED;
        memset(g_cfg.token, 0, sizeof(g_cfg.token));
        mutexUnlock(&g_lock);
        opmsg_http_exit();
        if (!manual) {
            g_force_reauth = true;
            if (status == 401 && age > 60000ULL) {
                g_auth_fail_count = 0;
                g_auth_retry_after_ms = 0;
            } else {
                record_auth_failure();
            }
        }
        lg("server rejected token with HTTP %d", status);
        return false;
    }
    return true;
}

static bool fetch_conversations(const OpmsgConfig *cfg) {
    OpmsgHttpResponse resp;
    OpmsgHttpResult hr = opmsg_http_request(
        cfg, "GET", "/_openpak/chat/conversations", NULL, 0, NULL, NULL, 10000, NULL, &resp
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
    OpmsgHttpResult hr = opmsg_http_request(cfg, "GET", path, NULL, 0, NULL, NULL, 10000, NULL, &resp);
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
            cfg, "POST", path, body_json, jlen, idemp, NULL, 10000, NULL, &resp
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

#define COMMUNITY_CONFIG_DIR "sdmc:/config"
#define COMMUNITY_PROFILE_PATH COMMUNITY_CONFIG_DIR "/openpak-community.session"
/* Caller holds g_lock. A pin request invalidates an outstanding poll even
 * before the next account refresh changes g_active_uid. */
static bool poll_current(const OpmsgConfig *cfg, AccountUid player) {
    return !g_profile_changed && g_cache.status.authenticated &&
           uid_eq(player, g_active_uid) && !strcmp(cfg->token, g_cfg.token);
}

static bool poll_can_notify(const OpmsgConfig *cfg, AccountUid player, bool device, bool community) {
    if (device) {
        AccountUid current = {0};
        int opened = playing_user(&current);
        if (!community && g_open_user_fallback) return false;
        bool ok = (opened == 1 && uid_eq(current, player)) ||
                  (opened == 0 && idle_player_matches(player));
        if (!ok) return false;
    }
    mutexLock(&g_lock);
    bool valid = poll_current(cfg, player);
    mutexUnlock(&g_lock);
    return valid;
}

/* Only the poller writes this state. Avoid writing to SD on every long poll. */
static void registration_state(const char *state) {
    static const char *last;
    if (last && !strcmp(last, state)) return;
    last = state;
    lg("alert registration: %s", state);
}

static bool registration_failed(const char *state) {
    registration_state(state);
    return false;
}

/* A per-player key identifies this installation only. Consent is granted
 * separately in HOME Chat. Never create or overwrite a native profile. */
static bool load_home_key(const uint8_t hash[32], char path[128], char key[65]) {
    if (!opmsg_home_key_path(COMMUNITY_PROFILE_PATH, hash, path, 128))
        return registration_failed("HOME path unavailable");
    struct stat st;
    if (stat(path, &st) == 0) {
        if (S_ISREG(st.st_mode) && opmsg_load_installation(path, key)) return true;
        return registration_failed("HOME key unreadable");
    }
    if (errno != ENOENT || (mkdir(COMMUNITY_CONFIG_DIR, 0700) && errno != EEXIST))
        return registration_failed("HOME storage unavailable");
    struct { uint64_t entropy[4], tick; uint8_t player[32]; } seed = {0};
    seed.tick = armGetSystemTick();
    memcpy(seed.player, hash, sizeof(seed.player));
    for (int i = 0; i < 4; i++) {
        if (R_FAILED(svcGetInfo(&seed.entropy[i], InfoType_RandomEntropy, INVALID_HANDLE, i))) {
            memset(&seed, 0, sizeof(seed));
            return registration_failed("HOME entropy unavailable");
        }
    }
    uint8_t bytes[32];
    sha256CalculateHash(bytes, &seed, sizeof(seed));
    memset(&seed, 0, sizeof(seed));
    bool ok = opmsg_create_home_key(path, bytes);
    memset(bytes, 0, sizeof(bytes));
    if (!ok || !opmsg_load_installation(path, key))
        return registration_failed("HOME storage unavailable");
    return true;
}

static bool registration_current(const uint8_t hash[32], const char *path, const OpmsgConfig *cfg) {
    const char *key = cfg->community_key;
    char current[128];
    if (cfg->home_registration) {
        return opmsg_home_key_path(COMMUNITY_PROFILE_PATH, hash, current, sizeof(current)) &&
               !strcmp(path, current) && opmsg_installation_current(path, key);
    }
    return opmsg_alert_path(COMMUNITY_PROFILE_PATH, hash, current, sizeof(current)) &&
           !strcmp(path, current) && opmsg_installation_current(path, key);
}

static OpmsgHttpResult poll_events_once(OpmsgConfig *cfg, bool seed_only, bool *out_any_new) {
    if (out_any_new) *out_any_new = false;

    char latest[OPMSG_ID_MAX];
    mutexLock(&g_lock);
    AccountUid player = g_active_uid;
    if (!poll_current(cfg, player)) {
        mutexUnlock(&g_lock);
        return OPMSG_HTTP_CANCELLED;
    }
    bool device = !g_using_manual_token && accountUidIsValid(&player);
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
    char key_path[128];
    uint8_t hash[32];
    memset(cfg->community_key, 0, sizeof(cfg->community_key));
    cfg->home_registration = false;
    bool loaded = false;
    if (device && still_playing(player) && !strcmp(cfg->base_url, OPMSG_DEFAULT_BASE_URL)) {
        sha256CalculateHash(hash, &player, sizeof(player));
        loaded = opmsg_alert_path(COMMUNITY_PROFILE_PATH, hash, key_path, sizeof(key_path)) &&
                 opmsg_load_installation(key_path, cfg->community_key);
        if (!loaded) {
            loaded = load_home_key(hash, key_path, cfg->community_key);
            cfg->home_registration = loaded;
        }
        if (loaded) registration_state(cfg->home_registration ? "HOME key ready" : "standalone key ready");
    } else {
        registration_state(!device ? "manual session" :
            strcmp(cfg->base_url, OPMSG_DEFAULT_BASE_URL) ? "alternate server" : "no matching active player");
    }
    OpmsgHttpResult hr = opmsg_http_request(
        cfg, "GET", path, NULL, 0, NULL, NULL, timeout_ms, seed_only ? NULL : &g_wake_poller, &resp
    );
    /* Discard an in-flight alert when the applet disabled or rotated its key. */
    bool registered = hr == OPMSG_HTTP_OK && loaded &&
        registration_current(hash, key_path, cfg);
    if (hr != OPMSG_HTTP_OK) {
        return hr;
    }
    if (device) {
        AccountUid current = {0};
        int opened = playing_user(&current);
        bool ok = (opened == 1 && uid_eq(current, player)) ||
                  (opened == 0 && idle_player_matches(player));
        if (!ok) {
            mutexLock(&g_lock);
            g_profile_changed = true;
            opmsg_cache_clear_data(&g_cache);
            mutexUnlock(&g_lock);
            return OPMSG_HTTP_CANCELLED;
        }
    }
    if (!handle_auth_status(resp.status)) {
        return OPMSG_HTTP_ERR_NET;
    }
    if (resp.status == 204 || resp.status == 304) {
        mutexLock(&g_lock);
        opmsg_community_advance(&g_cache.community, NULL);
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
    OpmsgCommunitySignal community;
    if (!opmsg_parse_events_json(
            resp.body, resp.body_len,
            g_tmp_events, OPMSG_MAX_EVENTS, &count,
            new_latest, sizeof(new_latest), &unread_count, &community)) {
        mutexLock(&g_lock);
        g_cache.status.last_error = OPMSG_ERR_PARSE;
        mutexUnlock(&g_lock);
        return OPMSG_HTTP_ERR_PARSE;
    }

    bool any_new = false;
    bool notify_mask[OPMSG_MAX_EVENTS];
    memset(notify_mask, 0, sizeof(notify_mask));

    mutexLock(&g_lock);
    if (!poll_current(cfg, player)) {
        opmsg_community_advance(&g_cache.community, NULL);
        mutexUnlock(&g_lock);
        return OPMSG_HTTP_CANCELLED;
    }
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
    bool eligible = registered && !g_using_manual_token;
    bool notify_community = opmsg_community_advance(&g_cache.community, eligible ? &community : NULL);
    if (seed_only) {
        g_cache.seeded = true;
    }
    g_cache.status.last_error = OPMSG_OK;
    mutexUnlock(&g_lock);

    if (!seed_only) {
        if (notify_community) {
            /* Waiting for the sender and looking up the player can both yield.
             * Check consent after both, before handing anything to the system. */
            mutexLock(&g_toast_lock);
            bool deliver = ensure_ovln_sender() && poll_can_notify(cfg, player, device, true) &&
                           registration_current(hash, key_path, cfg);
            mutexLock(&g_lock);
            deliver = deliver && poll_current(cfg, player);
            if (!deliver) opmsg_community_advance(&g_cache.community, NULL);
            mutexUnlock(&g_lock);
            if (deliver) {
                OpmsgEvent detail = {0};
                if (cfg->home_registration && opmsg_home_preview(resp.body, resp.body_len, &detail)) {
                    send_dm_toast_locked(detail.from_username, detail.preview, detail.from_nsa_id);
                    memset(&detail, 0, sizeof(detail));
                } else {
                    send_dm_toast_locked("OpenPak Chat", "New message", 0);
                }
            }
            mutexUnlock(&g_toast_lock);
        }
        for (size_t i = 0; i < count; i++) {
            if (notify_mask[i]) {
                /* A queued preview can outlive the session while waiting for the sender. */
                mutexLock(&g_toast_lock);
                bool deliver = ensure_ovln_sender() && poll_can_notify(cfg, player, device, false);
                if (deliver) {
                    send_dm_toast_locked(
                        g_tmp_events[i].from_username,
                        g_tmp_events[i].preview,
                        g_tmp_events[i].from_nsa_id
                    );
                }
                mutexUnlock(&g_toast_lock);
                if (!deliver) break;
            }
        }
    }

    if (out_any_new) *out_any_new = any_new;
    return OPMSG_HTTP_OK;
}

static OpmsgHttpResult poll_events(OpmsgConfig *cfg, bool seed_only, bool *out_any_new) {
    OpmsgHttpResult result = poll_events_once(cfg, seed_only, out_any_new);
    memset(cfg->community_key, 0, sizeof(cfg->community_key));
    cfg->home_registration = false;
    return result;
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

    u64 last_profile_check = 0;

    while (g_running) {
        g_wake_poller = false;
        ueventClear(&g_wake_event);

        u64 now = now_ms();
        mutexLock(&g_lock);
        bool authed = g_cache.status.authenticated != 0;
        bool manual = g_using_manual_token;
        u64 obtained = g_token_obtained_ms;
        bool profile_changed = g_profile_changed;
        g_profile_changed = false;
        mutexUnlock(&g_lock);

        bool token_due = authed && !manual && (now >= obtained) && ((now - obtained) >= TOKEN_REFRESH_MS);
        bool need_check = !authed || profile_changed || g_refresh_requested || g_force_reauth ||
                          token_due || (now - last_profile_check) >= PROFILE_CHECK_MS;
        if (need_check) {
            authed = sync_auth_and_profile(profile_changed || g_refresh_requested);
            last_profile_check = now_ms();
        }

        if (!authed) {
            mutexLock(&g_lock);
            opmsg_community_advance(&g_cache.community, NULL);
            mutexUnlock(&g_lock);
            g_refresh_requested = false;
            opmsg_http_exit();
            u64 cur = now_ms();
            u64 wait_ms = PROFILE_CHECK_MS;
            if (!is_network_connected()) {
                wait_ms = OFFLINE_RETRY_MS;
            } else if (g_auth_retry_after_ms > cur) {
                wait_ms = g_auth_retry_after_ms - cur;
                if (wait_ms > AUTH_BACKOFF_MAX_MS) wait_ms = AUTH_BACKOFF_MAX_MS;
            }
            sleep_interruptible_ms(wait_ms);
            continue;
        }

        if (!is_network_connected()) {
            mutexLock(&g_lock);
            opmsg_community_advance(&g_cache.community, NULL);
            g_cache.status.connected = 0;
            g_cache.status.last_error = OPMSG_ERR_OFFLINE;
            mutexUnlock(&g_lock);
            opmsg_http_exit();
            sleep_interruptible_ms(OFFLINE_RETRY_MS);
            continue;
        }

        mutexLock(&g_lock);
        g_cache.status.connected = 1;
        g_poll_cfg = g_cfg;
        bool seeded = g_cache.seeded;
        mutexUnlock(&g_lock);

        if (!opmsg_http_init()) {
            mutexLock(&g_lock);
            g_cache.status.last_error = OPMSG_ERR_NETWORK;
            mutexUnlock(&g_lock);
            memset(&g_poll_cfg, 0, sizeof(g_poll_cfg));
            sleep_interruptible_ms(ERROR_RETRY_MS);
            continue;
        }

        drain_send_queue(&g_poll_cfg);

        if (!seeded) {
            OpmsgHttpResult hr = poll_events(&g_poll_cfg, true, NULL);
            if (hr == OPMSG_HTTP_OK) {
                g_refresh_requested = false;
                fetch_conversations(&g_poll_cfg);
            } else {
                memset(&g_poll_cfg, 0, sizeof(g_poll_cfg));
                sleep_interruptible_ms(ERROR_RETRY_MS);
                continue;
            }
        }

        if (g_refresh_requested) {
            g_refresh_requested = false;
            fetch_conversations(&g_poll_cfg);
        }

        char req_peer[OPMSG_PEER_ID_MAX];
        mutexLock(&g_lock);
        memcpy(req_peer, g_cache.requested_peer, sizeof(req_peer));
        g_cache.requested_peer[0] = '\0';
        mutexUnlock(&g_lock);

        if (req_peer[0] != '\0') {
            fetch_messages(&g_poll_cfg, req_peer);
        }

        mutexLock(&g_lock);
        bool more_work = (g_cache.send_count > 0) || (g_cache.requested_peer[0] != '\0') ||
                         !g_cache.status.authenticated || g_profile_changed;
        mutexUnlock(&g_lock);

        if (more_work || g_wake_poller || g_refresh_requested) {
            memset(&g_poll_cfg, 0, sizeof(g_poll_cfg));
            continue;
        }

        bool any_new = false;
        OpmsgHttpResult hr = poll_events(&g_poll_cfg, false, &any_new);
        if (hr != OPMSG_HTTP_OK && hr != OPMSG_HTTP_CANCELLED) {
            mutexLock(&g_lock);
            opmsg_community_advance(&g_cache.community, NULL);
            mutexUnlock(&g_lock);
        }
        if (hr == OPMSG_HTTP_OK && any_new) {
            fetch_conversations(&g_poll_cfg);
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

        memset(&g_poll_cfg, 0, sizeof(g_poll_cfg));
    }

    opmsg_http_exit();
    mutexLock(&g_toast_lock);
    if (g_ovln_ok) ovlnsndCloseSender(&g_ovln_sender);
    if (g_ovln_inited) ovlnsndExit();
    g_ovln_ok = g_ovln_inited = false;
    mutexUnlock(&g_toast_lock);
    if (g_acc_inited) accountExit();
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
        case OPMSG_CMD_DISCORD_NOTICE: {
            /* No client-supplied strings, IDs or Discord account data. */
            static u64 next_allowed_ms;
            const u64 now = now_ms();
            if (now >= next_allowed_ms) {
                next_allowed_ms = now + 3000;
                send_dm_toast("Discord", "New message", 0);
            }
            write_cmif_reply(tls, 0, NULL, 0);
            return true;
        }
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

        case OPMSG_CMD_LIST_PROFILES: {
            if (req.meta.num_recv_buffers < 1) {
                write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), NULL, 0);
                return true;
            }
            void *dst = hipcGetBufferAddress(&req.data.recv_buffers[0]);
            size_t dst_sz = hipcGetBufferSize(&req.data.recv_buffers[0]);
            uint32_t cap = (uint32_t)(dst_sz / sizeof(OpmsgProfile));
            uint32_t count = 0;

            mutexLock(&g_lock);
            count = g_profile_count < cap ? g_profile_count : cap;
            if (dst && count > 0) {
                memcpy(dst, g_profiles, (size_t)count * sizeof(OpmsgProfile));
            }
            mutexUnlock(&g_lock);

            write_cmif_reply(tls, 0, &count, sizeof(count));
            return true;
        }

        case OPMSG_CMD_SELECT_PROFILE: {
            if (in_avail < sizeof(OpmsgProfileUid)) {
                write_cmif_reply(tls, MAKERESULT(Module_Libnx, LibnxError_BadInput), NULL, 0);
                return true;
            }
            OpmsgProfileUid in_uid;
            memcpy(&in_uid, in_data, sizeof(in_uid));

            mutexLock(&g_lock);
            if (in_uid.uid[0] == 0 && in_uid.uid[1] == 0) {
                g_pinned = false;
                g_pinned_uid = (AccountUid){ { 0, 0 } };
                g_cache.status.pinned = 0;
            } else {
                g_pinned = true;
                g_pinned_uid.uid[0] = in_uid.uid[0];
                g_pinned_uid.uid[1] = in_uid.uid[1];
                g_cache.status.pinned = 1;
            }
            g_profile_changed = true;
            mutexUnlock(&g_lock);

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
    mutexInit(&g_toast_lock);
    opmsg_cache_init(&g_cache);
    opmsg_config_set_default(&g_cfg);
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
