#define _POSIX_C_SOURCE 200809L
#include <stdlib.h>
#include <unistd.h>
/* Compile the poller with deterministic account, transport and toast stand-ins. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "core.h"
#include "poll_http.h"

typedef struct { uint64_t uid[2]; } AccountUid;
static AccountUid g_active_uid = {{1,0}};
static OpmsgCache g_cache;
static OpmsgConfig g_cfg;
static OpmsgEvent g_tmp_events[OPMSG_MAX_EVENTS];
static bool g_profile_changed, g_using_manual_token, g_wake_poller;
static int opened, sent;
static bool switched, g_open_user_fallback;
static int checks_after_response;
static bool community_test, expect_proof;
static enum { KEEP, DELETE_HOME, REVOKE, ROTATE, FORGET, PLAYER_CHANGED, SESSION_ENDED } late;
static void put_file(const char *path, const char *data);
static unsigned sequence;
#define PROFILE COMMUNITY_PROFILE_PATH ".00000000000000000000000000000000"
#define KEY PROFILE ".alerts"
#define TEST_KEY "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
static enum {
    NORMAL, CHANGE_AFTER_FIRST, PIN_DURING_POLL, SIGN_OUT, MULTIPLE_PLAYERS,
    PIN_AFTER_FIRST, LOOKUP_FAILED, TOKEN_CHANGED,
    CHANGE_AT_SENDER, SIGN_OUT_AT_SENDER, CHANGE_AT_SECOND_SENDER, CHANGE_DURING_GAME_POLL
} scenario;
#define mutexLock(x) ((void)0)
#define mutexUnlock(x) ((void)0)
#define sha256CalculateHash(out,p,n) memset(out,0,32)
#define COMMUNITY_CONFIG_DIR "config"
#define COMMUNITY_PROFILE_PATH COMMUNITY_CONFIG_DIR "/player"
static bool accountUidIsValid(AccountUid *a) { return a->uid[0] != 0; }
static bool uid_eq(AccountUid a, AccountUid b) { return !memcmp(&a,&b,sizeof(a)); }
static int read_playing_user(AccountUid *out);
static bool use_game_lookup;
static int playing_user(AccountUid *out) {
    if (use_game_lookup) return read_playing_user(out);
    if (++checks_after_response == 2) {
        if (late == DELETE_HOME) assert(remove(PROFILE ".home") == 0);
        if (late == REVOKE) assert(remove(KEY) == 0);
        if (late == ROTATE) put_file(KEY, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        if (late == FORGET) assert(remove(PROFILE) == 0);
    }
    *out = g_active_uid;
    if (switched || (scenario == CHANGE_AFTER_FIRST && sent)) out->uid[0]++;
    return opened;
}
static bool idle_match = true;
static bool idle_player_matches(AccountUid player) {
    if (!idle_match) return false;
    return !switched && uid_eq(player, g_active_uid);
}
static bool still_playing(AccountUid player) {
    AccountUid current;
    int o = playing_user(&current);
    return (o == 1 && uid_eq(current, player)) || (o == 0 && idle_player_matches(player));
}
static bool handle_auth_status(int status) { return status == 200; }
static void send_dm_toast_locked(const char *name, const char *preview, uint64_t id) {
    if (community_test && sequence >= 30) {
        assert(!strcmp(name, "Sam") && !strcmp(preview, "Hello") && id == 42);
    } else if (community_test) {
        assert(!strcmp(name, "OpenPak Chat"));
        assert(!strcmp(preview, "New message") && id == 0);
    }
    sent++;
    if (scenario == PIN_AFTER_FIRST) g_profile_changed = true;
}
static bool ensure_ovln_sender(void) {
    if (scenario == CHANGE_AT_SENDER || (scenario == CHANGE_AT_SECOND_SENDER && sent)) switched = true;
    if (scenario == SIGN_OUT_AT_SENDER) g_cache.status.authenticated = false;
    if (late == PLAYER_CHANGED) opened = 2;
    if (late == SESSION_ENDED) g_cache.status.authenticated = false;
    return true;
}
static OpmsgHttpResult respond(OpmsgHttpResponse *resp, const OpmsgConfig *cfg, const char *path) {
    if (community_test) {
        static char json[512];
        assert(opmsg_attach_installation(cfg, "GET", path) == expect_proof);
        assert(cfg->home_registration == (expect_proof && sequence >= 19));
        if (scenario == CHANGE_DURING_GAME_POLL) switched = true;
        checks_after_response = 0;
        snprintf(json, sizeof(json),
                 "{\"events\":[],\"community_dm\":\"0123456789abcdef0123456789abcdef:%016x:1\"%s}", sequence,
                 sequence >= 30 ? ",\"community_preview\":{\"from_username\":\"Sam\",\"preview\":\"Hello\",\"from_nsa_id\":42}" : "");
        resp->status = 200;
        resp->body = json;
        resp->body_len = strlen(json);
        return OPMSG_HTTP_OK;
    }
    if (scenario == PIN_DURING_POLL) g_profile_changed = true;
    if (scenario == SIGN_OUT) g_cache.status.authenticated = false;
    if (scenario == MULTIPLE_PLAYERS) opened = 2;
    if (scenario == LOOKUP_FAILED) opened = -1;
    if (scenario == TOKEN_CHANGED) strcpy(g_cfg.token,"replacement");
    resp->status = 200;
    resp->body = "{\"latest_id\":\"b\",\"events\":["
        "{\"message_id\":\"a\",\"from_peer_id\":\"p\"},"
        "{\"message_id\":\"b\",\"from_peer_id\":\"p\"}]}";
    resp->body_len = strlen(resp->body);
    return OPMSG_HTTP_OK;
}
#define opmsg_http_request(cfg,m,path,b,n,i,t,ms,c,r) ((void)(ms),(void)(c),respond(r,cfg,path))
#include <sys/stat.h>
#include <errno.h>
#define armGetSystemTick() 7
#define R_FAILED(x) ((x)!=0)
#define svcGetInfo(p,t,h,i) (*(p)=(i),0)
static unsigned changes;
static const char *last_state;
static void lg(const char *fmt, const char *state) {
    assert(!strcmp(fmt, "alert registration: %s"));
    assert(!strstr(state, TEST_KEY));
    last_state = state;
    ++changes;
}
#include "poll.inc"

static void put_file(const char *path, const char *data) {
    FILE *f = fopen(path, "wb");
    assert(f && fputs(data, f) >= 0 && fclose(f) == 0);
}

static void community_poll(unsigned seq, bool seed, bool proof, int count) {
    OpmsgConfig cfg = g_cfg;
    sequence = seq;
    checks_after_response = -1;
    expect_proof = proof;
    bool ordinary = true;
    assert(poll_events(&cfg, seed, &ordinary) == OPMSG_HTTP_OK);
    assert(!ordinary && !cfg.community_key[0]);
    assert(sent == count);
}

static void test_community_delivery(void) {
    char dir[] = "poll-XXXXXX";
    assert(mkdtemp(dir) && !chdir(dir));
    assert(!mkdir(COMMUNITY_CONFIG_DIR,0700));
    put_file(PROFILE, "saved");
    put_file(KEY, TEST_KEY);
    community_test = true;
    scenario = NORMAL;
    sent = 0;
    opened = 1;
    g_profile_changed = false;
    memset(&g_cache, 0, sizeof(g_cache));
    g_cache.status.authenticated = true;
    opmsg_config_set_default(&g_cfg);
    strcpy(g_cfg.token, "test");
    g_open_user_fallback = true;
    assert(!poll_can_notify(&g_cfg, g_active_uid, true, false));
    assert(poll_can_notify(&g_cfg, g_active_uid, true, true));
    opened = 2;
    assert(!poll_can_notify(&g_cfg, g_active_uid, true, true));
    opened = 1;
    g_open_user_fallback = false;
    assert(poll_can_notify(&g_cfg, g_active_uid, true, false));
    puts("PASS compatibility mode restricts delivery to verified single-player Community alerts");
    community_poll(1, true, true, 0);
    community_poll(2, false, true, 1);
    community_poll(2, false, true, 1);
    /* HOME menu (opened == 0) delivers when idle selection matches the signed-in player. */
    opened = 0;
    community_poll(3, false, true, 2);
    /* If the HOME last-opened profile changes away from the signed-in player, cancel & clear. */
    idle_match = false;
    {
        OpmsgConfig cfg = g_cfg;
        sequence = 4;
        checks_after_response = -1;
        expect_proof = false;
        assert(poll_events(&cfg, false, NULL) == OPMSG_HTTP_CANCELLED);
        assert(g_profile_changed && !g_cache.community.grant[0]);
        g_profile_changed = false;
        g_cache.status.authenticated = true;
    }
    idle_match = true;
    opened = 1;
    community_poll(5, false, true, 2);
    community_poll(6, false, true, 3);
    g_using_manual_token = true;
    community_poll(7, false, false, 3);
    g_using_manual_token = false;
    community_poll(8, false, true, 3);
    late = REVOKE;
    community_poll(9, false, true, 3);
    assert(!g_cache.community.grant[0]);
    put_file(KEY, TEST_KEY);
    late = KEEP;
    community_poll(10, false, true, 3);
    late = ROTATE;
    community_poll(11, false, true, 3);
    assert(!g_cache.community.grant[0]);
    late = KEEP;
    community_poll(12, false, true, 3);
    community_poll(13, false, true, 4);
    late = FORGET;
    community_poll(14, false, true, 4);
    assert(!g_cache.community.grant[0]);
    put_file(PROFILE, "saved");
    late = KEEP;
    community_poll(15, false, true, 4);
    late = PLAYER_CHANGED;
    community_poll(16, false, true, 4);
    assert(!g_cache.community.grant[0]);
    opened = 1;
    late = KEEP;
    community_poll(17, false, true, 4);
    late = SESSION_ENDED;
    community_poll(18, false, true, 4);
    assert(!g_cache.community.grant[0]);
    assert(!remove(KEY) && !remove(PROFILE));
    late = KEEP;
    g_cache.status.authenticated = true;
    assert(!rmdir(COMMUNITY_CONFIG_DIR));
    opened = -1;
    {
        OpmsgConfig cfg = g_cfg;
        sequence = 19;
        checks_after_response = -1;
        expect_proof = false;
        assert(poll_events(&cfg, false, NULL) == OPMSG_HTTP_CANCELLED);
        g_profile_changed = false;
        g_cache.status.authenticated = true;
    }
    assert(access(COMMUNITY_CONFIG_DIR, F_OK) != 0);
    opened = 1;
    put_file(COMMUNITY_CONFIG_DIR, "occupied");
    community_poll(19, false, false, 4);
    assert(!strcmp(last_state, "HOME storage unavailable"));
    assert(!remove(COMMUNITY_CONFIG_DIR));
    community_poll(19, false, true, 4);
    assert(!strcmp(last_state, "HOME key ready"));
    unsigned before = changes;
    char key[65];
    assert(opmsg_load_installation(PROFILE ".home", key));
    assert(!opmsg_create_home_key(PROFILE ".home", (const uint8_t *)TEST_KEY));
    community_poll(20, false, true, 5);
    assert(changes == before);
    /* HOME menu delivery with HOME key when idle profile matches; cancelled on mismatch. */
    opened = 0;
    community_poll(21, false, true, 6);
    idle_match = false;
    {
        OpmsgConfig cfg = g_cfg;
        sequence = 22;
        checks_after_response = -1;
        expect_proof = false;
        assert(poll_events(&cfg, false, NULL) == OPMSG_HTTP_CANCELLED);
        assert(g_profile_changed && !g_cache.community.grant[0]);
        g_profile_changed = false;
        g_cache.status.authenticated = true;
    }
    idle_match = true;
    opened = 1;
    community_poll(23, false, true, 6);
    late = DELETE_HOME;
    community_poll(24, false, true, 6);
    assert(!g_cache.community.grant[0]);
    late = KEEP;
    put_file(PROFILE ".home", "broken");
    community_poll(25, false, false, 6);
    assert(!strcmp(last_state, "HOME key unreadable"));
    struct stat st;
    assert(!stat(PROFILE ".home", &st) && st.st_size == 6);
    assert(!remove(PROFILE ".home") && !rmdir(COMMUNITY_CONFIG_DIR));
    puts("PASS missing directory, unavailable storage, state deduplication and damaged key preservation");
    assert(!chdir("..") && !rmdir(dir));
    puts("PASS HOME installation, exclusive key creation, silent seed, delivery and late removal");
    puts("PASS Community opt-in, generic toast, deduplication, idle, manual and late revocation");
}

/* Compile the production profile selection with two synthetic console users. */
typedef int Result, s32, AccountProfile;
typedef struct { char nickname[32]; } AccountProfileBase;
#define ACC_USER_LIST_SIZE OPMSG_MAX_PROFILES
#define R_SUCCEEDED(x) ((x)==0)
#define bounded_strlen strnlen
#define accountGetProfile(prof,uid) (*(prof)=0)
#define accountProfileGet(prof,data,base) (*(prof))
#define accountProfileClose(prof) ((void)(prof))
static Result last_result;
static AccountUid last_user = {{2,0}};
#define accountGetLastOpenedUser(out) (*(out)=last_user,last_result)
static OpmsgProfile g_tmp_profiles[OPMSG_MAX_PROFILES], g_profiles[OPMSG_MAX_PROFILES];
static AccountUid g_pinned_uid = {{2,0}};
static bool g_pinned = true;
static unsigned g_profile_count, linked_mask;
static bool g_acc_inited;
static bool g_cmd120_unsupported;
static unsigned starts, exits;
static Result list_result;
#define KERNELRESULT(name) 0xf601
#define accountInitialize(kind) (++starts, 0)
#define accountExit() (++exits)
#define lg(...) do { if (0) fprintf(stderr, __VA_ARGS__); } while (0)
#include "account.inc"

static unsigned controls, probes, running_checks;
static uint64_t before_pid, after_pid;
static int control_users;
static Result control_result;
static uint64_t running_application(void) {
    return running_checks++ % 2 ? after_pid : before_pid;
}
static Result probe_result;
static bool probe_connected;
static Result query_open_users(unsigned command, AccountUid *users, bool *connected) {
    *connected = probe_connected;
    if (command == 3) {
        controls++;
        if (control_users > 0) users[0] = use_game_lookup && !switched ? g_active_uid : g_pinned_uid;
        if (control_users > 1) users[1] = g_active_uid;
        return control_result;
    }
    assert(command == 120);
    probes++;
    if (opened > 0) users[1] = g_active_uid;
    if (opened > 1) users[2] = g_pinned_uid;
    return probe_result;
}
#define hosversionAtLeast(a,b,c) true
#define playing_user read_playing_user
#include "playing.inc"
#undef playing_user

static void test_playing_user(void) {
    AccountUid user = g_pinned_uid;
    g_acc_inited = true;
    g_cmd120_unsupported = false;
    opened = 1;
    probe_result = 0xf601;
    assert(read_playing_user(&user) == -1 && controls == 0 && probes == 1 && !g_cmd120_unsupported);
    probe_connected = true;
    control_users = 1;
    /* With no running application on HOME, fallback returns 0 so HOME notifications follow the last-opened profile. */
    assert(read_playing_user(&user) == 0 && controls == 0 && probes == 2 && g_cmd120_unsupported);
    before_pid = 13;
    after_pid = 14;
    running_checks = 0;
    assert(read_playing_user(&user) == -1 && !accountUidIsValid(&user) && probes == 2);
    after_pid = before_pid;
    assert(read_playing_user(&user) == 1 && uid_eq(user, g_pinned_uid) && probes == 2);
    assert(g_open_user_fallback);
    control_users = 2;
    assert(read_playing_user(&user) == 2 && !accountUidIsValid(&user) && probes == 2);
    control_users = 0;
    /* Running apps without an open acc session (e.g. homebrew) return 0 to follow last-opened user. */
    assert(read_playing_user(&user) == 0 && !accountUidIsValid(&user) && probes == 2);
    control_result = 123;
    assert(read_playing_user(&user) == -1 && !accountUidIsValid(&user) && probes == 2);
    assert(g_acc_inited && controls == 5 && probes == 2 && exits == 0);
    g_cmd120_unsupported = false;
    probe_result = 123;
    assert(read_playing_user(&user) == -1 && controls == 5);
    probe_result = 0;
    assert(read_playing_user(&user) == 1 && uid_eq(user, g_active_uid));
    assert(!g_open_user_fallback);
    opened = 2;
    assert(read_playing_user(&user) == 2 && !accountUidIsValid(&user));
    opened = 0;
    assert(read_playing_user(&user) == 0 && !accountUidIsValid(&user));
    g_acc_inited = false;
    puts("PASS isolated game lookup, stable application fallback, recovery and ambiguity");
}
static Result accountListAllUsers(AccountUid *users, int cap, s32 *total) {
    if (list_result) return list_result;
    assert(cap >= 2);
    *total = 2;
    users[0] = g_active_uid;
    users[1] = g_pinned_uid;
    return 0;
}
static bool acc_check_profile_linked(AccountUid user, uint64_t *id) {
    *id = user.uid[0];
    return (linked_mask & *id) != 0;
}

#define idle_player_matches check_idle_player
#include "idle.inc"
#undef idle_player_matches
#include "profiles.inc"
#undef lg

static void test_selection(void) {
    AccountUid target;
    assert(ensure_acc_init() && starts == 1);
    linked_mask = 3;
    opened = 1;
    assert(refresh_profiles(false,&target,NULL) && uid_eq(target,g_active_uid));
    assert(g_profile_count == 2 && g_profiles[0].active && !g_profiles[1].active);
    list_result = 0xf601;
    assert(!refresh_profiles(false,&target,NULL));
    assert(!accountUidIsValid(&target) && !g_acc_inited && exits == 1);
    assert(!g_profile_count && !g_cache.status.profile_count && !g_cache.status.active_nickname[0]);
    assert(ensure_acc_init() && starts == 2);
    list_result = 0;
    assert(refresh_profiles(false,&target,NULL) && uid_eq(target,g_active_uid));
    assert(ensure_acc_init() && starts == 2 && exits == 1);
    list_result = 1;
    assert(!refresh_profiles(false,&target,NULL) && g_acc_inited && exits == 1);
    list_result = 0;
    puts("PASS closed account session discarded, next poll reconnects and healthy session reused");
    opened = 0;
    assert(refresh_profiles(false,&target,NULL) && uid_eq(target,g_pinned_uid));
    g_pinned = false;
    last_user = g_active_uid;
    for (unsigned mask = 1; mask <= 3; mask += 2) {
        linked_mask = mask;
        assert(refresh_profiles(false,&target,NULL) && uid_eq(target,g_active_uid));
        assert(check_idle_player(target));
        last_result = 123;
        assert(!check_idle_player(target));
        assert(!refresh_profiles(false,&target,NULL) && !accountUidIsValid(&target));
        assert(!strcmp(last_state,"active player lookup failed"));
        last_result = 0;
        last_user = (AccountUid){0};
        assert(!check_idle_player(g_active_uid));
        assert(!refresh_profiles(false,&target,NULL) && !accountUidIsValid(&target));
        last_user = g_active_uid;
    }
    last_user = g_pinned_uid;
    assert(!check_idle_player(g_active_uid));
    assert(check_idle_player(g_pinned_uid));
    puts("PASS failed or empty last-user lookup blocks selection and pending previews");
    /* Unlinked last-opened user does not fall back to another linked profile. */
    g_pinned = false;
    linked_mask = 1;
    assert(!refresh_profiles(false,&target,NULL) && !accountUidIsValid(&target));
    assert(!strcmp(last_state,"active player not linked"));
    g_pinned = true;
    linked_mask = 3;
    opened = -1;
    assert(!refresh_profiles(false,&target,NULL) && !accountUidIsValid(&target));
    assert(!strcmp(last_state,"active player lookup failed"));
    opened = 2;
    assert(!refresh_profiles(false,&target,NULL) && !accountUidIsValid(&target));
    assert(!strcmp(last_state,"multiple active players"));
    opened = 1;
    linked_mask = 2;
    assert(!refresh_profiles(false,&target,NULL) && !accountUidIsValid(&target));
    assert(!strcmp(last_state,"active player not linked"));
    linked_mask = 0;
    assert(!refresh_profiles(false,&target,NULL));
    assert(!strcmp(last_state,"no linked profiles"));
    puts("PASS active player overrides pin, idle fallback, failed lookup, multiple and unlinked players");
}

/* Feed the real command-120 failure and command-3 result through selection,
 * installation creation, the HTTP response and the last check before delivery. */
static void test_game_fallback_delivery(void) {
    char dir[] = "game-poll-XXXXXX";
    assert(mkdtemp(dir) && !chdir(dir));
    g_acc_inited = use_game_lookup = community_test = probe_connected = true;
    g_profile_changed = switched = false;
    before_pid = after_pid = 42;
    probe_result = KERNELRESULT(ConnectionClosed);
    control_result = 0;
    control_users = 1;
    linked_mask = 3;
    scenario = NORMAL;
    late = KEEP;
    sent = 0;
    memset(&g_cache, 0, sizeof(g_cache));
    opmsg_config_set_default(&g_cfg);
    strcpy(g_cfg.token, "test");
    AccountUid target;
    assert(refresh_profiles(false, &target, NULL) && uid_eq(target, g_active_uid));
    assert(g_open_user_fallback && !uid_eq(target, g_pinned_uid));
    g_cache.status.authenticated = true;
    community_poll(30, true, true, 0);
    community_poll(31, false, true, 1);
    assert(!poll_can_notify(&g_cfg, target, true, false));

    scenario = CHANGE_AT_SENDER;
    community_poll(32, false, true, 1);
    assert(!g_cache.community.grant[0]);
    switched = false;
    scenario = NORMAL;
    community_poll(33, false, true, 1);
    scenario = CHANGE_DURING_GAME_POLL;
    sequence = 34;
    OpmsgConfig cfg = g_cfg;
    assert(poll_events(&cfg, false, NULL) == OPMSG_HTTP_CANCELLED);
    assert(g_profile_changed && sent == 1 && !cfg.community_key[0]);
    assert(!g_cache.community.grant[0] && !g_cache.seeded);
    assert(refresh_profiles(false, &target, NULL) && uid_eq(target, g_pinned_uid));
    assert(!remove(PROFILE ".home") && !rmdir(COMMUNITY_CONFIG_DIR));
    assert(!chdir("..") && !rmdir(dir));
    puts("PASS game fallback through HOME delivery and player changes during request and sender setup");
}

int main(void) {
    test_playing_user();
    test_selection();
    for (scenario = NORMAL; scenario <= CHANGE_AT_SECOND_SENDER; ++scenario) {
        memset(&g_cache,0,sizeof(g_cache));
        g_cache.status.authenticated = true;
        g_cache.seeded = true;
        g_profile_changed = false;
        opened = 1;
        switched = false;
        sent = 0;
        strcpy(g_cfg.token,"test");
        OpmsgConfig cfg = g_cfg;
        poll_events(&cfg,false,NULL);

        if (scenario == NORMAL) assert(sent == 2);
        else if (scenario == CHANGE_AFTER_FIRST || scenario == PIN_AFTER_FIRST || scenario == CHANGE_AT_SECOND_SENDER) assert(sent == 1);
        else assert(sent == 0);
        if (scenario >= CHANGE_AT_SENDER) assert(!strcmp(g_cache.status.latest_id, "b"));
        else if (!sent) assert(!g_cache.status.latest_id[0]);
    }
    switched = false;
    test_community_delivery();
    test_game_fallback_delivery();
    puts("PASS delayed polls and mid-batch player changes");
}
