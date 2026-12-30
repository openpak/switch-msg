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
static bool switched;
static int checks_after_response;
static bool community_test, expect_proof;
static enum { KEEP, DELETE_HOME, REVOKE, ROTATE, FORGET, PLAYER_CHANGED, SESSION_ENDED } late;
static void put_file(const char *path, const char *data);
static unsigned sequence;
#define PROFILE "player.00000000000000000000000000000000"
#define KEY PROFILE ".alerts"
#define TEST_KEY "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
static enum {
    NORMAL, CHANGE_AFTER_FIRST, PIN_DURING_POLL, SIGN_OUT, MULTIPLE_PLAYERS,
    PIN_AFTER_FIRST, LOOKUP_FAILED, TOKEN_CHANGED,
    CHANGE_AT_SENDER, SIGN_OUT_AT_SENDER, CHANGE_AT_SECOND_SENDER
} scenario;
#define mutexLock(x) ((void)0)
#define mutexUnlock(x) ((void)0)
#define sha256CalculateHash(out,p,n) memset(out,0,32)
#define COMMUNITY_PROFILE_PATH "player"
static bool accountUidIsValid(AccountUid *a) { return a->uid[0] != 0; }
static bool uid_eq(AccountUid a, AccountUid b) { return !memcmp(&a,&b,sizeof(a)); }
static int playing_user(AccountUid *out) {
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
static bool still_playing(AccountUid player) {
    AccountUid current;
    return playing_user(&current) == 1 && uid_eq(current,player);
}
static bool handle_auth_status(int status) { return status == 200; }
static void send_dm_toast_locked(const char *name, const char *preview, uint64_t id) {
    if (community_test) {
        assert(!strcmp(name, "OpenPak Community"));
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
        static char json[192];
        assert(opmsg_attach_installation(cfg, "GET", path) == expect_proof);
        assert(cfg->home_registration == (expect_proof && sequence >= 18));
        checks_after_response = 0;
        snprintf(json, sizeof(json),
                 "{\"events\":[],\"community_dm\":\"0123456789abcdef0123456789abcdef:%016x:1\"}", sequence);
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
    community_poll(1, true, true, 0);
    community_poll(2, false, true, 1);
    community_poll(2, false, true, 1);
    opened = 0;
    community_poll(3, false, false, 1);
    opened = 1;
    community_poll(4, false, true, 1);
    community_poll(5, false, true, 2);
    g_using_manual_token = true;
    community_poll(6, false, false, 2);
    g_using_manual_token = false;
    community_poll(7, false, true, 2);
    late = REVOKE;
    community_poll(8, false, true, 2);
    assert(!g_cache.community.grant[0]);
    put_file(KEY, TEST_KEY);
    late = KEEP;
    community_poll(9, false, true, 2);
    late = ROTATE;
    community_poll(10, false, true, 2);
    assert(!g_cache.community.grant[0]);
    late = KEEP;
    community_poll(11, false, true, 2);
    community_poll(12, false, true, 3);
    late = FORGET;
    community_poll(13, false, true, 3);
    assert(!g_cache.community.grant[0]);
    put_file(PROFILE, "saved");
    late = KEEP;
    community_poll(14, false, true, 3);
    late = PLAYER_CHANGED;
    community_poll(15, false, true, 3);
    assert(!g_cache.community.grant[0]);
    opened = 1;
    late = KEEP;
    community_poll(16, false, true, 3);
    late = SESSION_ENDED;
    community_poll(17, false, true, 3);
    assert(!g_cache.community.grant[0]);
    assert(!remove(KEY) && !remove(PROFILE));
    late = KEEP;
    g_cache.status.authenticated = true;
    community_poll(18, false, true, 3);
    char key[65];
    assert(opmsg_load_installation(PROFILE ".home", key));
    assert(!opmsg_create_home_key(PROFILE ".home", (const uint8_t *)TEST_KEY));
    community_poll(19, false, true, 4);
    opened = 0;
    community_poll(20, false, false, 4);
    opened = 1;
    community_poll(21, false, true, 4);
    late = DELETE_HOME;
    community_poll(22, false, true, 4);
    assert(!g_cache.community.grant[0]);
    assert(!chdir("..") && !rmdir(dir));
    puts("PASS HOME installation, exclusive key creation, silent seed, delivery and late removal");
    puts("PASS Community opt-in, generic toast, deduplication, idle, manual and late revocation");
}

int main(void) {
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
    puts("PASS delayed polls and mid-batch player changes");
}
