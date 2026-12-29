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
static enum {
    NORMAL, CHANGE_AFTER_FIRST, PIN_DURING_POLL, SIGN_OUT, MULTIPLE_PLAYERS,
    PIN_AFTER_FIRST, LOOKUP_FAILED, TOKEN_CHANGED
} scenario;
#define mutexLock(x) ((void)0)
#define mutexUnlock(x) ((void)0)
#define sha256CalculateHash(out,p,n) memset(out,0,32)
#define COMMUNITY_PROFILE_PATH "test/out/absent.session"
static bool accountUidIsValid(AccountUid *a) { return a->uid[0] != 0; }
static bool uid_eq(AccountUid a, AccountUid b) { return !memcmp(&a,&b,sizeof(a)); }
static int playing_user(AccountUid *out) {
    *out = g_active_uid;
    if (scenario == CHANGE_AFTER_FIRST && sent) out->uid[0]++;
    return opened;
}
static bool still_playing(AccountUid player) {
    AccountUid current;
    return playing_user(&current) == 1 && uid_eq(current,player);
}
static bool handle_auth_status(int status) { return status == 200; }
static void send_dm_toast(const char *name, const char *preview, uint64_t id) {
    (void)name; (void)preview; (void)id;
    sent++;
    if (scenario == PIN_AFTER_FIRST) g_profile_changed = true;
}
static OpmsgHttpResult respond(OpmsgHttpResponse *resp) {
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
#define opmsg_http_request(cfg,m,path,b,n,i,t,ms,c,r) ((void)(ms),(void)(c),respond(r))
#include "poll.inc"

int main(void) {
    for (scenario = NORMAL; scenario <= TOKEN_CHANGED; ++scenario) {
        memset(&g_cache,0,sizeof(g_cache));
        g_cache.status.authenticated = true;
        g_cache.seeded = true;
        g_profile_changed = false;
        opened = 1;
        sent = 0;
        strcpy(g_cfg.token,"test");
        OpmsgConfig cfg = g_cfg;
        poll_events(&cfg,false,NULL);

        if (scenario == NORMAL) assert(sent == 2);
        else if (scenario == CHANGE_AFTER_FIRST || scenario == PIN_AFTER_FIRST) assert(sent == 1);
        else assert(sent == 0);
        if (!sent) assert(!g_cache.status.latest_id[0]);
    }
    puts("PASS delayed polls and mid-batch player changes");
}
