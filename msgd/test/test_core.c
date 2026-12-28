#define _POSIX_C_SOURCE 200809L
#include <stdlib.h>
#include <unistd.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "core.h"
#include "opmsg.h"

static int g_passed = 0;

#define RUN_TEST(fn) do { \
    fn(); \
    g_passed++; \
    printf("PASS %s\n", #fn); \
} while (0)

static uint64_t read_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)p[i]) << (i * 8);
    }
    return v;
}

static void test_struct_layouts(void) {
    assert(OPMSG_MAX_PROFILES == 8);
    assert(OPMSG_NICKNAME_MAX == 40);
    assert(OPMSG_TOKEN_MAX == 4096);
    assert(sizeof(OpmsgStatus) == 128);
    assert(offsetof(OpmsgStatus, active_nickname) == 80);
    assert(offsetof(OpmsgStatus, profile_count) == 120);
    assert(offsetof(OpmsgStatus, pinned) == 124);
    assert(sizeof(OpmsgProfile) == 72);
    assert(offsetof(OpmsgProfile, uid) == 0);
    assert(offsetof(OpmsgProfile, nsa_id) == 16);
    assert(offsetof(OpmsgProfile, nickname) == 24);
    assert(offsetof(OpmsgProfile, active) == 64);
    assert(offsetof(OpmsgProfile, linked) == 68);
    assert(sizeof(OpmsgConversation) == 280);
    assert(offsetof(OpmsgConversation, nsa_id) == 128);
    assert(sizeof(OpmsgMessage) == 368);
    assert(sizeof(OpmsgPeerId) == 64);
    assert(sizeof(OpmsgProfileUid) == 16);
    assert(sizeof(OpmsgOvlnPayload) == 0x50);
    assert(OPMSG_OVLN_TAG == 10001U);
    assert(OPMSG_OVLN_DATA_SIZE == 0x50U);
    assert(OPMSG_OVLN_NSA_ID_OFFSET == 0x48U);
}

static void test_utf8_copy_truncation(void) {
    char buf[16];

    assert(opmsg_utf8_copy(buf, sizeof(buf), "hello", 5) == 5);
    assert(strcmp(buf, "hello") == 0);

    assert(opmsg_utf8_copy(buf, 1, "hello", 5) == 0);
    assert(buf[0] == '\0');

    assert(opmsg_utf8_copy(buf, 0, "hello", 5) == 0);

    /* 2-byte UTF-8: "abc\xC3\xA9" ("abcé", 5 bytes) into cap 5 (max 4 bytes) -> "abc" */
    const char *s2 = "abc\xC3\xA9";
    assert(opmsg_utf8_copy(buf, 5, s2, strlen(s2)) == 3);
    assert(strcmp(buf, "abc") == 0);
    assert(opmsg_utf8_copy(buf, 6, s2, strlen(s2)) == 5);
    assert(strcmp(buf, s2) == 0);

    /* 3-byte UTF-8: "a\xE3\x81\x82" ("aあ", 4 bytes) into cap 4 (max 3 bytes) -> "a" */
    const char *s3 = "a\xE3\x81\x82";
    assert(opmsg_utf8_copy(buf, 4, s3, strlen(s3)) == 1);
    assert(strcmp(buf, "a") == 0);
    assert(opmsg_utf8_copy(buf, 5, s3, strlen(s3)) == 4);
    assert(strcmp(buf, s3) == 0);

    /* 4-byte UTF-8 emoji: "\xF0\x9F\x98\x80x" (5 bytes) */
    const char *s4 = "\xF0\x9F\x98\x80x";
    assert(opmsg_utf8_copy(buf, 4, s4, strlen(s4)) == 0);
    assert(buf[0] == '\0');
    assert(opmsg_utf8_copy(buf, 5, s4, strlen(s4)) == 4);
    assert(memcmp(buf, "\xF0\x9F\x98\x80", 4) == 0);
    assert(buf[4] == '\0');

    /* Stray continuation bytes */
    const char *bad = "ab\x80\x80x";
    assert(opmsg_utf8_copy(buf, 5, bad, strlen(bad)) == 2);
    assert(strcmp(buf, "ab") == 0);
}

static void test_ovln_payload_packing(void) {
    OpmsgOvlnPayload p;
    uint64_t seq = 1;

    /* Normal username + message preview + explicit nsa_id */
    opmsg_build_ovln_payload(&p, "Alice", "Hey! Wanna play?", 0x0123456789ABCDEFULL, &seq);
    assert(strcmp((const char *)p.bytes, "Alice\nHey! Wanna play?") == 0);
    assert(p.bytes[63] == '\0');
    assert(read_le64(p.bytes + 0x48) == 0x0123456789ABCDEFULL);
    assert(seq == 1); /* unchanged */

    /* Zero-padded gap bytes 0x40..0x47 */
    for (int i = 0x40; i < 0x48; i++) {
        assert(p.bytes[i] == 0);
    }

    /* nsa_id == 0 uses incrementing fallback_seq (starts at 1 if 0) */
    seq = 0;
    opmsg_build_ovln_payload(&p, "Bob", NULL, 0, &seq);
    assert(strcmp((const char *)p.bytes, "Bob\nSent a new message") == 0);
    assert(read_le64(p.bytes + 0x48) == 1);
    assert(seq == 2);
    opmsg_build_ovln_payload(&p, "Bob", "", 0, &seq);
    assert(strcmp((const char *)p.bytes, "Bob\nSent a new message") == 0);
    assert(read_le64(p.bytes + 0x48) == 2);
    assert(seq == 3);

    /* Long preview gets truncated with "..." and stays <= 63 bytes */
    opmsg_build_ovln_payload(
        &p, "Alice",
        "This is a very long message preview that should truncate cleanly",
        42, &seq
    );
    assert(strlen((const char *)p.bytes) <= 63);
    assert(p.bytes[63] == '\0');
    assert(strstr((const char *)p.bytes, "Alice\nThis is a very long") != NULL);
    assert(strstr((const char *)p.bytes, "...") != NULL);
    assert(read_le64(p.bytes + 0x48) == 42);

    /* Long username + UTF-8 stays valid and <= 63 bytes */
    char long_name[100];
    memset(long_name, 'A', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    opmsg_build_ovln_payload(&p, long_name, "hi\nthere", 99, &seq);
    assert(strlen((const char *)p.bytes) <= 63);
    assert(p.bytes[63] == '\0');
    assert(strstr((const char *)p.bytes, "\nhi there") != NULL);

    /* Empty / NULL username gets safe fallback */
    opmsg_build_ovln_payload(&p, "", "Yo", 7, &seq);
    assert(strcmp((const char *)p.bytes, "Friend\nYo") == 0);
    opmsg_build_ovln_payload(&p, NULL, NULL, 8, &seq);
    assert(strcmp((const char *)p.bytes, "Friend\nSent a new message") == 0);
}

static void test_token_and_url_parsing(void) {
    OpmsgConfig cfg;

    /* Default base_url when omitted */
    const char *j1 = "{\"token\":\"tok_abc_123\"}";
    assert(opmsg_parse_token_json(j1, strlen(j1), &cfg));
    assert(strcmp(cfg.base_url, "https://lp1.nso.nintendo.net") == 0);
    assert(strcmp(cfg.host, "lp1.nso.nintendo.net") == 0);
    assert(cfg.port == 443);
    assert(cfg.base_path[0] == '\0');
    assert(strcmp(cfg.token, "tok_abc_123") == 0);

    /* Custom base_url with port and trailing slash + extra fields */
    const char *j2 = "{\"extra\":{\"a\":[1,2,3]},\"base_url\":\"https://dev.example.org:8443/prefix/\",\"token\":\"xyz\"}";
    assert(opmsg_parse_token_json(j2, strlen(j2), &cfg));
    assert(strcmp(cfg.host, "dev.example.org") == 0);
    assert(cfg.port == 8443);
    assert(strcmp(cfg.base_path, "/prefix") == 0);
    assert(strcmp(cfg.token, "xyz") == 0);

    /* Missing or empty token rejected */
    const char *j3 = "{\"base_url\":\"https://lp1.nso.nintendo.net\"}";
    assert(!opmsg_parse_token_json(j3, strlen(j3), &cfg));
    const char *j4 = "{\"token\":\"\"}";
    assert(!opmsg_parse_token_json(j4, strlen(j4), &cfg));

    /* Plain HTTP rejected */
    const char *j5 = "{\"base_url\":\"http://insecure.local\",\"token\":\"abc\"}";
    assert(!opmsg_parse_token_json(j5, strlen(j5), &cfg));

    /* Invalid port / malformed JSON rejected */
    const char *j6 = "{\"base_url\":\"https://host:0\",\"token\":\"abc\"}";
    assert(!opmsg_parse_token_json(j6, strlen(j6), &cfg));
    assert(!opmsg_parse_token_json("{not json", 9, &cfg));
    assert(!opmsg_parse_token_json("", 0, &cfg));

    /* 1200-byte RS256-like JWT token fits without truncation */
    char big_tok[1201];
    memset(big_tok, 'A', 1200);
    big_tok[30] = '.';
    big_tok[700] = '.';
    big_tok[1200] = '\0';
    char j_jwt[1400];
    snprintf(j_jwt, sizeof(j_jwt), "{\"token\":\"%s\"}", big_tok);
    assert(opmsg_parse_token_json(j_jwt, strlen(j_jwt), &cfg));
    assert(strlen(cfg.token) == 1200);
    assert(strcmp(cfg.token, big_tok) == 0);

    /* Config-only (base_url override with empty/missing/null token) */
    opmsg_config_set_default(&cfg);
    assert(strcmp(cfg.host, "lp1.nso.nintendo.net") == 0);
    assert(cfg.port == 443);
    assert(cfg.token[0] == '\0');

    const char *j_staging = "{\"base_url\":\"https://staging.nso.nintendo.net:8443/v1/\",\"token\":\"\"}";
    assert(opmsg_parse_config_json(j_staging, strlen(j_staging), &cfg));
    assert(strcmp(cfg.host, "staging.nso.nintendo.net") == 0);
    assert(cfg.port == 8443);
    assert(strcmp(cfg.base_path, "/v1") == 0);
    assert(cfg.token[0] == '\0');

    const char *j_url_only = "{\"base_url\":\"https://staging.local\"}";
    assert(opmsg_parse_config_json(j_url_only, strlen(j_url_only), &cfg));
    assert(strcmp(cfg.host, "staging.local") == 0);
    assert(cfg.token[0] == '\0');

    const char *j_null_tok = "{\"base_url\":\"https://staging.local\",\"token\":null}";
    assert(opmsg_parse_config_json(j_null_tok, strlen(j_null_tok), &cfg));
    assert(cfg.token[0] == '\0');

    assert(opmsg_parse_config_json("{}", 2, &cfg));
    assert(strcmp(cfg.host, "lp1.nso.nintendo.net") == 0);
    assert(cfg.token[0] == '\0');

    /* URL encode */
    char enc[64];
    assert(opmsg_url_encode("user-1_2.3~a/b c", enc, sizeof(enc)) > 0);
    assert(strcmp(enc, "user-1_2.3~a%2Fb%20c") == 0);
    assert(opmsg_url_encode("abcdef", enc, 4) == 0);
}

static void test_device_token_json(void) {
    char tok[OPMSG_TOKEN_MAX];

    const char *j1 =
        "{\"token\":\"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhY2MxIn0.sig\","
        "\"token_type\":\"Bearer\",\"scope\":\"chat:dm\","
        "\"expires_at\":\"2026-12-19T12:00:00Z\",\"expires_in\":86400}";
    assert(opmsg_parse_device_token_json(j1, strlen(j1), tok, sizeof(tok)));
    assert(strcmp(tok, "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhY2MxIn0.sig") == 0);

    /* Large RS256 token (~3000 bytes) fits in OPMSG_TOKEN_MAX */
    char big[3001];
    memset(big, 'B', 3000);
    big[40] = '.';
    big[1500] = '.';
    big[3000] = '\0';
    char jbig[3200];
    int jn = snprintf(jbig, sizeof(jbig), "{\"expires_in\":86400,\"token\":\"%s\"}", big);
    assert(jn > 0);
    assert(opmsg_parse_device_token_json(jbig, (size_t)jn, tok, sizeof(tok)));
    assert(strlen(tok) == 3000);
    assert(strcmp(tok, big) == 0);

    /* Truncation rejected and buffer cleared */
    char small[16];
    assert(!opmsg_parse_device_token_json(j1, strlen(j1), small, sizeof(small)));
    assert(small[0] == '\0');

    /* Missing, empty, null, non-string, or malformed rejected */
    assert(!opmsg_parse_device_token_json("{\"token_type\":\"Bearer\"}", 23, tok, sizeof(tok)));
    assert(!opmsg_parse_device_token_json("{\"token\":\"\"}", 12, tok, sizeof(tok)));
    assert(!opmsg_parse_device_token_json("{\"token\":null}", 14, tok, sizeof(tok)));
    assert(!opmsg_parse_device_token_json("{\"token\":123}", 13, tok, sizeof(tok)));
    assert(!opmsg_parse_device_token_json("{bad", 4, tok, sizeof(tok)));
    assert(!opmsg_parse_device_token_json("", 0, tok, sizeof(tok)));
    assert(!opmsg_parse_device_token_json(j1, strlen(j1), NULL, sizeof(tok)));
    assert(!opmsg_parse_device_token_json(j1, strlen(j1), tok, 1));
}

static void test_http_response_parsing(void) {
    int status = 0;
    const char *body = NULL;
    size_t blen = 0;
    char dec[256];

    const char *plain = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}extra";
    assert(opmsg_http_parse_response(plain, strlen(plain), &status, &body, &blen, dec, sizeof(dec)));
    assert(status == 200);
    assert(blen == 11);
    assert(memcmp(body, "{\"ok\":true}", 11) == 0);

    const char *chunked =
        "HTTP/1.1 200 OK\r\n"
        "transfer-encoding: Chunked\r\n\r\n"
        "5\r\nhello\r\n"
        "6;ext=1\r\n world\r\n"
        "0\r\n\r\n";
    assert(opmsg_http_parse_response(chunked, strlen(chunked), &status, &body, &blen, dec, sizeof(dec)));
    assert(status == 200);
    assert(blen == 11);
    assert(strcmp(body, "hello world") == 0);

    const char *no_content = "HTTP/1.1 204 No Content\r\n\r\n";
    assert(opmsg_http_parse_response(no_content, strlen(no_content), &status, &body, &blen, dec, sizeof(dec)));
    assert(status == 204);
    assert(blen == 0);

    /* Truncated / malformed */
    assert(!opmsg_http_parse_response("HTTP/1.1 200", 12, &status, &body, &blen, dec, sizeof(dec)));
    assert(!opmsg_http_parse_response("GARBAGE\r\n\r\n", 11, &status, &body, &blen, dec, sizeof(dec)));
    const char *bad_chunk = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n";
    assert(!opmsg_http_parse_response(bad_chunk, strlen(bad_chunk), &status, &body, &blen, dec, sizeof(dec)));
}

static void test_quick_replies(void) {
    char qr[OPMSG_QUICK_REPLY_COUNT][OPMSG_QUICK_REPLY_MAX];

    size_t dn = opmsg_default_quick_replies(qr, OPMSG_QUICK_REPLY_COUNT);
    assert(dn == 6);
    assert(strcmp(qr[0], "In a match") == 0);
    assert(strcmp(qr[5], "GG!") == 0);

    const char *txt =
        "\n"
        "  # comment line\r\n"
        "  Ready up!  \r\n"
        "\tBe right back\t\n"
        "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n";
    size_t n = opmsg_parse_quick_replies(txt, strlen(txt), qr, OPMSG_QUICK_REPLY_COUNT);
    assert(n == OPMSG_QUICK_REPLY_COUNT);
    assert(strcmp(qr[0], "Ready up!") == 0);
    assert(strcmp(qr[1], "Be right back") == 0);
    assert(strcmp(qr[11], "10") == 0);
}

static void test_conversations_json(void) {
    const char *json =
        "{"
        "\"conversations\":["
        "  {\"peer_id\":\"acc1\",\"username\":\"Alice\",\"nsa_id\":\"123456789012345\",\"preview\":\"Hey \\uD83D\\uDE00!\",\"last_sent_at\":\"2026-12-18T07:00:00Z\",\"unread\":true},"
        "  {\"peer\":\"acc2\",\"newest\":{\"body\":\"GG\",\"sent_at_unix\":1700000000},\"unread_count\":0,\"ignored\":[1,true,null]}"
        "]"
        "}";
    OpmsgConversation convs[OPMSG_MAX_CONVERSATIONS];
    size_t count = 0;
    assert(opmsg_parse_conversations_json(json, strlen(json), convs, OPMSG_MAX_CONVERSATIONS, &count));
    assert(count == 2);
    assert(strcmp(convs[0].peer_id, "acc1") == 0);
    assert(strcmp(convs[0].username, "Alice") == 0);
    assert(convs[0].nsa_id == 123456789012345ULL);
    assert(strcmp(convs[0].preview, "Hey \xF0\x9F\x98\x80!") == 0);
    assert(convs[0].unread == 1);

    assert(strcmp(convs[1].peer_id, "acc2") == 0);
    assert(strcmp(convs[1].username, "acc2") == 0); /* falls back to peer_id */
    assert(strcmp(convs[1].preview, "GG") == 0);
    assert(strcmp(convs[1].last_sent_at, "1700000000") == 0);
    assert(convs[1].unread == 0);

    /* Exact nx-baas top-level array shape */
    const char *jarr =
        "[{\"peer_id\":\"acc9\",\"username\":\"Cara\",\"nsa_id\":42,"
        "\"avatar_url\":\"https://example.invalid/a.png\",\"unread\":true,"
        "\"last_message\":\"See you\",\"last_message_id\":\"m99\","
        "\"last_sent_at\":\"2026-12-18T07:30:00Z\"}]";
    assert(opmsg_parse_conversations_json(jarr, strlen(jarr), convs, OPMSG_MAX_CONVERSATIONS, &count));
    assert(count == 1);
    assert(strcmp(convs[0].peer_id, "acc9") == 0);
    assert(strcmp(convs[0].username, "Cara") == 0);
    assert(convs[0].nsa_id == 42);
    assert(convs[0].unread == 1);
    assert(strcmp(convs[0].preview, "See you") == 0);
    assert(strcmp(convs[0].last_sent_at, "2026-12-18T07:30:00Z") == 0);

    /* Null conversations array */
    const char *jnull = "{\"conversations\":null}";
    assert(opmsg_parse_conversations_json(jnull, strlen(jnull), convs, OPMSG_MAX_CONVERSATIONS, &count));
    assert(count == 0);
}

static void test_messages_json_and_ring(void) {
    /* Build 20 messages; parser should keep the newest 16 in chronological order (5..20). */
    char json[4096];
    size_t pos = 0;
    pos += (size_t)snprintf(json + pos, sizeof(json) - pos, "{\"messages\":[");
    for (int i = 1; i <= 20; i++) {
        pos += (size_t)snprintf(
            json + pos, sizeof(json) - pos,
            "%s{\"id\":%d,\"body\":\"msg %d\",\"sent_at\":\"t%d\",\"mine\":%s}",
            i > 1 ? "," : "", i, i, i, (i % 2 == 0) ? "true" : "false"
        );
    }
    pos += (size_t)snprintf(json + pos, sizeof(json) - pos, "]}");

    OpmsgMessage msgs[OPMSG_MAX_MESSAGES];
    size_t count = 0;
    assert(opmsg_parse_messages_json(json, pos, msgs, OPMSG_MAX_MESSAGES, &count));
    assert(count == 16);
    assert(strcmp(msgs[0].id, "5") == 0);
    assert(strcmp(msgs[0].body, "msg 5") == 0);
    assert(msgs[0].mine == 0);
    assert(strcmp(msgs[15].id, "20") == 0);
    assert(msgs[15].mine == 1);

    /* Huge body truncation safety */
    char huge[600];
    memcpy(huge, "[{\"id\":\"1\",\"body\":\"", 19);
    memset(huge + 19, 'x', 400);
    memcpy(huge + 419, "\"}]", 3);
    assert(opmsg_parse_messages_json(huge, 422, msgs, OPMSG_MAX_MESSAGES, &count));
    assert(count == 1);
    assert(strlen(msgs[0].body) == OPMSG_BODY_MAX - 1);
    assert(msgs[0].body[OPMSG_BODY_MAX - 1] == '\0');
}

static void test_events_json(void) {
    const char *json =
        "{"
        "\"latest_id\":\"m42\","
        "\"unread_count\":3,"
        "\"events\":["
        "  {\"message_id\":\"m41\",\"from_peer_id\":\"p1\",\"from_username\":\"Alice\",\"from_nsa_id\":1001,\"preview\":\"Ready for Mario Kart?\",\"sent_at\":\"2026-12-18T07:01:00Z\"},"
        "  {\"id\":\"m42\",\"from_account\":\"p2\",\"username\":\"Bob\",\"nsa_id\":\"2002\"}"
        "]"
        "}";
    OpmsgEvent evs[OPMSG_MAX_EVENTS];
    size_t count = 0;
    char latest[OPMSG_ID_MAX];
    int32_t unread = -1;
    assert(opmsg_parse_events_json(json, strlen(json), evs, OPMSG_MAX_EVENTS, &count, latest, sizeof(latest), &unread, NULL));
    assert(count == 2);
    assert(strcmp(latest, "m42") == 0);
    assert(unread == 3);
    assert(strcmp(evs[0].message_id, "m41") == 0);
    assert(strcmp(evs[0].from_username, "Alice") == 0);
    assert(strcmp(evs[0].preview, "Ready for Mario Kart?") == 0);
    assert(evs[0].from_nsa_id == 1001);
    assert(strcmp(evs[1].message_id, "m42") == 0);
    assert(strcmp(evs[1].from_peer_id, "p2") == 0);
    assert(evs[1].from_nsa_id == 2002);
}

static void test_send_body_builder(void) {
    char out[128];
    size_t n = opmsg_build_send_body_json("hi \"bob\" \\ line\n\t\x01", out, sizeof(out));
    assert(n > 0);
    assert(strcmp(out, "{\"body\":\"hi \\\"bob\\\" \\\\ line\\n\\t\\u0001\"}") == 0);

    /* Overflow check */
    assert(opmsg_build_send_body_json("hello world", out, 14) == 0);
    assert(opmsg_build_send_body_json("a", out, 5) == 0);
}

static void test_cache_and_queue(void) {
    OpmsgCache c;
    opmsg_cache_init(&c);

    OpmsgConversation convs[2];
    memset(convs, 0, sizeof(convs));
    strcpy(convs[0].peer_id, "p1");
    strcpy(convs[0].username, "Alice");
    convs[0].unread = 1;
    strcpy(convs[1].peer_id, "p2");
    strcpy(convs[1].username, "Bob");
    convs[1].unread = 1;

    opmsg_cache_set_conversations(&c, convs, 2);
    assert(c.conv_count == 2);
    assert(c.status.unread_count == 2);

    opmsg_cache_mark_read(&c, "p1");
    assert(c.convs[0].unread == 0);
    assert(c.status.unread_count == 1);

    /* Event before seeding must NOT fire toast, even though it advances latest_id. */
    OpmsgEvent ev;
    memset(&ev, 0, sizeof(ev));
    strcpy(ev.message_id, "100");
    strcpy(ev.from_username, "Alice");
    assert(!opmsg_cache_apply_event(&c, &ev));
    assert(strcmp(c.status.latest_id, "100") == 0);

    c.seeded = true;
    /* Duplicate already-seen event does NOT fire toast. */
    assert(!opmsg_cache_apply_event(&c, &ev));

    /* New event after seeding fires toast once. */
    strcpy(ev.message_id, "101");
    assert(opmsg_cache_apply_event(&c, &ev));
    assert(strcmp(c.status.latest_id, "101") == 0);
    assert(!opmsg_cache_apply_event(&c, &ev));

    /* Append > 16 messages keeps newest 16. */
    for (int i = 1; i <= 18; i++) {
        OpmsgMessage m;
        memset(&m, 0, sizeof(m));
        snprintf(m.id, sizeof(m.id), "%d", i);
        snprintf(m.body, sizeof(m.body), "b%d", i);
        opmsg_cache_append_message(&c, "p1", &m);
    }
    OpmsgMessage got[OPMSG_MAX_MESSAGES];
    bool found = false;
    uint32_t gn = opmsg_cache_get_messages(&c, "p1", got, OPMSG_MAX_MESSAGES, &found);
    assert(found && gn == 16);
    assert(strcmp(got[0].id, "3") == 0);
    assert(strcmp(got[15].id, "18") == 0);

    /* Missing thread reports found=false. */
    assert(opmsg_cache_get_messages(&c, "unknown", got, OPMSG_MAX_MESSAGES, &found) == 0);
    assert(!found);

    /* Send queue checks */
    assert(opmsg_cache_enqueue_send(&c, "p1", "") == OPMSG_ERR_INVALID_ARG);
    assert(opmsg_cache_enqueue_send(&c, "p1", "hi") == OPMSG_ERR_NOT_AUTHENTICATED);
    c.status.authenticated = 1;
    assert(opmsg_cache_enqueue_send(&c, "p1", "hi") == OPMSG_ERR_OFFLINE);
    c.status.connected = 1;

    for (int i = 0; i < OPMSG_SEND_QUEUE_MAX; i++) {
        assert(opmsg_cache_enqueue_send(&c, "p1", "hi") == OPMSG_OK);
    }
    assert(opmsg_cache_enqueue_send(&c, "p1", "overflow") == OPMSG_ERR_QUEUE_FULL);

    OpmsgPendingSend ps;
    assert(opmsg_cache_dequeue_send(&c, &ps));
    assert(strcmp(ps.peer_id, "p1") == 0);
    assert(strcmp(ps.body, "hi") == 0);
    assert(ps.idempotency_seq == 1);
    assert(c.send_count == OPMSG_SEND_QUEUE_MAX - 1);
}

static bool community_poll(OpmsgCache *cache, const char *json) {
    size_t count;
    OpmsgCommunitySignal signal;
    char latest[16];
    int32_t unread;
    assert(opmsg_parse_events_json(json, strlen(json), NULL, 0, &count,
                                   latest, sizeof(latest), &unread, &signal));
    assert(count == 0);
    if (strstr(json, "latest_id")) {
        assert(strcmp(latest, "32") == 0 && unread == 4);
    }
    return opmsg_community_advance(&cache->community, &signal);
}

#define SNAP(x) "{\"latest_id\":\"32\",\"events\":[],\"unread_count\":4,\"community_dm\":" x "}"
#define GRANT "\"0123456789abcdef0123456789abcdef:"
static void test_community_poll(void) {
    static OpmsgCache cache;
    opmsg_cache_init(&cache);
    assert(!community_poll(&cache, SNAP(GRANT "0000000000000000:1\"")));
    assert(community_poll(&cache, SNAP(GRANT "0000000000000020:1\"")));
    assert(!community_poll(&cache, SNAP(GRANT "0000000000000020:1\"")));
    assert(!community_poll(&cache, SNAP(GRANT "0000000000000001:1\"")));
    assert(cache.community.sequence == 32);
    assert(!community_poll(&cache, SNAP(GRANT "0000000000000021:0\"")));
    assert(!community_poll(&cache, SNAP(GRANT "0000000000000021:1\"")));
    assert(community_poll(&cache, SNAP(GRANT "ffffffffffffffff:1\"")));
    assert(cache.community.sequence == UINT64_MAX);
    assert(!community_poll(&cache, SNAP("\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0000000000000022:1\"")));
    assert(cache.community.sequence == 34);
    assert(cache.seen_pos == 0 && cache.status.latest_id[0] == 0 && cache.status.unread_count == 0);
    opmsg_cache_clear_data(&cache);
    assert(!cache.community.grant[0]);
    const char *invalid[] = {
        "[]", "{}", SNAP("null"), SNAP("{}"), SNAP(GRANT "0000000000000023:2\""),
        SNAP(GRANT "0000000000000023:1x\""), SNAP(GRANT "000000000000002g:1\""),
        SNAP(GRANT "000000000000023:1\""), SNAP(GRANT "0000000000000023:1\\u0000\""),
        SNAP("null,\"community_dm\":" GRANT "0000000000000023:1\"")
    };
    for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); i++) {
        assert(!community_poll(&cache, SNAP(GRANT "0000000000000022:1\"")));
        assert(!community_poll(&cache, invalid[i]));
        assert(!cache.community.grant[0]);
    }
    assert(!community_poll(&cache, SNAP(GRANT "0000000000000023:1\"")));
    assert(!opmsg_community_advance(&cache.community, NULL));
    assert(!community_poll(&cache, SNAP(GRANT "0000000000000024:1\"")));
}
#undef SNAP
#undef GRANT

static void test_player_alert_path(void) {
    char base[4096], path[4160], linked[4160], expected[4160];
    const char *dir = getenv("TMPDIR");
    int n = snprintf(base, sizeof(base), "%s/player-XXXXXX", dir && dir[0] ? dir : ".");
    assert(n > 0 && (size_t)n < sizeof(base));
    int fd = mkstemp(base);
    uint8_t a[16] = {0xfe, 0x12}, b[16] = {0x13};
    assert(fd >= 0 && !opmsg_alert_path(base, a, path, sizeof(path)));
    assert(write(fd, "p", 1) == 1 && close(fd) == 0);
    snprintf(expected, sizeof(expected), "%s.alerts", base);
    assert(opmsg_alert_path(base, a, path, sizeof(path)) && !strcmp(path, expected));
    snprintf(linked, sizeof(linked), "%s.fe120000000000000000000000000000", base);
    FILE *f = fopen(linked, "wb");
    assert(f && !opmsg_alert_path(base, a, path, sizeof(path)));
    assert(fputc('p', f) != EOF && fclose(f) == 0);
    assert(opmsg_alert_path(base, b, path, sizeof(path)) && !strcmp(path, expected));
    assert(!opmsg_alert_path(base, a, path, strlen(linked) + 2));
    snprintf(expected, sizeof(expected), "%s.fe120000000000000000000000000000.alerts", base);
    assert(opmsg_alert_path(base, a, path, sizeof(path)) && !strcmp(path, expected));
    assert(unlink(base) == 0 && !opmsg_alert_path(base, b, path, sizeof(path)));
    assert(unlink(linked) == 0 && !opmsg_alert_path(base, a, path, sizeof(path)));
}

static void test_community_installation(void) {
    char file[4096];
    const char *dir = getenv("TMPDIR");
    int n = snprintf(file, sizeof(file), "%s/alerts-XXXXXX", dir && dir[0] ? dir : ".");
    assert(n > 0 && (size_t)n < sizeof(file));
    int fd = mkstemp(file);
    assert(fd >= 0);
    OpmsgConfig cfg;
    opmsg_config_set_default(&cfg);
    const char *poll = "/_openpak/chat/events?timeout=20s";
    assert(!opmsg_load_installation(file, cfg.community_key));
    assert(!opmsg_attach_installation(&cfg, "GET", poll));
    char key[64];
    memset(key, 'a', sizeof(key));
    assert(write(fd, key, sizeof(key)) == 64);
    assert(opmsg_load_installation(file, cfg.community_key));
    assert(opmsg_installation_current(file, cfg.community_key));
    assert(opmsg_attach_installation(&cfg, "GET", poll));
    assert(!opmsg_attach_installation(&cfg, "GET", "/_openpak/chat/conversations"));
    assert(!opmsg_attach_installation(&cfg, "POST", poll));
    assert(!opmsg_attach_installation(&cfg, "GET", "/_openpak/chat/events?x=1\r\n"));
    cfg.port = 444;
    assert(!opmsg_attach_installation(&cfg, "GET", poll));
    cfg.port = 443;
    strcpy(cfg.host, "example.org");
    assert(!opmsg_attach_installation(&cfg, "GET", poll));
    assert(pwrite(fd, "b", 1, 0) == 1);
    assert(!opmsg_installation_current(file, cfg.community_key));
    assert(pwrite(fd, "\n", 1, 0) == 1);
    assert(!opmsg_load_installation(file, cfg.community_key));
    assert(pwrite(fd, "a", 1, 0) == 1 && write(fd, "a", 1) == 1);
    assert(!opmsg_load_installation(file, cfg.community_key));
    assert(close(fd) == 0 && remove(file) == 0);
    assert(!opmsg_load_installation(file, cfg.community_key));
}

int main(void) {
    RUN_TEST(test_player_alert_path);
    RUN_TEST(test_community_installation);
    RUN_TEST(test_community_poll);
    RUN_TEST(test_struct_layouts);
    RUN_TEST(test_utf8_copy_truncation);
    RUN_TEST(test_ovln_payload_packing);
    RUN_TEST(test_token_and_url_parsing);
    RUN_TEST(test_device_token_json);
    RUN_TEST(test_http_response_parsing);
    RUN_TEST(test_quick_replies);
    RUN_TEST(test_conversations_json);
    RUN_TEST(test_messages_json_and_ring);
    RUN_TEST(test_events_json);
    RUN_TEST(test_send_body_builder);
    RUN_TEST(test_cache_and_queue);
    printf("ALL %d TESTS PASSED\n", g_passed);
    return 0;
}
