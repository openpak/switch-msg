/* Compile the shared HTTPS exit path with a trace of libnx calls. */
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static char trace[8];
static size_t used;

static void record(char event) {
    assert(used < sizeof(trace) - 1);
    trace[used++] = event;
    trace[used] = 0;
}

static void bsdClose(int fd) {
    assert(fd == 0 || fd == 7);
    record(fd == 0 ? 'D' : 'S');
}
static void sslConnectionClose(int *conn) { assert(*conn == 1); record('C'); }
static void sslContextClose(int *ctx) { assert(*ctx == 2); record('X'); }

static void check(bool have_ctx, bool have_conn, int sfd, int ssl_fd, const char *expected) {
    int conn = 1, ctx = 2;
    char g_req[32] = "test request";
    used = 0;
    trace[0] = 0;
#include "cleanup.inc"
    if (strcmp(trace, expected)) {
        fprintf(stderr, "Expected close order %s, got %s\n", expected, trace);
        assert(false);
    }
    for (size_t i = 0; i < sizeof(g_req); ++i) assert(!g_req[i]);
}

int main(void) {
    check(true, true, 7, 0, "DCSX"); /* returned descriptor zero is valid */
    check(true, true, 7, 7, "SCX");  /* shared descriptor closes once */
    check(true, true, 7, -1, "CSX");
    check(true, true, -1, -1, "CX");
    check(true, false, -1, -1, "X");
    check(false, false, -1, -1, "");
    puts("PASS TLS descriptor lifetime, partial setup and request clearing");
}
