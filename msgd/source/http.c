#include "http.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <switch/services/bsd.h>
#include <switch/services/sfdnsres.h>

/*
 * Keep bsdInitialize's transfer memory static and page-aligned (matches openpak-fetchd)
 * so libnx does not allocate 0x25000+ bytes from the small sysmodule inner heap.
 */
static u8   g_bsd_tmem[0x28000] __attribute__((aligned(0x1000)));
static u8   g_hostent[0x400];
static char g_req[6144];
static char g_resp[OPMSG_HTTP_RESP_CAP + 1];
static char g_decode[OPMSG_HTTP_RESP_CAP + 1];

static bool g_have_bsd = false;
static bool g_have_ssl = false;

static u32 read_be32(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}

/* Serialized hostent ends with u32 count + count*4 IPv4 address bytes. */
static int extract_tail_addrs(const u8 *buf, u32 size, u8 out[][4], int max) {
    for (u32 c = 1; c <= 8; c++) {
        if (size < 4 * c + 4) break;
        u32 pos = size - 4 * c - 4;
        if (read_be32(buf + pos) == c) {
            int n = (int)c < max ? (int)c : max;
            for (int i = 0; i < n; i++) {
                memcpy(out[i], buf + pos + 4 + 4 * i, 4);
            }
            return n;
        }
    }
    return 0;
}

static int resolve_host(const char *host, u8 addrs[][4], int max) {
    if (!host || !host[0] || max <= 0) return 0;

    struct in_addr ina;
    if (inet_pton(AF_INET, host, &ina) == 1) {
        memcpy(addrs[0], &ina.s_addr, 4);
        return 1;
    }

    u32 herr = 0, err = 0, outsz = 0;
    memset(g_hostent, 0, sizeof(g_hostent));
    Result rc = sfdnsresGetHostByNameRequest(
        0, false, host, &herr, &err, g_hostent, sizeof(g_hostent), &outsz
    );
    if (R_FAILED(rc) || outsz == 0 || outsz > sizeof(g_hostent)) {
        return 0;
    }
    return extract_tail_addrs(g_hostent, outsz, addrs, max);
}

static int connect_ipv4(const u8 ip[4], u16 port) {
    int fd = bsdSocket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    memcpy(&sa.sin_addr, ip, 4);

    if (bsdConnect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        bsdClose(fd);
        return -1;
    }
    return fd;
}

static u64 now_ms(void) {
    return armTicksToNs(armGetSystemTick()) / 1000000ULL;
}

bool opmsg_http_init(void) {
    if (g_have_bsd && g_have_ssl) return true;

    if (!g_have_bsd) {
        BsdInitConfig cfg = *bsdGetDefaultInitConfig();
        cfg.tmem_buffer = g_bsd_tmem;
        cfg.tmem_buffer_size = sizeof(g_bsd_tmem);
        cfg.tcp_tx_buf_size = 0x8000;
        cfg.tcp_rx_buf_size = 0x10000;
        cfg.tcp_tx_buf_max_size = 0;
        cfg.tcp_rx_buf_max_size = 0;
        cfg.sb_efficiency = 1;

        Result rc = bsdInitialize(&cfg, 1, BIT(0));
        if (R_FAILED(rc)) return false;
        g_have_bsd = true;
    }

    if (!g_have_ssl) {
        Result rc = sslInitialize(1);
        if (R_FAILED(rc)) {
            bsdExit();
            g_have_bsd = false;
            return false;
        }
        g_have_ssl = true;
    }

    return true;
}

void opmsg_http_exit(void) {
    if (g_have_ssl) {
        sslExit();
        g_have_ssl = false;
    }
    if (g_have_bsd) {
        bsdExit();
        g_have_bsd = false;
    }
}

bool opmsg_http_is_ready(void) {
    return g_have_bsd && g_have_ssl;
}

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
) {
    if (!cfg || !method || !path_and_query || !out_resp) return OPMSG_HTTP_ERR_PARSE;
    memset(out_resp, 0, sizeof(*out_resp));

    const char *bearer = (bearer_override && bearer_override[0] != '\0') ? bearer_override : cfg->token;
    if (!bearer || bearer[0] == '\0') return OPMSG_HTTP_ERR_PARSE;

    if (!g_have_bsd || !g_have_ssl) return OPMSG_HTTP_ERR_NET;
    if (cancel_flag && *cancel_flag) return OPMSG_HTTP_CANCELLED;

    u8 addrs[4][4];
    int naddr = resolve_host(cfg->host, addrs, 4);
    if (naddr <= 0) return OPMSG_HTTP_ERR_NET;

    struct in_addr literal_check;
    bool is_literal_ip = (inet_pton(AF_INET, cfg->host, &literal_check) == 1);

    int req_len;
    if (req_body && req_body_len > 0) {
        if (idempotency_key && idempotency_key[0] != '\0') {
            req_len = snprintf(
                g_req, sizeof(g_req),
                "%s %s%s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "User-Agent: openpak-msgd/1\r\n"
                "Accept: application/json\r\n"
                "Accept-Encoding: identity\r\n"
                "Authorization: Bearer %s\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: %zu\r\n"
                "Idempotency-Key: %s\r\n"
                "Connection: close\r\n\r\n",
                method, cfg->base_path, path_and_query,
                cfg->host, bearer, req_body_len, idempotency_key
            );
        } else {
            req_len = snprintf(
                g_req, sizeof(g_req),
                "%s %s%s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "User-Agent: openpak-msgd/1\r\n"
                "Accept: application/json\r\n"
                "Accept-Encoding: identity\r\n"
                "Authorization: Bearer %s\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: %zu\r\n"
                "Connection: close\r\n\r\n",
                method, cfg->base_path, path_and_query,
                cfg->host, bearer, req_body_len
            );
        }
    } else if (strcmp(method, "POST") == 0) {
        req_len = snprintf(
            g_req, sizeof(g_req),
            "%s %s%s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: openpak-msgd/1\r\n"
            "Accept: application/json\r\n"
            "Accept-Encoding: identity\r\n"
            "Authorization: Bearer %s\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n",
            method, cfg->base_path, path_and_query,
            cfg->host, bearer
        );
    } else {
        bool attach = !bearer_override && opmsg_attach_installation(cfg, method, path_and_query);
        req_len = snprintf(
            g_req, sizeof(g_req),
            "%s %s%s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: openpak-msgd/1\r\n"
            "Accept: application/json\r\n"
            "Accept-Encoding: identity\r\n"
            "Authorization: Bearer %s\r\n"
            "%s%s%s"
            "Connection: close\r\n\r\n",
            method, cfg->base_path, path_and_query,
            cfg->host, bearer,
            attach ? (cfg->home_registration ? "X-OpenPak-Chat-Preview: 1\r\nX-OpenPak-Community-Installation: home-" : "X-OpenPak-Community-Installation: ") : "",
            attach ? cfg->community_key : "", attach ? "\r\n" : ""
        );
    }

    if (req_len <= 0 || (size_t)req_len >= sizeof(g_req)) {
        memset(g_req, 0, sizeof(g_req));
        return OPMSG_HTTP_ERR_LARGE;
    }

    SslContext ctx;
    SslConnection conn;
    bool have_ctx = false, have_conn = false;
    int sfd = -1, ssl_fd = -1;
    OpmsgHttpResult result = OPMSG_HTTP_ERR_NET;

    Result rc = sslCreateContext(&ctx, SslVersion_Auto);
    if (R_FAILED(rc)) { result = OPMSG_HTTP_ERR_TLS; goto done; }
    have_ctx = true;

    rc = sslContextCreateConnection(&ctx, &conn);
    if (R_FAILED(rc)) { result = OPMSG_HTTP_ERR_TLS; goto done; }
    have_conn = true;

    if (is_literal_ip) {
        sfd = connect_ipv4(addrs[0], cfg->port);
    } else {
        /* sfdnsres returns reversed IPv4 byte order on Switch; try reversed first, then raw. */
        for (int pass = 0; pass < 2 && sfd < 0; pass++) {
            for (int i = 0; i < naddr && sfd < 0; i++) {
                u8 ip[4];
                for (int k = 0; k < 4; k++) {
                    ip[k] = (pass == 0) ? addrs[i][3 - k] : addrs[i][k];
                }
                sfd = connect_ipv4(ip, cfg->port);
            }
        }
    }
    if (sfd < 0) { result = OPMSG_HTTP_ERR_NET; goto done; }

    rc = sslConnectionSetSocketDescriptor(&conn, sfd, &ssl_fd);
    if (R_FAILED(rc)) { result = OPMSG_HTTP_ERR_TLS; goto done; }

    rc = sslConnectionSetHostName(&conn, cfg->host, (u32)strlen(cfg->host));
    if (R_FAILED(rc)) { result = OPMSG_HTTP_ERR_TLS; goto done; }

    rc = sslConnectionSetIoMode(&conn, SslIoMode_Blocking);
    if (R_FAILED(rc)) { result = OPMSG_HTTP_ERR_TLS; goto done; }

    {
        u32 hs = 0, certs = 0;
        rc = sslConnectionDoHandshake(&conn, &hs, &certs, NULL, 0);
        if (R_FAILED(rc)) { result = OPMSG_HTTP_ERR_TLS; goto done; }
    }

    /* Send headers (and optional body). */
    {
        size_t sent = 0;
        while (sent < (size_t)req_len) {
            u32 wr = 0;
            rc = sslConnectionWrite(&conn, g_req + sent, (u32)((size_t)req_len - sent), &wr);
            if (R_FAILED(rc) || wr == 0) { result = OPMSG_HTTP_ERR_TLS; goto done; }
            sent += wr;
        }
        if (req_body && req_body_len > 0) {
            sent = 0;
            while (sent < req_body_len) {
                u32 wr = 0;
                rc = sslConnectionWrite(&conn, req_body + sent, (u32)(req_body_len - sent), &wr);
                if (R_FAILED(rc) || wr == 0) { result = OPMSG_HTTP_ERR_TLS; goto done; }
                sent += wr;
            }
        }
    }

    /* Read response in 500ms poll slices so long-poll responds promptly to wake/cancel. */
    u32 total = 0;
    u64 deadline = now_ms() + (u64)timeout_ms;
    while (total < OPMSG_HTTP_RESP_CAP) {
        if (cancel_flag && *cancel_flag) {
            result = OPMSG_HTTP_CANCELLED;
            goto done;
        }
        u64 cur = now_ms();
        if (cur >= deadline) {
            if (total == 0) {
                result = OPMSG_HTTP_TIMEOUT;
                goto done;
            }
            break;
        }
        u64 rem = deadline - cur;
        u32 slice = rem > 500 ? 500 : (u32)rem;
        u32 ev = 0;
        rc = sslConnectionPoll(&conn, SslPollEvent_Read, &ev, slice);
        if (R_FAILED(rc)) {
            u32 mod = R_MODULE(rc);
            u32 desc = R_DESCRIPTION(rc);
            /* HOS ssl Poll returns TimedOut (205) / WouldBlock (204) on idle long-poll slices. */
            if ((mod == 123 && (desc == 204 || desc == 205)) || (mod == 1 && desc == 117)) {
                continue;
            }
            if (total > 0) break;
            result = OPMSG_HTTP_ERR_TLS;
            goto done;
        }
        if ((ev & SslPollEvent_Read) == 0) {
            continue;
        }
        u32 rd = 0;
        rc = sslConnectionRead(&conn, g_resp + total, OPMSG_HTTP_RESP_CAP - total, &rd);
        if (R_FAILED(rc) || rd == 0) {
            break;
        }
        total += rd;
    }

    if (total >= OPMSG_HTTP_RESP_CAP) {
        result = OPMSG_HTTP_ERR_LARGE;
        goto done;
    }
    g_resp[total] = '\0';

    if (!opmsg_http_parse_response(
            g_resp, total,
            &out_resp->status, &out_resp->body, &out_resp->body_len,
            g_decode, sizeof(g_decode))) {
        result = OPMSG_HTTP_ERR_PARSE;
        goto done;
    }
    result = OPMSG_HTTP_OK;

done:
    memset(g_req, 0, sizeof(g_req));
    /* libnx requires the descriptor returned by SetSocketDescriptor
     * to be closed before its SSL connection, including on cancellation. */
    if (ssl_fd >= 0) bsdClose(ssl_fd);
    if (have_conn) sslConnectionClose(&conn);
    if (sfd >= 0 && sfd != ssl_fd) bsdClose(sfd);
    if (have_ctx) sslContextClose(&ctx);
    return result;
}
