#include "core.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- UTF-8 & string helpers ------------------------------------------------------------ */

static size_t utf8_seq_len(unsigned char lead) {
    if (lead < 0x80U) return 1;
    if ((lead & 0xE0U) == 0xC0U) return 2;
    if ((lead & 0xF0U) == 0xE0U) return 3;
    if ((lead & 0xF8U) == 0xF0U) return 4;
    return 0; /* continuation or invalid */
}

size_t opmsg_utf8_copy(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (!dst || dst_cap == 0) return 0;
    if (!src || src_len == 0) {
        dst[0] = '\0';
        return 0;
    }

    size_t max_bytes = dst_cap - 1;
    if (src_len <= max_bytes) {
        memcpy(dst, src, src_len);
        dst[src_len] = '\0';
        return src_len;
    }

    size_t n = max_bytes;
    /* Back up past any trailing continuation bytes (10xxxxxx). */
    while (n > 0 && (((unsigned char)src[n - 1]) & 0xC0U) == 0x80U) {
        n--;
    }
    if (n > 0) {
        unsigned char lead = (unsigned char)src[n - 1];
        size_t expected = utf8_seq_len(lead);
        size_t available = max_bytes - (n - 1);
        if (expected >= 2 && available < expected) {
            /* Incomplete multi-byte character starting at n - 1: drop it. */
            n--;
        } else if (expected >= 1 && available >= expected) {
            /* Complete multi-byte character fits within max_bytes. */
            n = (n - 1) + expected;
        }
        /* If expected == 0 (invalid stray lead byte), drop it too. */
        else if (expected == 0) {
            n--;
        }
    }

    memcpy(dst, src, n);
    dst[n] = '\0';
    return n;
}

static size_t append_utf8_codepoint(char *dst, size_t cap, size_t pos, uint32_t cp) {
    uint8_t tmp[4];
    size_t n = 0;
    if (cp <= 0x7FU) {
        tmp[0] = (uint8_t)cp;
        n = 1;
    } else if (cp <= 0x7FFU) {
        tmp[0] = (uint8_t)(0xC0U | (cp >> 6));
        tmp[1] = (uint8_t)(0x80U | (cp & 0x3FU));
        n = 2;
    } else if (cp <= 0xFFFFU) {
        tmp[0] = (uint8_t)(0xE0U | (cp >> 12));
        tmp[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        tmp[2] = (uint8_t)(0x80U | (cp & 0x3FU));
        n = 3;
    } else if (cp <= 0x10FFFFU) {
        tmp[0] = (uint8_t)(0xF0U | (cp >> 18));
        tmp[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU));
        tmp[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        tmp[3] = (uint8_t)(0x80U | (cp & 0x3FU));
        n = 4;
    } else {
        return pos;
    }
    if (cap == 0 || pos >= cap - 1 || pos + n > cap - 1) {
        return pos;
    }
    memcpy(dst + pos, tmp, n);
    dst[pos + n] = '\0';
    return pos + n;
}

static bool ascii_ieq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

/* ---- URL & HTTP helpers ---------------------------------------------------------------- */

bool opmsg_parse_url(
    const char *url,
    char *host, size_t host_cap,
    uint16_t *port,
    char *base_path, size_t path_cap
) {
    if (!url || !host || host_cap < 2 || !port || !base_path || path_cap < 1) {
        return false;
    }
    const char *prefix = "https://";
    size_t plen = strlen(prefix);
    if (!ascii_ieq_n(url, prefix, plen)) {
        return false;
    }
    const char *p = url + plen;
    const char *slash = strchr(p, '/');
    const char *authority_end = slash ? slash : p + strlen(p);
    if (authority_end == p) {
        return false;
    }

    const char *colon = NULL;
    for (const char *q = p; q < authority_end; q++) {
        if (*q == ':') {
            colon = q;
            break;
        }
    }

    const char *host_end = colon ? colon : authority_end;
    size_t hlen = (size_t)(host_end - p);
    if (hlen == 0 || hlen >= host_cap) {
        return false;
    }
    for (size_t i = 0; i < hlen; i++) {
        unsigned char ch = (unsigned char)p[i];
        if (ch <= 0x20U || ch == '/' || ch == '?' || ch == '#' || ch == '@') {
            return false;
        }
    }

    uint16_t parsed_port = 443;
    if (colon) {
        const char *ps = colon + 1;
        if (ps == authority_end) return false;
        unsigned long pv = 0;
        for (const char *q = ps; q < authority_end; q++) {
            if (!isdigit((unsigned char)*q)) return false;
            pv = pv * 10UL + (unsigned long)(*q - '0');
            if (pv > 65535UL) return false;
        }
        if (pv == 0) return false;
        parsed_port = (uint16_t)pv;
    }

    memcpy(host, p, hlen);
    host[hlen] = '\0';
    *port = parsed_port;

    if (slash) {
        size_t slen = strlen(slash);
        while (slen > 0 && slash[slen - 1] == '/') {
            slen--;
        }
        if (slen >= path_cap) return false;
        memcpy(base_path, slash, slen);
        base_path[slen] = '\0';
    } else {
        base_path[0] = '\0';
    }
    return true;
}

size_t opmsg_url_encode(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return 0;
    dst[0] = '\0';
    if (!src) return 0;

    static const char hex[] = "0123456789ABCDEF";
    size_t pos = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
        unsigned char c = *p;
        bool unreserved = (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~');
        if (unreserved) {
            if (pos + 1 >= dst_cap) {
                dst[0] = '\0';
                return 0;
            }
            dst[pos++] = (char)c;
        } else {
            if (pos + 3 >= dst_cap) {
                dst[0] = '\0';
                return 0;
            }
            dst[pos++] = '%';
            dst[pos++] = hex[(c >> 4) & 0x0FU];
            dst[pos++] = hex[c & 0x0FU];
        }
    }
    dst[pos] = '\0';
    return pos;
}

static bool decode_chunked(const char *src, size_t src_len, char *dst, size_t dst_cap, size_t *out_len) {
    size_t sp = 0;
    size_t dp = 0;
    while (sp < src_len) {
        size_t line_start = sp;
        while (sp + 1 < src_len && !(src[sp] == '\r' && src[sp + 1] == '\n')) {
            sp++;
        }
        if (sp + 1 >= src_len) return false;

        size_t line_len = sp - line_start;
        sp += 2; /* skip CRLF */

        /* Parse hex chunk size (ignore optional ';ext'). */
        size_t chunk_sz = 0;
        bool any_digit = false;
        for (size_t i = 0; i < line_len; i++) {
            char c = src[line_start + i];
            if (c == ';' || c == ' ' || c == '\t') break;
            unsigned int v;
            if (c >= '0' && c <= '9') v = (unsigned int)(c - '0');
            else if (c >= 'a' && c <= 'f') v = (unsigned int)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v = (unsigned int)(c - 'A' + 10);
            else return false;
            if (chunk_sz > (SIZE_MAX >> 4)) return false;
            chunk_sz = (chunk_sz << 4) | v;
            any_digit = true;
        }
        if (!any_digit) return false;

        if (chunk_sz == 0) {
            if (dst_cap > 0) dst[dp] = '\0';
            *out_len = dp;
            return true;
        }
        if (chunk_sz > src_len - sp) return false;
        if (dst_cap == 0 || chunk_sz > (dst_cap - 1) - dp) return false;
        memcpy(dst + dp, src + sp, chunk_sz);
        dp += chunk_sz;
        sp += chunk_sz;
        if (sp + 1 >= src_len || src[sp] != '\r' || src[sp + 1] != '\n') return false;
        sp += 2;
    }
    return false;
}

bool opmsg_http_parse_response(
    const char *raw, size_t raw_len,
    int *out_status,
    const char **out_body, size_t *out_body_len,
    char *decode_buf, size_t decode_cap
) {
    if (!raw || raw_len < 12 || !out_status || !out_body || !out_body_len) {
        return false;
    }
    *out_status = 0;
    *out_body = NULL;
    *out_body_len = 0;

    if (!ascii_ieq_n(raw, "HTTP/", 5)) return false;
    const char *sp = memchr(raw, ' ', raw_len);
    if (!sp || (size_t)(sp - raw) + 4 > raw_len) return false;
    const char *st = sp + 1;
    if (!isdigit((unsigned char)st[0]) || !isdigit((unsigned char)st[1]) || !isdigit((unsigned char)st[2])) {
        return false;
    }
    int status = (st[0] - '0') * 100 + (st[1] - '0') * 10 + (st[2] - '0');

    /* Locate end of headers (\r\n\r\n). */
    size_t hdr_end = 0;
    for (size_t i = 0; i + 3 < raw_len; i++) {
        if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            hdr_end = i + 4;
            break;
        }
    }
    if (hdr_end == 0) return false;

    bool chunked = false;
    bool has_cl = false;
    size_t content_len = 0;

    size_t pos = 0;
    while (pos < hdr_end - 2) {
        size_t eol = pos;
        while (eol + 1 < hdr_end && !(raw[eol] == '\r' && raw[eol + 1] == '\n')) eol++;
        const char *line = raw + pos;
        size_t llen = eol - pos;
        const char *colon = memchr(line, ':', llen);
        if (colon) {
            size_t klen = (size_t)(colon - line);
            const char *val = colon + 1;
            const char *vend = line + llen;
            while (val < vend && (*val == ' ' || *val == '\t')) val++;
            while (vend > val && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
            size_t vlen = (size_t)(vend - val);

            if (klen == 17 && ascii_ieq_n(line, "transfer-encoding", 17)) {
                for (size_t i = 0; i + 7 <= vlen; i++) {
                    if (ascii_ieq_n(val + i, "chunked", 7)) {
                        chunked = true;
                        break;
                    }
                }
            } else if (klen == 14 && ascii_ieq_n(line, "content-length", 14) && vlen > 0) {
                size_t cl = 0;
                bool ok = true;
                for (size_t i = 0; i < vlen; i++) {
                    if (!isdigit((unsigned char)val[i])) { ok = false; break; }
                    if (cl > (SIZE_MAX - 9) / 10) { ok = false; break; }
                    cl = cl * 10 + (size_t)(val[i] - '0');
                }
                if (ok) {
                    has_cl = true;
                    content_len = cl;
                }
            }
        }
        pos = eol + 2;
    }

    const char *body = raw + hdr_end;
    size_t blen = raw_len - hdr_end;
    *out_status = status;

    if (chunked) {
        if (!decode_buf || decode_cap == 0) return false;
        size_t dlen = 0;
        if (!decode_chunked(body, blen, decode_buf, decode_cap, &dlen)) return false;
        *out_body = decode_buf;
        *out_body_len = dlen;
        return true;
    }

    if (has_cl && content_len <= blen) {
        blen = content_len;
    }
    *out_body = body;
    *out_body_len = blen;
    return true;
}

/* ---- Minimal zero-allocation JSON scanner ---------------------------------------------- */

typedef struct JsonCur {
    const char *s;
    size_t      len;
    size_t      pos;
    int         depth;
} JsonCur;

#define JSON_MAX_DEPTH 16

static void j_skip_ws(JsonCur *c) {
    while (c->pos < c->len) {
        unsigned char ch = (unsigned char)c->s[c->pos];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') c->pos++;
        else break;
    }
}

static bool j_peek(JsonCur *c, char *out) {
    j_skip_ws(c);
    if (c->pos >= c->len) return false;
    *out = c->s[c->pos];
    return true;
}

static bool j_expect(JsonCur *c, char ch) {
    char got = 0;
    if (!j_peek(c, &got) || got != ch) return false;
    c->pos++;
    return true;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool j_read_hex4(JsonCur *c, uint32_t *out) {
    if (c->pos + 4 > c->len) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(c->s[c->pos + (size_t)i]);
        if (h < 0) return false;
        v = (v << 4) | (uint32_t)h;
    }
    c->pos += 4;
    *out = v;
    return true;
}

/*
 * Reads a JSON string into dst (UTF-8 safe truncation to dst_cap - 1).
 * If dst is NULL or dst_cap == 0, validates and skips the string without storing.
 * If out_truncated is non-NULL, sets it to true when the decoded string did not fit in dst_cap - 1.
 */
static bool j_read_string_ex(JsonCur *c, char *dst, size_t dst_cap, bool *out_truncated) {
    if (out_truncated) *out_truncated = false;
    if (!j_expect(c, '"')) return false;
    size_t out_pos = 0;
    if (dst && dst_cap > 0) dst[0] = '\0';
    bool truncated = false;

    while (c->pos < c->len) {
        unsigned char ch = (unsigned char)c->s[c->pos++];
        if (ch == '"') {
            if (dst && dst_cap > 0) dst[out_pos] = '\0';
            if (out_truncated) *out_truncated = truncated;
            return true;
        }
        if (ch < 0x20U) return false;
        if (ch == '\\') {
            if (c->pos >= c->len) return false;
            char esc = c->s[c->pos++];
            uint32_t cp = 0;
            switch (esc) {
                case '"':  cp = '"'; break;
                case '\\': cp = '\\'; break;
                case '/':  cp = '/'; break;
                case 'b':  cp = '\b'; break;
                case 'f':  cp = '\f'; break;
                case 'n':  cp = '\n'; break;
                case 'r':  cp = '\r'; break;
                case 't':  cp = '\t'; break;
                case 'u': {
                    uint32_t u1 = 0;
                    if (!j_read_hex4(c, &u1)) return false;
                    if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
                        if (c->pos + 2 <= c->len && c->s[c->pos] == '\\' && c->s[c->pos + 1] == 'u') {
                            c->pos += 2;
                            uint32_t u2 = 0;
                            if (!j_read_hex4(c, &u2)) return false;
                            if (u2 >= 0xDC00U && u2 <= 0xDFFFU) {
                                cp = 0x10000U + (((u1 - 0xD800U) << 10) | (u2 - 0xDC00U));
                            } else {
                                cp = 0xFFFDU;
                            }
                        } else {
                            cp = 0xFFFDU;
                        }
                    } else if (u1 >= 0xDC00U && u1 <= 0xDFFFU) {
                        cp = 0xFFFDU;
                    } else if (u1 == 0) {
                        cp = 0xFFFDU;
                    } else {
                        cp = u1;
                    }
                    break;
                }
                default:
                    return false;
            }
            if (dst && dst_cap > 0 && !truncated) {
                size_t next = append_utf8_codepoint(dst, dst_cap, out_pos, cp);
                if (next == out_pos && cp != 0) truncated = true;
                else out_pos = next;
            }
        } else {
            /* Raw UTF-8 sequence starting at ch. */
            size_t slen = utf8_seq_len(ch);
            if (slen == 0) slen = 1;
            if (c->pos - 1 + slen > c->len) return false;
            if (dst && dst_cap > 0 && !truncated) {
                if (out_pos + slen <= dst_cap - 1) {
                    memcpy(dst + out_pos, c->s + (c->pos - 1), slen);
                    out_pos += slen;
                    dst[out_pos] = '\0';
                } else {
                    truncated = true;
                }
            }
            c->pos += (slen - 1);
        }
    }
    return false;
}

static bool j_read_string(JsonCur *c, char *dst, size_t dst_cap) {
    return j_read_string_ex(c, dst, dst_cap, NULL);
}

static bool j_read_number_token(JsonCur *c, char *buf, size_t cap) {
    j_skip_ws(c);
    size_t start = c->pos;
    if (c->pos < c->len && c->s[c->pos] == '-') c->pos++;
    if (c->pos >= c->len || !isdigit((unsigned char)c->s[c->pos])) return false;
    while (c->pos < c->len && isdigit((unsigned char)c->s[c->pos])) c->pos++;
    if (c->pos < c->len && c->s[c->pos] == '.') {
        c->pos++;
        if (c->pos >= c->len || !isdigit((unsigned char)c->s[c->pos])) return false;
        while (c->pos < c->len && isdigit((unsigned char)c->s[c->pos])) c->pos++;
    }
    if (c->pos < c->len && (c->s[c->pos] == 'e' || c->s[c->pos] == 'E')) {
        c->pos++;
        if (c->pos < c->len && (c->s[c->pos] == '+' || c->s[c->pos] == '-')) c->pos++;
        if (c->pos >= c->len || !isdigit((unsigned char)c->s[c->pos])) return false;
        while (c->pos < c->len && isdigit((unsigned char)c->s[c->pos])) c->pos++;
    }
    size_t n = c->pos - start;
    if (buf && cap > 0) {
        size_t copy = n < cap - 1 ? n : cap - 1;
        memcpy(buf, c->s + start, copy);
        buf[copy] = '\0';
    }
    return true;
}

static bool j_skip_value(JsonCur *c) {
    char ch = 0;
    if (!j_peek(c, &ch)) return false;
    if (ch == '"') return j_read_string(c, NULL, 0);
    if (ch == '{') {
        if (++c->depth > JSON_MAX_DEPTH) return false;
        c->pos++;
        if (j_expect(c, '}')) { c->depth--; return true; }
        for (;;) {
            if (!j_read_string(c, NULL, 0)) return false;
            if (!j_expect(c, ':')) return false;
            if (!j_skip_value(c)) return false;
            if (j_expect(c, '}')) { c->depth--; return true; }
            if (!j_expect(c, ',')) return false;
        }
    }
    if (ch == '[') {
        if (++c->depth > JSON_MAX_DEPTH) return false;
        c->pos++;
        if (j_expect(c, ']')) { c->depth--; return true; }
        for (;;) {
            if (!j_skip_value(c)) return false;
            if (j_expect(c, ']')) { c->depth--; return true; }
            if (!j_expect(c, ',')) return false;
        }
    }
    if (ch == 't') {
        if (c->pos + 4 <= c->len && memcmp(c->s + c->pos, "true", 4) == 0) { c->pos += 4; return true; }
        return false;
    }
    if (ch == 'f') {
        if (c->pos + 5 <= c->len && memcmp(c->s + c->pos, "false", 5) == 0) { c->pos += 5; return true; }
        return false;
    }
    if (ch == 'n') {
        if (c->pos + 4 <= c->len && memcmp(c->s + c->pos, "null", 4) == 0) { c->pos += 4; return true; }
        return false;
    }
    if (ch == '-' || isdigit((unsigned char)ch)) {
        return j_read_number_token(c, NULL, 0);
    }
    return false;
}

static bool j_read_string_or_scalar(JsonCur *c, char *dst, size_t cap) {
    char ch = 0;
    if (!j_peek(c, &ch)) return false;
    if (ch == '"') return j_read_string(c, dst, cap);
    if (ch == 'n') {
        if (dst && cap > 0) dst[0] = '\0';
        return j_skip_value(c);
    }
    if (ch == '-' || isdigit((unsigned char)ch)) {
        return j_read_number_token(c, dst, cap);
    }
    return j_skip_value(c);
}

static bool parse_u64_str(const char *s, uint64_t *out) {
    if (!s || !*s) return false;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p)) return false;
        uint64_t d = (uint64_t)(*p - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return false;
        v = v * 10ULL + d;
    }
    *out = v;
    return true;
}

static bool j_read_u64_flex(JsonCur *c, uint64_t *out) {
    char ch = 0;
    if (!j_peek(c, &ch)) return false;
    if (ch == 't') {
        if (c->pos + 4 <= c->len && memcmp(c->s + c->pos, "true", 4) == 0) { c->pos += 4; *out = 1; return true; }
        return false;
    }
    if (ch == 'f') {
        if (c->pos + 5 <= c->len && memcmp(c->s + c->pos, "false", 5) == 0) { c->pos += 5; *out = 0; return true; }
        return false;
    }
    if (ch == 'n') { *out = 0; return j_skip_value(c); }
    char buf[32] = {0};
    if (ch == '"') {
        if (!j_read_string(c, buf, sizeof(buf))) return false;
        if (!parse_u64_str(buf, out)) *out = 0;
        return true;
    }
    if (ch == '-' || isdigit((unsigned char)ch)) {
        if (!j_read_number_token(c, buf, sizeof(buf))) return false;
        if (!parse_u64_str(buf, out)) *out = 0;
        return true;
    }
    return j_skip_value(c);
}

/* ---- Config & quick replies ------------------------------------------------------------ */

static bool valid_installation(const char key[65]) {
    return key[64] == 0 && strspn(key, "0123456789abcdef") == 64;
}

static void encode_hex(char *out, const uint8_t *bytes, size_t len) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i*2] = hex[bytes[i] >> 4];
        out[i*2+1] = hex[bytes[i] & 15];
    }
}

static bool player_path(const char *base, const uint8_t hash[16], const char *ext, char *out, size_t cap) {
    char suffix[33] = {0};
    encode_hex(suffix, hash, 16);
    int n = snprintf(out, cap, "%s.%s%s", base, suffix, ext);
    return n >= 0 && (size_t)n < cap;
}

bool opmsg_home_key_path(const char *base, const uint8_t hash[16], char *out, size_t cap) {
    return player_path(base, hash, ".home", out, cap);
}

bool opmsg_create_home_key(const char *path, const uint8_t bytes[32]) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return false;
    char data[64];
    encode_hex(data, bytes, 32);
    bool ok = write(fd, data, sizeof(data)) == (ssize_t)sizeof(data);
    memset(data, 0, sizeof(data));
    if (close(fd) != 0) ok = false;
    if (!ok) remove(path);
    return ok;
}

/* Match Community Player::savePath. A player save always takes precedence,
 * even when its alerts are off. Only an absent save permits legacy lookup. */
bool opmsg_alert_path(const char *base, const uint8_t hash[16], char *out, size_t cap) {
    if (!player_path(base, hash, "", out, cap)) return false;
    size_t n = strlen(out);
    struct stat st;
    if (stat(out, &st) != 0) {
        if (errno != ENOENT || stat(base, &st) != 0) return false;
        n = (int)strlen(base);
        out[n] = 0;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (size_t)n + sizeof(".alerts") > cap) return false;
    memcpy(out + n, ".alerts", sizeof(".alerts"));
    return true;
}

bool opmsg_load_installation(const char *file, char key[65]) {
    memset(key, 0, 65);
    FILE *f = fopen(file, "rb");
    if (!f) return false;
    size_t n = fread(key, 1, 65, f);
    bool ok = n == 64 && !ferror(f) && valid_installation(key);
    fclose(f);
    if (!ok) memset(key, 0, 65);
    return ok;
}

bool opmsg_installation_current(const char *file, const char key[65]) {
    char current[65];
    bool same = key[0] && opmsg_load_installation(file, current) &&
                !memcmp(current, key, sizeof(current));
    memset(current, 0, sizeof(current));
    return same;
}

bool opmsg_attach_installation(const OpmsgConfig *cfg, const char *method, const char *path) {
    static const char prefix[] = "/_openpak/chat/events?";
    return valid_installation(cfg->community_key) && !strcmp(method, "GET") &&
           !strncmp(path, prefix, sizeof(prefix)-1) && !strpbrk(path, "\r\n") &&
           !strcmp(cfg->base_url, OPMSG_DEFAULT_BASE_URL) && !cfg->base_path[0] &&
           cfg->port == 443 && !strcmp(cfg->host, "lp1.nso.nintendo.net");
}

void opmsg_config_set_default(OpmsgConfig *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    opmsg_utf8_copy(out->base_url, sizeof(out->base_url), OPMSG_DEFAULT_BASE_URL, strlen(OPMSG_DEFAULT_BASE_URL));
    opmsg_parse_url(out->base_url, out->host, sizeof(out->host), &out->port, out->base_path, sizeof(out->base_path));
}

bool opmsg_parse_config_json(const char *json, size_t len, OpmsgConfig *out) {
    if (!json || !out) return false;
    memset(out, 0, sizeof(*out));
    opmsg_utf8_copy(out->base_url, sizeof(out->base_url), OPMSG_DEFAULT_BASE_URL, strlen(OPMSG_DEFAULT_BASE_URL));

    JsonCur c = { json, len, 0, 0 };
    if (!j_expect(&c, '{')) return false;
    if (!j_expect(&c, '}')) {
        for (;;) {
            char key[32] = {0};
            if (!j_read_string(&c, key, sizeof(key))) return false;
            if (!j_expect(&c, ':')) return false;
            if (strcmp(key, "base_url") == 0) {
                char tmp[OPMSG_URL_MAX] = {0};
                if (!j_read_string_or_scalar(&c, tmp, sizeof(tmp))) return false;
                if (tmp[0] != '\0') {
                    opmsg_utf8_copy(out->base_url, sizeof(out->base_url), tmp, strlen(tmp));
                }
            } else if (strcmp(key, "token") == 0) {
                char vch = 0;
                if (!j_peek(&c, &vch)) return false;
                if (vch == 'n') {
                    out->token[0] = '\0';
                    if (!j_skip_value(&c)) return false;
                } else {
                    bool truncated = false;
                    if (!j_read_string_ex(&c, out->token, sizeof(out->token), &truncated) || truncated) {
                        memset(out, 0, sizeof(*out));
                        return false;
                    }
                }
            } else {
                if (!j_skip_value(&c)) return false;
            }
            if (j_expect(&c, '}')) break;
            if (!j_expect(&c, ',')) return false;
        }
    }

    if (!opmsg_parse_url(out->base_url, out->host, sizeof(out->host), &out->port, out->base_path, sizeof(out->base_path))) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    return true;
}

bool opmsg_parse_token_json(const char *json, size_t len, OpmsgConfig *out) {
    if (!opmsg_parse_config_json(json, len, out)) return false;
    if (out->token[0] == '\0') {
        memset(out, 0, sizeof(*out));
        return false;
    }
    return true;
}

bool opmsg_parse_device_token_json(const char *json, size_t len, char *out_token, size_t out_cap) {
    if (!out_token || out_cap < 2) return false;
    out_token[0] = '\0';
    if (!json || len == 0) return false;

    JsonCur c = { json, len, 0, 0 };
    if (!j_expect(&c, '{')) return false;
    if (!j_expect(&c, '}')) {
        for (;;) {
            char key[32] = {0};
            if (!j_read_string(&c, key, sizeof(key))) {
                memset(out_token, 0, out_cap);
                return false;
            }
            if (!j_expect(&c, ':')) {
                memset(out_token, 0, out_cap);
                return false;
            }
            if (strcmp(key, "token") == 0) {
                char vch = 0;
                if (!j_peek(&c, &vch) || vch != '"') {
                    memset(out_token, 0, out_cap);
                    return false;
                }
                bool truncated = false;
                if (!j_read_string_ex(&c, out_token, out_cap, &truncated) || truncated) {
                    memset(out_token, 0, out_cap);
                    return false;
                }
            } else {
                if (!j_skip_value(&c)) {
                    memset(out_token, 0, out_cap);
                    return false;
                }
            }
            if (j_expect(&c, '}')) break;
            if (!j_expect(&c, ',')) {
                memset(out_token, 0, out_cap);
                return false;
            }
        }
    }

    if (out_token[0] == '\0') {
        return false;
    }
    return true;
}

size_t opmsg_default_quick_replies(char out[][OPMSG_QUICK_REPLY_MAX], size_t max_items) {
    static const char *const defaults[OPMSG_DEFAULT_QR_N] = {
        "In a match",
        "One sec!",
        "On my way!",
        "Join my lobby",
        "Can't right now",
        "GG!"
    };
    size_t n = max_items < OPMSG_DEFAULT_QR_N ? max_items : OPMSG_DEFAULT_QR_N;
    for (size_t i = 0; i < n; i++) {
        opmsg_utf8_copy(out[i], OPMSG_QUICK_REPLY_MAX, defaults[i], strlen(defaults[i]));
    }
    return n;
}

size_t opmsg_parse_quick_replies(
    const char *text, size_t len,
    char out[][OPMSG_QUICK_REPLY_MAX], size_t max_items
) {
    if (!text || !out || max_items == 0) return 0;
    size_t count = 0;
    size_t pos = 0;
    while (pos < len && count < max_items) {
        size_t eol = pos;
        while (eol < len && text[eol] != '\n') eol++;
        size_t s = pos;
        size_t e = eol;
        while (s < e && (text[s] == ' ' || text[s] == '\t' || text[s] == '\r')) s++;
        while (e > s && (text[e - 1] == ' ' || text[e - 1] == '\t' || text[e - 1] == '\r')) e--;
        if (e > s && text[s] != '#') {
            opmsg_utf8_copy(out[count], OPMSG_QUICK_REPLY_MAX, text + s, e - s);
            if (out[count][0] != '\0') count++;
        }
        pos = (eol < len) ? eol + 1 : len;
    }
    return count;
}

/* ---- Endpoint JSON parsers ------------------------------------------------------------- */

static bool parse_one_conversation(JsonCur *c, OpmsgConversation *out) {
    memset(out, 0, sizeof(*out));
    if (!j_expect(c, '{')) return false;
    if (j_expect(c, '}')) return true;

    for (;;) {
        char key[32] = {0};
        if (!j_read_string(c, key, sizeof(key))) return false;
        if (!j_expect(c, ':')) return false;

        if (strcmp(key, "peer_id") == 0 || strcmp(key, "peer") == 0 || strcmp(key, "account_id") == 0) {
            if (!j_read_string_or_scalar(c, out->peer_id, sizeof(out->peer_id))) return false;
        } else if (strcmp(key, "username") == 0 || strcmp(key, "display_name") == 0) {
            if (!j_read_string_or_scalar(c, out->username, sizeof(out->username))) return false;
        } else if (strcmp(key, "nsa_id") == 0) {
            if (!j_read_u64_flex(c, &out->nsa_id)) return false;
        } else if (strcmp(key, "preview") == 0 || strcmp(key, "last_message") == 0) {
            if (!j_read_string_or_scalar(c, out->preview, sizeof(out->preview))) return false;
        } else if (strcmp(key, "last_sent_at") == 0 || strcmp(key, "sent_at") == 0) {
            if (!j_read_string_or_scalar(c, out->last_sent_at, sizeof(out->last_sent_at))) return false;
        } else if (strcmp(key, "unread") == 0 || strcmp(key, "unread_count") == 0) {
            uint64_t v = 0;
            if (!j_read_u64_flex(c, &v)) return false;
            out->unread = v > 0 ? 1U : 0U;
        } else if (strcmp(key, "newest") == 0) {
            char ch = 0;
            if (!j_peek(c, &ch)) return false;
            if (ch == '{') {
                c->pos++;
                if (!j_expect(c, '}')) {
                    for (;;) {
                        char nk[32] = {0};
                        if (!j_read_string(c, nk, sizeof(nk))) return false;
                        if (!j_expect(c, ':')) return false;
                        if (strcmp(nk, "body") == 0) {
                            if (!j_read_string_or_scalar(c, out->preview, sizeof(out->preview))) return false;
                        } else if (strcmp(nk, "sent_at") == 0 || strcmp(nk, "sent_at_unix") == 0) {
                            if (!j_read_string_or_scalar(c, out->last_sent_at, sizeof(out->last_sent_at))) return false;
                        } else {
                            if (!j_skip_value(c)) return false;
                        }
                        if (j_expect(c, '}')) break;
                        if (!j_expect(c, ',')) return false;
                    }
                }
            } else {
                if (!j_skip_value(c)) return false;
            }
        } else {
            if (!j_skip_value(c)) return false;
        }

        if (j_expect(c, '}')) break;
        if (!j_expect(c, ',')) return false;
    }

    if (out->username[0] == '\0' && out->peer_id[0] != '\0') {
        opmsg_utf8_copy(out->username, sizeof(out->username), out->peer_id, strlen(out->peer_id));
    }
    return true;
}

static bool parse_conversations_array(JsonCur *c, OpmsgConversation *out, size_t max_out, size_t *out_count) {
    if (!j_expect(c, '[')) return false;
    if (j_expect(c, ']')) return true;
    for (;;) {
        OpmsgConversation item;
        if (!parse_one_conversation(c, &item)) return false;
        if (item.peer_id[0] != '\0' && *out_count < max_out) {
            out[(*out_count)++] = item;
        }
        if (j_expect(c, ']')) return true;
        if (!j_expect(c, ',')) return false;
    }
}

bool opmsg_parse_conversations_json(
    const char *json, size_t len,
    OpmsgConversation *out, size_t max_out, size_t *out_count
) {
    if (!json || !out_count || (max_out > 0 && !out)) return false;
    *out_count = 0;

    JsonCur c = { json, len, 0, 0 };
    char ch = 0;
    if (!j_peek(&c, &ch)) return false;
    if (ch == '[') {
        return parse_conversations_array(&c, out, max_out, out_count);
    }
    if (ch == '{') {
        c.pos++;
        if (j_expect(&c, '}')) return true;
        for (;;) {
            char key[32] = {0};
            if (!j_read_string(&c, key, sizeof(key))) return false;
            if (!j_expect(&c, ':')) return false;
            if (strcmp(key, "conversations") == 0) {
                char vch = 0;
                if (!j_peek(&c, &vch)) return false;
                if (vch == 'n') {
                    if (!j_skip_value(&c)) return false;
                } else if (!parse_conversations_array(&c, out, max_out, out_count)) {
                    return false;
                }
            } else {
                if (!j_skip_value(&c)) return false;
            }
            if (j_expect(&c, '}')) return true;
            if (!j_expect(&c, ',')) return false;
        }
    }
    return false;
}

static bool parse_one_message(JsonCur *c, OpmsgMessage *out) {
    memset(out, 0, sizeof(*out));
    if (!j_expect(c, '{')) return false;
    if (j_expect(c, '}')) return true;

    for (;;) {
        char key[32] = {0};
        if (!j_read_string(c, key, sizeof(key))) return false;
        if (!j_expect(c, ':')) return false;

        if (strcmp(key, "id") == 0 || strcmp(key, "message_id") == 0) {
            if (!j_read_string_or_scalar(c, out->id, sizeof(out->id))) return false;
        } else if (strcmp(key, "body") == 0 || strcmp(key, "text") == 0) {
            if (!j_read_string_or_scalar(c, out->body, sizeof(out->body))) return false;
        } else if (strcmp(key, "sent_at") == 0 || strcmp(key, "sent_at_unix") == 0) {
            if (!j_read_string_or_scalar(c, out->sent_at, sizeof(out->sent_at))) return false;
        } else if (strcmp(key, "mine") == 0 || strcmp(key, "is_mine") == 0) {
            uint64_t v = 0;
            if (!j_read_u64_flex(c, &v)) return false;
            out->mine = v > 0 ? 1U : 0U;
        } else {
            if (!j_skip_value(c)) return false;
        }

        if (j_expect(c, '}')) break;
        if (!j_expect(c, ',')) return false;
    }
    return true;
}

static bool parse_messages_array(JsonCur *c, OpmsgMessage *out, size_t max_out, size_t *out_count) {
    if (!j_expect(c, '[')) return false;
    if (j_expect(c, ']')) return true;
    for (;;) {
        OpmsgMessage item;
        if (!parse_one_message(c, &item)) return false;
        if (max_out > 0) {
            if (*out_count < max_out) {
                out[(*out_count)++] = item;
            } else {
                /* Keep the newest max_out messages in chronological order. */
                memmove(out, out + 1, (max_out - 1) * sizeof(OpmsgMessage));
                out[max_out - 1] = item;
            }
        }
        if (j_expect(c, ']')) return true;
        if (!j_expect(c, ',')) return false;
    }
}

bool opmsg_parse_messages_json(
    const char *json, size_t len,
    OpmsgMessage *out, size_t max_out, size_t *out_count
) {
    if (!json || !out_count || (max_out > 0 && !out)) return false;
    *out_count = 0;

    JsonCur c = { json, len, 0, 0 };
    char ch = 0;
    if (!j_peek(&c, &ch)) return false;
    if (ch == '[') {
        return parse_messages_array(&c, out, max_out, out_count);
    }
    if (ch == '{') {
        c.pos++;
        if (j_expect(&c, '}')) return true;
        for (;;) {
            char key[32] = {0};
            if (!j_read_string(&c, key, sizeof(key))) return false;
            if (!j_expect(&c, ':')) return false;
            if (strcmp(key, "messages") == 0) {
                char vch = 0;
                if (!j_peek(&c, &vch)) return false;
                if (vch == 'n') {
                    if (!j_skip_value(&c)) return false;
                } else if (!parse_messages_array(&c, out, max_out, out_count)) {
                    return false;
                }
            } else {
                if (!j_skip_value(&c)) return false;
            }
            if (j_expect(&c, '}')) return true;
            if (!j_expect(&c, ',')) return false;
        }
    }
    return false;
}

static bool parse_one_event(JsonCur *c, OpmsgEvent *out) {
    memset(out, 0, sizeof(*out));
    if (!j_expect(c, '{')) return false;
    if (j_expect(c, '}')) return true;

    for (;;) {
        char key[32] = {0};
        if (!j_read_string(c, key, sizeof(key))) return false;
        if (!j_expect(c, ':')) return false;

        if (strcmp(key, "message_id") == 0 || strcmp(key, "id") == 0) {
            if (!j_read_string_or_scalar(c, out->message_id, sizeof(out->message_id))) return false;
        } else if (strcmp(key, "from_peer_id") == 0 || strcmp(key, "from_account") == 0 || strcmp(key, "peer_id") == 0) {
            if (!j_read_string_or_scalar(c, out->from_peer_id, sizeof(out->from_peer_id))) return false;
        } else if (strcmp(key, "from_username") == 0 || strcmp(key, "username") == 0) {
            if (!j_read_string_or_scalar(c, out->from_username, sizeof(out->from_username))) return false;
        } else if (strcmp(key, "from_nsa_id") == 0 || strcmp(key, "nsa_id") == 0) {
            if (!j_read_u64_flex(c, &out->from_nsa_id)) return false;
        } else if (strcmp(key, "preview") == 0 || strcmp(key, "last_message") == 0) {
            if (!j_read_string_or_scalar(c, out->preview, sizeof(out->preview))) return false;
        } else if (strcmp(key, "sent_at") == 0 || strcmp(key, "sent_at_unix") == 0) {
            if (!j_read_string_or_scalar(c, out->sent_at, sizeof(out->sent_at))) return false;
        } else {
            if (!j_skip_value(c)) return false;
        }

        if (j_expect(c, '}')) break;
        if (!j_expect(c, ',')) return false;
    }
    return true;
}

static bool parse_events_array(JsonCur *c, OpmsgEvent *out, size_t max_out, size_t *out_count) {
    if (!j_expect(c, '[')) return false;
    if (j_expect(c, ']')) return true;
    for (;;) {
        OpmsgEvent ev;
        if (!parse_one_event(c, &ev)) return false;
        if (*out_count < max_out) {
            out[(*out_count)++] = ev;
        }
        if (j_expect(c, ']')) return true;
        if (!j_expect(c, ',')) return false;
    }
}

/* Quoted grant:sequence:notify. Parse the exact wire slice to reject
 * truncation, embedded NULs, escapes and overlong counters. */
static OpmsgCommunitySignal community_signal(const char *s, size_t n) {
    OpmsgCommunitySignal v = {0};
    if (n != 53 || s[0] != '"' || s[33] != ':' || s[50] != ':' ||
        (s[51] != '0' && s[51] != '1') || s[52] != '"') return v;
    for (size_t i = 1; i < 50; i++) {
        if (i == 33) continue;
        int digit = hex_val(s[i]);
        if (digit < 0 || (s[i] >= 'A' && s[i] <= 'F'))
            return (OpmsgCommunitySignal){0};
        if (i > 33) v.sequence = (v.sequence << 4) | (unsigned)digit;
    }
    memcpy(v.grant, s + 1, 32);
    v.notify = s[51] == '1';
    return v;
}

bool opmsg_community_advance(OpmsgCommunitySignal *cursor, const OpmsgCommunitySignal *next) {
    if (!next || !next->grant[0]) {
        *cursor = (OpmsgCommunitySignal){0};
        return false;
    }
    bool same = strcmp(cursor->grant, next->grant) == 0;
    if (same && next->sequence <= cursor->sequence) return false;
    *cursor = *next;
    return same && next->notify;
}

/* Parse only after the active-player checks. Never copy a preview to the
 * event cache, the cursor or the IPC response. */
bool opmsg_home_preview(const char *json, size_t len, OpmsgEvent *out) {
    if (!json || !out) return false;
    JsonCur c = { json, len, 0, 0 };
    if (!j_expect(&c, '{')) return false;
    bool found = false;
    do {
        char key[32] = {0};
        if (!j_read_string(&c, key, sizeof(key)) || !j_expect(&c, ':')) return false;
        if (!strcmp(key, "community_preview")) {
            if (found || !parse_one_event(&c, out)) return false;
            found = true;
        } else if (!j_skip_value(&c)) return false;
    } while (j_expect(&c, ','));
    if (!j_expect(&c, '}')) return false;
    j_skip_ws(&c);
    return c.pos == c.len && found && out->from_username[0] && out->preview[0];
}

bool opmsg_parse_events_json(
    const char *json, size_t len,
    OpmsgEvent *out, size_t max_out, size_t *out_count,
    char *out_latest_id, size_t latest_id_cap,
    int32_t *out_unread_count, OpmsgCommunitySignal *community
) {
    if (!json || !out_count || (max_out > 0 && !out)) return false;
    bool seen_community = false;
    if (community) *community = (OpmsgCommunitySignal){0};
    *out_count = 0;
    if (out_latest_id && latest_id_cap > 0) out_latest_id[0] = '\0';
    if (out_unread_count) *out_unread_count = -1;

    JsonCur c = { json, len, 0, 0 };
    char ch = 0;
    if (!j_peek(&c, &ch)) return false;
    if (ch == '[') {
        return parse_events_array(&c, out, max_out, out_count);
    }
    if (ch == '{') {
        c.pos++;
        if (j_expect(&c, '}')) return true;
        for (;;) {
            char key[32] = {0};
            j_skip_ws(&c);
            size_t key_start = c.pos;
            if (!j_read_string(&c, key, sizeof(key))) return false;
            bool exact_key = c.pos - key_start == sizeof("community_dm") + 1;
            if (!j_expect(&c, ':')) return false;
            if (strcmp(key, "events") == 0) {
                char vch = 0;
                if (!j_peek(&c, &vch)) return false;
                if (vch == 'n') {
                    if (!j_skip_value(&c)) return false;
                } else if (!parse_events_array(&c, out, max_out, out_count)) {
                    return false;
                }
            } else if (community && strcmp(key, "community_dm") == 0) {
                j_skip_ws(&c);
                size_t start = c.pos;
                if (!j_skip_value(&c)) return false;
                *community = seen_community || !exact_key ? (OpmsgCommunitySignal){0}
                    : community_signal(json + start, c.pos - start);
                seen_community = true;
            } else if (strcmp(key, "latest_id") == 0) {
                if (!j_read_string_or_scalar(&c, out_latest_id, latest_id_cap)) return false;
            } else if (strcmp(key, "unread_count") == 0) {
                uint64_t v = 0;
                if (!j_read_u64_flex(&c, &v)) return false;
                if (out_unread_count) {
                    *out_unread_count = (v > (uint64_t)INT32_MAX) ? INT32_MAX : (int32_t)v;
                }
            } else {
                if (!j_skip_value(&c)) return false;
            }
            if (j_expect(&c, '}')) {
                j_skip_ws(&c);
                return c.pos == c.len;
            }
            if (!j_expect(&c, ',')) return false;
        }
    }
    return false;
}

/* ---- JSON builder & ovln payload ------------------------------------------------------- */

size_t opmsg_build_send_body_json(const char *body, char *out, size_t out_cap) {
    if (!body || !out || out_cap < 12) return 0;
    const char *prefix = "{\"body\":\"";
    size_t pos = strlen(prefix);
    memcpy(out, prefix, pos);

    static const char hex[] = "0123456789abcdef";
    for (const unsigned char *p = (const unsigned char *)body; *p; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            if (pos + 2 >= out_cap - 2) { out[0] = '\0'; return 0; }
            out[pos++] = '\\';
            out[pos++] = (char)c;
        } else if (c == '\n') {
            if (pos + 2 >= out_cap - 2) { out[0] = '\0'; return 0; }
            out[pos++] = '\\';
            out[pos++] = 'n';
        } else if (c == '\r') {
            if (pos + 2 >= out_cap - 2) { out[0] = '\0'; return 0; }
            out[pos++] = '\\';
            out[pos++] = 'r';
        } else if (c == '\t') {
            if (pos + 2 >= out_cap - 2) { out[0] = '\0'; return 0; }
            out[pos++] = '\\';
            out[pos++] = 't';
        } else if (c < 0x20U) {
            if (pos + 6 >= out_cap - 2) { out[0] = '\0'; return 0; }
            out[pos++] = '\\';
            out[pos++] = 'u';
            out[pos++] = '0';
            out[pos++] = '0';
            out[pos++] = hex[(c >> 4) & 0x0FU];
            out[pos++] = hex[c & 0x0FU];
        } else {
            if (pos + 1 >= out_cap - 2) { out[0] = '\0'; return 0; }
            out[pos++] = (char)c;
        }
    }

    out[pos++] = '"';
    out[pos++] = '}';
    out[pos] = '\0';
    return pos;
}

static size_t sanitize_single_line_trim(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0) return 0;
    dst[0] = '\0';
    if (!src) return 0;

    char tmp[OPMSG_PREVIEW_MAX];
    size_t pos = 0;
    bool prev_space = true;
    for (const unsigned char *p = (const unsigned char *)src; *p && pos < sizeof(tmp) - 1; p++) {
        unsigned char c = *p;
        if (c == '\r' || c == '\n' || c == '\t' || c == ' ') {
            if (!prev_space) {
                tmp[pos++] = ' ';
                prev_space = true;
            }
        } else if (c >= 0x20U) {
            tmp[pos++] = (char)c;
            prev_space = false;
        }
    }
    while (pos > 0 && tmp[pos - 1] == ' ') pos--;
    tmp[pos] = '\0';
    return opmsg_utf8_copy(dst, dst_cap, tmp, pos);
}

void opmsg_build_ovln_payload(
    OpmsgOvlnPayload *out,
    const char *from_username,
    const char *preview,
    uint64_t from_nsa_id,
    uint64_t *fallback_seq
) {
    if (!out) return;
    memset(out->bytes, 0, sizeof(out->bytes));

    char clean_name[OPMSG_USERNAME_MAX];
    size_t name_len = sanitize_single_line_trim(clean_name, 25, from_username);
    if (name_len == 0) {
        strcpy(clean_name, "Friend");
        name_len = 6;
    }

    char clean_prev[OPMSG_PREVIEW_MAX];
    size_t prev_len = sanitize_single_line_trim(clean_prev, sizeof(clean_prev), preview);
    const char *sub = (prev_len > 0) ? clean_prev : "Sent a new message";
    size_t sub_len = (prev_len > 0) ? prev_len : strlen(sub);

    /* Fit line 2 inside ~26 bytes (never wraps on 268 px toast) and total <= 63 bytes. */
    size_t max_sub = OPMSG_USERNAME_MAX - 1 - name_len - 1;
    if (max_sub > 26) max_sub = 26;

    char sub_fit[OPMSG_USERNAME_MAX];
    if (sub_len > max_sub && max_sub >= 4) {
        size_t keep = opmsg_utf8_copy(sub_fit, max_sub - 2, sub, sub_len);
        while (keep > 0 && sub_fit[keep - 1] == ' ') keep--;
        memcpy(sub_fit + keep, "...", 3);
        sub_fit[keep + 3] = '\0';
    } else {
        opmsg_utf8_copy(sub_fit, max_sub + 1, sub, sub_len);
    }

    char combined[OPMSG_USERNAME_MAX];
    int n = snprintf(combined, sizeof(combined), "%s\n%s", clean_name, sub_fit);
    if (n > 0) {
        opmsg_utf8_copy((char *)out->bytes, OPMSG_USERNAME_MAX, combined, (size_t)n);
    }

    uint64_t dedup = from_nsa_id;
    if (dedup == 0) {
        if (fallback_seq) {
            if (*fallback_seq == 0) *fallback_seq = 1;
            dedup = (*fallback_seq)++;
        } else {
            dedup = 1;
        }
    }
    /* Write little-endian u64 at +0x48 (bytes 72..79). */
    for (int i = 0; i < 8; i++) {
        out->bytes[OPMSG_OVLN_NSA_ID_OFFSET + (size_t)i] = (uint8_t)((dedup >> (i * 8)) & 0xFFU);
    }
}

/* ---- Cache ----------------------------------------------------------------------------- */

void opmsg_cache_init(OpmsgCache *c) {
    if (!c) return;
    memset(c, 0, sizeof(*c));
    c->next_idemp_seq = 1;
}

void opmsg_cache_clear_data(OpmsgCache *c) {
    if (!c) return;
    uint32_t connected = c->status.connected;
    uint32_t auth = c->status.authenticated;
    uint32_t err = c->status.last_error;
    char     active_nickname[OPMSG_NICKNAME_MAX];
    memcpy(active_nickname, c->status.active_nickname, sizeof(active_nickname));
    uint32_t profile_count = c->status.profile_count;
    uint32_t pinned = c->status.pinned;
    uint64_t seq = c->next_idemp_seq;
    memset(c, 0, sizeof(*c));
    c->status.connected = connected;
    c->status.authenticated = auth;
    c->status.last_error = err;
    memcpy(c->status.active_nickname, active_nickname, sizeof(active_nickname));
    c->status.profile_count = profile_count;
    c->status.pinned = pinned;
    c->next_idemp_seq = seq ? seq : 1;
}

void opmsg_cache_recompute_unread(OpmsgCache *c) {
    if (!c) return;
    uint32_t total = 0;
    for (uint32_t i = 0; i < c->conv_count; i++) {
        if (c->convs[i].unread) total++;
    }
    c->status.unread_count = total;
}

void opmsg_cache_set_conversations(OpmsgCache *c, const OpmsgConversation *convs, size_t count) {
    if (!c) return;
    size_t n = count < OPMSG_MAX_CONVERSATIONS ? count : OPMSG_MAX_CONVERSATIONS;
    memset(c->convs, 0, sizeof(c->convs));
    if (convs && n > 0) {
        memcpy(c->convs, convs, n * sizeof(OpmsgConversation));
    }
    c->conv_count = (uint32_t)n;
    opmsg_cache_recompute_unread(c);
}

static int find_thread_slot(const OpmsgCache *c, const char *peer_id) {
    for (int i = 0; i < OPMSG_MAX_CONVERSATIONS; i++) {
        if (c->threads[i].valid && strcmp(c->threads[i].peer_id, peer_id) == 0) {
            return i;
        }
    }
    return -1;
}

static int alloc_thread_slot(OpmsgCache *c, const char *peer_id) {
    int slot = find_thread_slot(c, peer_id);
    if (slot >= 0) return slot;
    for (int i = 0; i < OPMSG_MAX_CONVERSATIONS; i++) {
        if (!c->threads[i].valid) return i;
    }
    /* Evict a slot whose peer is no longer in convs, else slot 0. */
    for (int i = 0; i < OPMSG_MAX_CONVERSATIONS; i++) {
        bool in_convs = false;
        for (uint32_t j = 0; j < c->conv_count; j++) {
            if (strcmp(c->convs[j].peer_id, c->threads[i].peer_id) == 0) {
                in_convs = true;
                break;
            }
        }
        if (!in_convs) return i;
    }
    return 0;
}

void opmsg_cache_set_messages(OpmsgCache *c, const char *peer_id, const OpmsgMessage *msgs, size_t count) {
    if (!c || !peer_id || peer_id[0] == '\0') return;
    int slot = alloc_thread_slot(c, peer_id);
    OpmsgThread *t = &c->threads[slot];
    memset(t, 0, sizeof(*t));
    opmsg_utf8_copy(t->peer_id, sizeof(t->peer_id), peer_id, strlen(peer_id));
    size_t start = count > OPMSG_MAX_MESSAGES ? count - OPMSG_MAX_MESSAGES : 0;
    size_t n = count - start;
    if (msgs && n > 0) {
        memcpy(t->msgs, msgs + start, n * sizeof(OpmsgMessage));
    }
    t->count = (uint32_t)n;
    t->valid = true;
}

uint32_t opmsg_cache_get_messages(OpmsgCache *c, const char *peer_id, OpmsgMessage *out, uint32_t max_out, bool *out_found) {
    if (out_found) *out_found = false;
    if (!c || !peer_id || peer_id[0] == '\0') return 0;
    int slot = find_thread_slot(c, peer_id);
    if (slot < 0) return 0;
    if (out_found) *out_found = true;
    const OpmsgThread *t = &c->threads[slot];
    uint32_t n = t->count < max_out ? t->count : max_out;
    if (out && n > 0) {
        memcpy(out, t->msgs, (size_t)n * sizeof(OpmsgMessage));
    }
    return n;
}

void opmsg_cache_append_message(OpmsgCache *c, const char *peer_id, const OpmsgMessage *msg) {
    if (!c || !peer_id || peer_id[0] == '\0' || !msg) return;
    int slot = alloc_thread_slot(c, peer_id);
    OpmsgThread *t = &c->threads[slot];
    if (!t->valid || strcmp(t->peer_id, peer_id) != 0) {
        memset(t, 0, sizeof(*t));
        opmsg_utf8_copy(t->peer_id, sizeof(t->peer_id), peer_id, strlen(peer_id));
        t->valid = true;
    }
    if (t->count < OPMSG_MAX_MESSAGES) {
        t->msgs[t->count++] = *msg;
    } else {
        memmove(t->msgs, t->msgs + 1, (OPMSG_MAX_MESSAGES - 1) * sizeof(OpmsgMessage));
        t->msgs[OPMSG_MAX_MESSAGES - 1] = *msg;
    }
}

void opmsg_cache_mark_read(OpmsgCache *c, const char *peer_id) {
    if (!c || !peer_id || peer_id[0] == '\0') return;
    for (uint32_t i = 0; i < c->conv_count; i++) {
        if (strcmp(c->convs[i].peer_id, peer_id) == 0) {
            c->convs[i].unread = 0;
            break;
        }
    }
    opmsg_cache_recompute_unread(c);
}

bool opmsg_cache_is_seen(const OpmsgCache *c, const char *message_id) {
    if (!c || !message_id || message_id[0] == '\0') return false;
    for (size_t i = 0; i < 16; i++) {
        if (c->seen_ids[i][0] != '\0' && strcmp(c->seen_ids[i], message_id) == 0) {
            return true;
        }
    }
    return false;
}

void opmsg_cache_mark_seen(OpmsgCache *c, const char *message_id) {
    if (!c || !message_id || message_id[0] == '\0') return;
    if (opmsg_cache_is_seen(c, message_id)) return;
    opmsg_utf8_copy(c->seen_ids[c->seen_pos], OPMSG_ID_MAX, message_id, strlen(message_id));
    c->seen_pos = (c->seen_pos + 1U) % 16U;
}

bool opmsg_cache_apply_event(OpmsgCache *c, const OpmsgEvent *ev) {
    if (!c || !ev) return false;
    bool already_seen = false;
    if (ev->message_id[0] != '\0') {
        already_seen = opmsg_cache_is_seen(c, ev->message_id);
        opmsg_cache_mark_seen(c, ev->message_id);
        opmsg_utf8_copy(c->status.latest_id, sizeof(c->status.latest_id), ev->message_id, strlen(ev->message_id));
    }
    return c->seeded && !already_seen;
}

uint32_t opmsg_cache_enqueue_send(OpmsgCache *c, const char *peer_id, const char *body) {
    if (!c || !peer_id || !body || peer_id[0] == '\0' || body[0] == '\0') {
        return OPMSG_ERR_INVALID_ARG;
    }
    if (!c->status.authenticated) {
        return OPMSG_ERR_NOT_AUTHENTICATED;
    }
    if (!c->status.connected) {
        return OPMSG_ERR_OFFLINE;
    }
    if (c->send_count >= OPMSG_SEND_QUEUE_MAX) {
        return OPMSG_ERR_QUEUE_FULL;
    }
    uint32_t idx = (c->send_head + c->send_count) % OPMSG_SEND_QUEUE_MAX;
    OpmsgPendingSend *slot = &c->send_queue[idx];
    memset(slot, 0, sizeof(*slot));
    opmsg_utf8_copy(slot->peer_id, sizeof(slot->peer_id), peer_id, strlen(peer_id));
    opmsg_utf8_copy(slot->body, sizeof(slot->body), body, strlen(body));
    slot->idempotency_seq = c->next_idemp_seq++;
    c->send_count++;
    return OPMSG_OK;
}

bool opmsg_cache_dequeue_send(OpmsgCache *c, OpmsgPendingSend *out) {
    if (!c || c->send_count == 0) return false;
    if (out) {
        *out = c->send_queue[c->send_head];
    }
    memset(&c->send_queue[c->send_head], 0, sizeof(c->send_queue[c->send_head]));
    c->send_head = (c->send_head + 1U) % OPMSG_SEND_QUEUE_MAX;
    c->send_count--;
    return true;
}
