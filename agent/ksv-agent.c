// ksv-agent: root 侧 ssh-agent 网关（纯 C，不碰私钥）
//
// 职责：
//   · 监听 TCP 7022，跑 ssh-agent 协议
//   · 可选：额外监听一个 unix socket，路径由启动参数传入，给本机 openssh 直接当
//     SSH_AUTH_SOCK 用（export SSH_AUTH_SOCK=/data/local/tmp/ksv-agent.sock）
//   · REQUEST_IDENTITIES -> 读 app 的 shared_prefs（只有公钥）
//   · SIGN_REQUEST       -> am start 拉起 app 的 SignActivity，把待签数据放 Intent extras，
//                           签名结果由 app 通过本进程开的临时 socket 回传
//
// 私钥始终在 app 的 Keystore 里，本进程只转发协议。
//
// 守护化（日志文件、单实例检查）都在本程序里；签名调用另用模块目录中的
// 固定锁文件跨 worker 串行，锁文件保持存在以保证 flock inode 稳定。
//
// 编译：NDK clang -O2 -o ksv-agent ksv-agent.c
// 运行：
//   su -c '/data/local/tmp/ksv-agent -s /data/local/tmp/ksv-agent.sock -l /data/local/tmp/ksv-agent.log'
//
// 模块卸载后本来就得重启，所以不需要 uninstall.sh，也不做存活监视。

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <sys/wait.h>
#include <limits.h>
#include <unistd.h>

#define LISTEN_PORT      7022
#define DISCOVERY_PORT   7023
#define DISCOVER_PROBE   "KSV_DISCOVER"
#define PREFS_PATH       "/data/user/0/com.dsh.keystore/shared_prefs/keys.xml"
#ifndef AM_PATH
#define AM_PATH          "/system/bin/am"
#endif
#define SIGN_COMPONENT   "com.dsh.keystore/.SignActivity"
#define SIGN_TIMEOUT_MS  120000
#define KSV_AGENT_VERSION "ksv-agent/0.3"

// ---- KSV 帧协议 v1（规范见仓库根 PROTOCOL.md）
// 连接首 4 字节 "KSV"+版本，之后每帧 = 16 字节头 + TLV 载荷。
#define KSV_MAGIC0       0x4B   // 'K'
#define KSV_MAGIC1       0x53   // 'S'
#define KSV_MAGIC2       0x56   // 'V'
#define KSV_VERSION      0x01
#define KSV_HDR_LEN      16
#define KSV_MAX_PAYLOAD  (1u << 20)
#define KSV_MAX_DATA     (32u * 1024)    // 走 am 命令行，bionic 的 ARG_MAX 只有 128KiB
#define KSV_MAX_SIG      (16u * 1024)
#define KSV_MAX_CERT     (16u * 1024)
#define KSV_MAX_TLV      64

#define KSV_OP_HELLO     0x01
#define KSV_OP_SIGN      0x02
#define KSV_OP_CERT      0x03
#define KSV_OP_PING      0x04
#define KSV_OP_LIST_APK  0x05
#define KSV_OP_BYE       0x10
#define KSV_OP_SIGN_OK   0x80
#define KSV_OP_CERT_OK   0x81
#define KSV_OP_PING_OK   0x82
#define KSV_OP_HELLO_OK  0x83
#define KSV_OP_LIST_APK_OK 0x85
#define KSV_OP_ERR       0xFF

#define KSV_OK           0x00
#define KSV_EBADREQ      0x01
#define KSV_EOPNOTSUPP   0x02
#define KSV_ENOKEY       0x03
#define KSV_EALG         0x04
#define KSV_EDENIED      0x05
#define KSV_ETIMEOUT     0x06
#define KSV_EINTERNAL    0x07
#define KSV_ETOOBIG      0x08
#define KSV_EPEER        0x09
#define KSV_EVERSION     0x0A
#define KSV_EVERIFY      0x0B

#define KSV_TAG_ALG        0x01
#define KSV_TAG_KEY        0x02
#define KSV_TAG_DATA       0x03
#define KSV_TAG_SIG        0x04
#define KSV_TAG_SCOPE      0x05
#define KSV_TAG_PEER       0x06
#define KSV_TAG_HOSTKEY    0x07
#define KSV_TAG_SESSION_ID 0x08
#define KSV_TAG_BIND_SIG   0x09
#define KSV_TAG_TARGET     0x0A
#define KSV_TAG_CERT       0x0B
#define KSV_TAG_MSG        0x0C
#define KSV_TAG_CLIENT     0x0D
#define KSV_TAG_REASON     0x0E
#define KSV_TAG_PUBBLOB    0x10
#define KSV_TAG_APK_ENTRY  0x11
#define KSV_TAG_LABEL      0x12

#define KSV_SCOPE_SSH    0x01
#define KSV_SCOPE_APK    0x02

// 实际监听的 TCP 端口：7022 被占用时退避到内核分配的随机端口，
// UDP 发现会把这个值回报给 PC，所以端口变了也不影响连接。
static int g_listen_port = LISTEN_PORT;

#define SSH_AGENT_FAILURE             5
#define SSH_AGENT_SUCCESS             6
#define SSH_AGENTC_EXTENSION          27
#define SSH_AGENT_EXTENSION_FAILURE   28
#define SSH_AGENT_EXTENSION_RESPONSE  29
#define SSH2_AGENTC_REQUEST_IDENTITIES 11
#define SSH2_AGENT_IDENTITIES_ANSWER  12
#define SSH2_AGENTC_SIGN_REQUEST      13
#define SSH2_AGENT_SIGN_RESPONSE      14

static void klog(const char *fmt, ...);

// ---------------------------------------------------------------- 动态缓冲

typedef struct {
    unsigned char *p;
    size_t len;
    size_t cap;
} buf_t;

static void buf_init(buf_t *b) { b->p = NULL; b->len = 0; b->cap = 0; }

static void buf_reserve(buf_t *b, size_t need) {
    if (b->len + need <= b->cap) return;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->len + need) cap *= 2;
    b->p = realloc(b->p, cap);
    if (!b->p) { perror("realloc"); exit(1); }
    b->cap = cap;
}

static void buf_put(buf_t *b, const void *data, size_t n) {
    buf_reserve(b, n);
    memcpy(b->p + b->len, data, n);
    b->len += n;
}

static void buf_u32(buf_t *b, unsigned v) {
    unsigned char x[4] = {(v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff};
    buf_put(b, x, 4);
}

static void buf_string(buf_t *b, const void *data, size_t n) {
    buf_u32(b, (unsigned) n);
    buf_put(b, data, n);
}

// ---------------------------------------------------------------- base64

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *b64_encode(const unsigned char *in, size_t n) {
    size_t out_len = 4 * ((n + 2) / 3) + 1;
    char *out = malloc(out_len);
    if (!out) return NULL;
    size_t i, o = 0;
    for (i = 0; i + 2 < n; i += 3) {
        unsigned v = (in[i] << 16) | (in[i + 1] << 8) | in[i + 2];
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = B64[(v >> 6) & 63];
        out[o++] = B64[v & 63];
    }
    if (i < n) {
        unsigned v = in[i] << 16;
        int rem = (int) (n - i);
        if (rem == 2) v |= in[i + 1] << 8;
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = (rem == 2) ? B64[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
    return out;
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static unsigned char *b64_decode(const char *in, size_t *out_len) {
    size_t n = strlen(in), o = 0;
    unsigned char *out = malloc(n / 4 * 3 + 4);
    if (!out) return NULL;
    unsigned v = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        if (in[i] == '=') break;
        int d = b64_val(in[i]);
        if (d < 0) continue;
        v = (v << 6) | (unsigned) d;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (unsigned char) ((v >> bits) & 0xff);
        }
    }
    *out_len = o;
    return out;
}

// ---------------------------------------------------------------- 读文件

static char *read_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return NULL; }
    char *buf = malloc((size_t) n + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t) n, f);
    buf[got] = 0;
    fclose(f);
    return buf;
}

// ---------------------------------------------------------------- 公钥来源
// app 的 shared_prefs（vault_storage_version=2，entry_<id> JSON 对象）
//
// 私钥密文（iv/ct）就在同一个 JSON 里，但它由 TEE 里的 KEK 加密，
// 本进程既解不开也用不上；这里只取公钥。

typedef struct {
    char *comment;
    char *pub;      // base64 公钥 blob
} ksv_key_t;

/*
 * 公开条目目录（keys.xml 的只读视图）。SSH identities 和 APK 证书列表
 * 都只从这里读取公开字段；私钥密文与 KEK 不进入这一层，也不经过 TEE/App。
 */
typedef struct {
    char *id;
    char *type;
    char *label;
    char *alg;
    char *pub;      // SSH：base64 公钥 blob
    char *cert;     // APK：证书链，每行一张的 base64 DER
} ksv_entry_t;

/* Minimal parsers for SharedPreferences XML and JSON; no field-order searches. */
static int text_utf8(char *out, size_t *n, unsigned cp) {
    if (!cp || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return -1;
    if (cp < 0x80) out[(*n)++] = (char) cp;
    else if (cp < 0x800) {
        out[(*n)++] = (char) (0xc0 | (cp >> 6));
        out[(*n)++] = (char) (0x80 | (cp & 63));
    } else {
        if (cp >= 0x10000) {
            out[(*n)++] = (char) (0xf0 | (cp >> 18));
            out[(*n)++] = (char) (0x80 | ((cp >> 12) & 63));
        } else out[(*n)++] = (char) (0xe0 | (cp >> 12));
        out[(*n)++] = (char) (0x80 | ((cp >> 6) & 63));
        out[(*n)++] = (char) (0x80 | (cp & 63));
    }
    return 0;
}

static char *unescape_xml(const char *s, size_t n) {
    char *out = malloc(n + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] != '&') { out[o++] = s[i]; continue; }
        const char *end = memchr(s + i, ';', n - i);
        if (!end) goto bad;
        size_t len = (size_t) (end - (s + i)) + 1;
        unsigned cp;
        if (len == 6 && !memcmp(s + i, "&quot;", 6)) cp = '"';
        else if (len == 5 && !memcmp(s + i, "&amp;", 5)) cp = '&';
        else if (len == 4 && !memcmp(s + i, "&lt;", 4)) cp = '<';
        else if (len == 4 && !memcmp(s + i, "&gt;", 4)) cp = '>';
        else if (len == 6 && !memcmp(s + i, "&apos;", 6)) cp = '\'';
        else if (len > 3 && s[i + 1] == '#') {
            size_t j = i + 2;
            unsigned base = 10;
            cp = 0;
            if (s[j] == 'x') { base = 16; j++; }
            if (s + j == end) goto bad;
            for (; s + j < end; j++) {
                unsigned d = (unsigned char) s[j];
                if (d >= '0' && d <= '9') d -= '0';
                else if (base == 16 && d >= 'a' && d <= 'f') d = d - 'a' + 10;
                else if (base == 16 && d >= 'A' && d <= 'F') d = d - 'A' + 10;
                else goto bad;
                if (cp > (0x10ffffu - d) / base) goto bad;
                cp = cp * base + d;
            }
        } else goto bad;
        if (text_utf8(out, &o, cp) != 0) goto bad;
        i += len - 1;
    }
    out[o] = 0;
    return out;
bad:
    free(out);
    return NULL;
}

static void json_ws(const char **p) {
    while (**p == ' ' || **p == '\n' || **p == '\r' || **p == '\t') (*p)++;
}

static int json_hex4(const char **p, unsigned *cp) {
    *cp = 0;
    for (int i = 0; i < 4; i++) {
        unsigned c = (unsigned char) **p, d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return -1;
        (*p)++;
        *cp = (*cp << 4) | d;
    }
    return 0;
}

static char *json_string(const char **p) {
    if (*(*p)++ != '"') return NULL;
    char *out = malloc(strlen(*p) + 1);
    if (!out) return NULL;
    size_t n = 0;
    while (**p && **p != '"') {
        unsigned c = (unsigned char) *(*p)++;
        if (c < 0x20) goto bad;
        if (c != '\\') { out[n++] = (char) c; continue; }
        c = (unsigned char) **p;
        if (!c) goto bad;
        (*p)++;
        switch (c) {
            case '"': case '\\': case '/': out[n++] = (char) c; break;
            case 'b': out[n++] = '\b'; break;
            case 'f': out[n++] = '\f'; break;
            case 'n': out[n++] = '\n'; break;
            case 'r': out[n++] = '\r'; break;
            case 't': out[n++] = '\t'; break;
            case 'u': {
                unsigned cp, low;
                if (json_hex4(p, &cp) != 0) goto bad;
                if (cp >= 0xd800 && cp <= 0xdbff) {
                    if ((*p)[0] != '\\' || (*p)[1] != 'u') goto bad;
                    *p += 2;
                    if (json_hex4(p, &low) != 0 || low < 0xdc00 || low > 0xdfff) goto bad;
                    cp = 0x10000 + ((cp - 0xd800) << 10) + low - 0xdc00;
                }
                if (text_utf8(out, &n, cp) != 0) goto bad;
                break;
            }
            default: goto bad;
        }
    }
    if (**p != '"') goto bad;
    (*p)++;
    out[n] = 0;
    return out;
bad:
    free(out);
    return NULL;
}

/* Skip unknown values structurally, including nested objects/arrays. */
static int json_skip(const char **p, unsigned depth) {
    json_ws(p);
    if (depth > 32) return -1;
    if (**p == '"') {
        char *s = json_string(p);
        if (!s) return -1;
        free(s);
    } else if (**p == '{' || **p == '[') {
        int object = **p == '{';
        char end = object ? '}' : ']';
        (*p)++; json_ws(p);
        if (**p == end) { (*p)++; return 0; }
        for (;;) {
            if (object) {
                if (**p != '"') return -1;
                char *key = json_string(p);
                if (!key) return -1;
                free(key); json_ws(p);
                if (**p != ':') return -1;
                (*p)++;
            }
            if (json_skip(p, depth + 1) != 0) return -1;
            json_ws(p);
            if (**p == end) { (*p)++; break; }
            if (**p != ',') return -1;
            (*p)++;
            json_ws(p);
        }
    } else if (!strncmp(*p, "true", 4)) *p += 4;
    else if (!strncmp(*p, "false", 5)) *p += 5;
    else if (!strncmp(*p, "null", 4)) *p += 4;
    else {
        if (**p == '-') (*p)++;
        if (**p == '0') (*p)++;
        else {
            if (**p < '1' || **p > '9') return -1;
            while (isdigit((unsigned char) **p)) (*p)++;
        }
        if (**p == '.') {
            (*p)++;
            if (!isdigit((unsigned char) **p)) return -1;
            while (isdigit((unsigned char) **p)) (*p)++;
        }
        if (**p == 'e' || **p == 'E') {
            (*p)++;
            if (**p == '+' || **p == '-') (*p)++;
            if (!isdigit((unsigned char) **p)) return -1;
            while (isdigit((unsigned char) **p)) (*p)++;
        }
    }
    return 0;
}

/* 仅供 host 单元测试使用；生产二进制保留 ksv_key_t 给 SSH 层即可 */
#ifdef KSV_AGENT_TEST
static void free_pubkeys(ksv_key_t *keys, int n) {
    for (int i = 0; i < n; i++) { free(keys[i].comment); free(keys[i].pub); }
    free(keys);
}
#endif

static void free_entries(ksv_entry_t *entries, int n) {
    if (!entries) return;
    for (int i = 0; i < n; i++) {
        free(entries[i].id); free(entries[i].type); free(entries[i].label);
        free(entries[i].alg); free(entries[i].pub); free(entries[i].cert);
    }
    free(entries);
}

static int parse_entry_json(const char **p, ksv_entry_t **entries, int *n) {
    char *id = NULL, *type = NULL, *label = NULL, *alg = NULL, *pub = NULL, *cert = NULL;
    json_ws(p);
    if (**p != '{') return -1;
    (*p)++; json_ws(p);
    if (**p != '}') for (;;) {
        if (**p != '"') goto bad;
        char *key = json_string(p);
        if (!key) goto bad;
        json_ws(p);
        if (**p != ':') { free(key); goto bad; }
        (*p)++; json_ws(p);
        char **field = !strcmp(key, "id") ? &id :
                       !strcmp(key, "type") ? &type :
                       !strcmp(key, "label") ? &label :
                       !strcmp(key, "sigAlg") ? &alg :
                       !strcmp(key, "pubBlob") ? &pub :
                       !strcmp(key, "cert") ? &cert : NULL;
        free(key);
        if (field) {
            if (**p != '"') goto bad;
            char *value = json_string(p);
            if (!value) goto bad;
            free(*field); *field = value;
        } else if (json_skip(p, 0) != 0) goto bad;
        json_ws(p);
        if (**p == '}') break;
        if (**p != ',') goto bad;
        (*p)++; json_ws(p);
    }
    (*p)++;
    ksv_entry_t *grown = realloc(*entries, ((size_t) *n + 1) * sizeof **entries);
    if (!grown) goto bad;
    *entries = grown;
    (*entries)[*n] = (ksv_entry_t) {
        .id = id, .type = type, .label = label, .alg = alg, .pub = pub, .cert = cert
    };
    (*n)++;
    return 0;
bad:
    free(id); free(type); free(label); free(alg); free(pub); free(cert);
    return -1;
}


/* Read a start tag's name attribute, respecting either quote and attribute order. */
static char *prefs_tag_attr(const char *p, const char *end, const char *attr) {
    char *name = NULL;
    while (p < end) {
        while (p < end && isspace((unsigned char) *p)) p++;
        if (p == end || *p == '/') break;
        const char *key = p;
        while (p < end && !isspace((unsigned char) *p) && *p != '=') p++;
        size_t len = (size_t) (p - key);
        while (p < end && isspace((unsigned char) *p)) p++;
        if (p == end || *p++ != '=') goto bad;
        while (p < end && isspace((unsigned char) *p)) p++;
        if (p == end || (*p != '\'' && *p != '"')) goto bad;
        char quote = *p++;
        const char *value = p;
        while (p < end && *p != quote) p++;
        if (p == end) goto bad;
        if (len == strlen(attr) && !memcmp(key, attr, len)) {
            if (name) goto bad;
            name = unescape_xml(value, (size_t) (p - value));
            if (!name) goto bad;
        }
        p++;
    }
    return name;
bad:
    free(name);
    return NULL;
}

static int parse_prefs_entries(const char *xml, ksv_entry_t **out) {
    ksv_entry_t *entries = NULL;
    int n = 0, migrated = 0;
    const char *p = xml;
    *out = NULL;
    while ((p = strchr(p, '<')) != NULL) {
        if (!strncmp(p, "<!--", 4)) {
            const char *end = strstr(p + 4, "-->");
            if (!end) goto bad;
            p = end + 3; continue;
        }
        const char *tag = ++p;
        while (*p && !isspace((unsigned char) *p) && *p != '>' && *p != '/') p++;
        size_t taglen = (size_t) (p - tag);
        const char *attrs = p;
        char quote = 0;
        for (; *p; p++) {
            if (quote) { if (*p == quote) quote = 0; }
            else if (*p == '\'' || *p == '"') quote = *p;
            else if (*p == '>') break;
        }
        if (!*p) goto bad;
        const char *end = p++;
        char *name = prefs_tag_attr(attrs, end, "name");
        if (!name) continue;
        if (!strcmp(name, "vault_storage_version")) {
            char *version = prefs_tag_attr(attrs, end, "value");
            migrated = taglen == 3 && !memcmp(tag, "int", 3) && version && !strcmp(version, "2");
            free(version);
        }
        if (taglen != 6 || memcmp(tag, "string", 6) || (end > attrs && end[-1] == '/')) {
            free(name); continue;
        }
        const char *close = strstr(p, "</string>");
        if (!close) { free(name); goto bad; }
        char *value = unescape_xml(p, (size_t) (close - p));
        if (!value) { free(name); goto bad; }
        if (!strncmp(name, "entry_", 6)) {
            const char *j = value;
            int before = n;
            int rc = parse_entry_json(&j, &entries, &n);
            json_ws(&j);
            if (rc != 0 || *j) { free(name); free(value); goto bad; }
            if (n > before && (!entries[n - 1].id || !*entries[n - 1].id)) {
                free(entries[n - 1].id);
                entries[n - 1].id = strdup(name + 6);
                if (!entries[n - 1].id) { free(name); free(value); goto bad; }
            }
        }
        free(name); free(value);
        p = close + 9;
    }
    /* Only committed v2 storage is authoritative; old data is never returned. */
    if (!migrated) { free_entries(entries, n); entries = NULL; n = 0; }
    *out = entries;
    return n;
bad:
    free_entries(entries, n);
    return -1;
}

/* SSH identities 层：只从公开目录里取 type=="ssh" 且有公钥的条目 */
static int parse_prefs_pubkeys(const char *xml, ksv_key_t **out) {
    *out = NULL;
    ksv_entry_t *entries = NULL;
    int n = parse_prefs_entries(xml, &entries);
    if (n <= 0) return n;
    ksv_key_t *keys = calloc((size_t) n, sizeof *keys);
    if (!keys) { free_entries(entries, n); return -1; }
    int k = 0;
    for (int i = 0; i < n; i++) {
        ksv_entry_t *e = &entries[i];
        if (e->type && !strcmp(e->type, "ssh") && e->pub && *e->pub) {
            keys[k].comment = e->label ? e->label : strdup("");
            if (!keys[k].comment) {
                for (int j = 0; j < k; j++) { free(keys[j].comment); free(keys[j].pub); }
                free(keys);
                free_entries(entries, n);
                return -1;
            }
            if (e->label) e->label = NULL;
            keys[k].pub = e->pub;
            e->pub = NULL;
            k++;
        }
    }
    free_entries(entries, n);
    if (k == 0) { free(keys); keys = NULL; }
    else if (k < n) {
        ksv_key_t *shrunk = realloc(keys, (size_t) k * sizeof *keys);
        if (shrunk) keys = shrunk;
    }
    *out = keys;
    return k;
}

static const char *prefs_path(void) {
#ifdef KSV_AGENT_TEST
    const char *p = getenv("KSV_TEST_PREFS");
    return (p && *p) ? p : PREFS_PATH;
#else
    return PREFS_PATH;
#endif
}

static int load_entries(ksv_entry_t **out) {
    *out = NULL;
    char *xml = read_file(prefs_path());
    if (!xml) { klog("读不到 %s", prefs_path()); return 0; }
    int n = parse_prefs_entries(xml, out);
    free(xml);
    if (n < 0) { klog("prefs 条目数据格式错误"); return 0; }
    return n;
}

static int load_pubkeys(ksv_key_t **out) {
    *out = NULL;
    char *xml = read_file(prefs_path());
    if (!xml) { klog("读不到 %s", prefs_path()); return 0; }
    int n = parse_prefs_pubkeys(xml, out);
    free(xml);
    if (n < 0) { klog("prefs 公钥数据格式错误"); return 0; }
    return n;
}

// ---------------------------------------------------------------- 协议读写

static int read_full(int fd, unsigned char *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        got += (size_t) r;
    }
    return 0;
}

static unsigned be32(const unsigned char *p) {
    return ((unsigned) p[0] << 24) | ((unsigned) p[1] << 16)
         | ((unsigned) p[2] << 8) | (unsigned) p[3];
}

static void put_be32(unsigned char *p, unsigned v) {
    p[0] = (unsigned char) ((v >> 24) & 0xff);
    p[1] = (unsigned char) ((v >> 16) & 0xff);
    p[2] = (unsigned char) ((v >> 8) & 0xff);
    p[3] = (unsigned char) (v & 0xff);
}

/** 4 字节包长头已经读出来时用这个：TCP 可能分包，body 必须读满 */
static int read_packet_hdr(int fd, const unsigned char hdr[4], buf_t *out) {
    unsigned len = be32(hdr);
    if (len == 0 || len > (1u << 20)) return -1;
    buf_init(out);
    buf_reserve(out, len);
    if (read_full(fd, out->p, len) != 0) return -1;
    out->len = len;
    return 0;
}

static int read_packet(int fd, buf_t *out) {
    unsigned char hdr[4];
    /* TCP 可能分包，必须读满 4 字节；EINTR 也要重试 */
    if (read_full(fd, hdr, 4) != 0) return -1;
    return read_packet_hdr(fd, hdr, out);
}

static int write_packet(int fd, const buf_t *b) {
    unsigned char hdr[4] = {(b->len >> 24) & 0xff, (b->len >> 16) & 0xff,
                            (b->len >> 8) & 0xff, b->len & 0xff};
    if (write(fd, hdr, 4) != 4) return -1;
    if (write(fd, b->p, b->len) != (ssize_t) b->len) return -1;
    return 0;
}

// 从 buffer 里按 SSH string 读
static int read_string(const unsigned char *p, size_t len, size_t *pos,
                       const unsigned char **out, size_t *out_len) {
    if (*pos + 4 > len) return -1;
    unsigned n = ((unsigned) p[*pos] << 24) | ((unsigned) p[*pos + 1] << 16)
               | ((unsigned) p[*pos + 2] << 8) | p[*pos + 3];
    *pos += 4;
    if (*pos + n > len) return -1;
    *out = p + *pos;
    *out_len = n;
    *pos += n;
    return 0;
}

// ---------------------------------------------------------------- 拉起 app 签名

static void klog(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

// ---------------------------------------------------------------- KSV 帧协议
// 规范见仓库根 PROTOCOL.md。连接首 4 字节是 "KSV"+版本，之后每帧是：
//   16 字节头（magic/version/opcode/status/flags/request_id/payload_len）+ TLV 载荷
// TLV: tag(1) | len(2 大端) | value(len)，未知 tag 必须跳过。

typedef struct {
    unsigned char version;
    unsigned char opcode;
    unsigned char status;
    unsigned flags;
    unsigned request_id;
} ksv_frame_t;

static int write_all(int fd, const void *data, size_t n) {
    const unsigned char *p = data;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t) w;
    }
    return 0;
}

// ---- TLV 构造

static void tlv_put(buf_t *b, unsigned char tag, const void *v, size_t n) {
    unsigned char h[3] = {tag, (unsigned char) ((n >> 8) & 0xff), (unsigned char) (n & 0xff)};
    buf_put(b, h, 3);
    if (n) buf_put(b, v, n);
}

static void tlv_put_str(buf_t *b, unsigned char tag, const char *s) {
    tlv_put(b, tag, s, strlen(s));
}

static void tlv_put_u8(buf_t *b, unsigned char tag, unsigned char v) {
    tlv_put(b, tag, &v, 1);
}

// ---- TLV 解析

typedef struct {
    const unsigned char *p;
    size_t len;
    size_t pos;
} tlv_t;

static void tlv_init(tlv_t *t, const buf_t *b) {
    t->p = b->p;
    t->len = b->len;
    t->pos = 0;
}

/** 取下一个 TLV：1 成功，0 结束，-1 格式错 */
static int tlv_next(tlv_t *t, unsigned char *tag, const unsigned char **v, size_t *n) {
    if (t->pos == t->len) return 0;
    if (t->pos + 3 > t->len) return -1;
    *tag = t->p[t->pos];
    size_t l = ((size_t) t->p[t->pos + 1] << 8) | t->p[t->pos + 2];
    t->pos += 3;
    if (t->pos + l > t->len) return -1;
    *v = t->p + t->pos;
    *n = l;
    t->pos += l;
    return 1;
}

// ---- 帧读写

/**
 * 读一帧。first4 非 NULL 表示连接首 4 字节（魔数）已经读过了。
 * 返回 0 成功，-1 传输错误/格式非法，-2 版本不支持。
 */
static int ksv_read_frame(int fd, const unsigned char *first4, ksv_frame_t *f, buf_t *pl) {
    /* Every exit leaves outputs safe for the caller's unconditional cleanup. */
    buf_init(pl);
    memset(f, 0, sizeof *f);
    unsigned char hdr[KSV_HDR_LEN];
    if (first4) {
        memcpy(hdr, first4, 4);
        if (read_full(fd, hdr + 4, KSV_HDR_LEN - 4) != 0) return -1;
    } else if (read_full(fd, hdr, KSV_HDR_LEN) != 0) {
        return -1;
    }
    if (hdr[0] != KSV_MAGIC0 || hdr[1] != KSV_MAGIC1 || hdr[2] != KSV_MAGIC2) return -1;
    f->version = hdr[3];
    if (f->version != KSV_VERSION) return -2;
    f->opcode = hdr[4];
    f->status = hdr[5];
    f->flags = ((unsigned) hdr[6] << 8) | hdr[7];
    if (f->flags != 0) return -1;
    f->request_id = be32(hdr + 8);
    unsigned len = be32(hdr + 12);
    if (len > KSV_MAX_PAYLOAD) return -1;
    if (len > 0) {
        buf_reserve(pl, len);
        if (read_full(fd, pl->p, len) != 0) return -1;
    }
    pl->len = len;
    return 0;
}

static int ksv_write_frame(int fd, unsigned char opcode, unsigned char status,
                           unsigned rid, const void *payload, size_t len) {
    unsigned char hdr[KSV_HDR_LEN] = {
            KSV_MAGIC0, KSV_MAGIC1, KSV_MAGIC2, KSV_VERSION,
            opcode, status, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    put_be32(hdr + 8, rid);
    put_be32(hdr + 12, (unsigned) len);
    if (write_all(fd, hdr, KSV_HDR_LEN) != 0) return -1;
    if (len && write_all(fd, payload, len) != 0) return -1;
    return 0;
}

/** 回一帧错误：status 给程序判断，msg 给人看（必须单行） */
static void ksv_reply_err(int fd, unsigned rid, unsigned char status, const char *msg) {
    buf_t b;
    buf_init(&b);
    if (msg && *msg) tlv_put_str(&b, KSV_TAG_MSG, msg);
    ksv_write_frame(fd, KSV_OP_ERR, status, rid, b.p, b.len);
    free(b.p);
}

/** 从任意帧里把 MSG 打出来，只用于日志 */
static void log_ksv_msg(const buf_t *pl, unsigned opcode, unsigned status) {
    tlv_t t;
    tlv_init(&t, pl);
    unsigned char tag;
    const unsigned char *v;
    size_t n;
    while (tlv_next(&t, &tag, &v, &n) == 1) {
        if (tag == KSV_TAG_MSG) {
            klog("app 回帧: opcode=%u status=%u msg=%.*s", opcode, status, (int) n, (const char *) v);
            return;
        }
    }
    klog("app 回帧: opcode=%u status=%u", opcode, status);
}

/* ---------------------------------------------------------------- App 回传通道
 *
 * 拉起 SignActivity 时把临时 unix socket 路径通过 --es sock 传进去，
 * App 签完连这个 socket 回传，并用 SO_PEERCRED 校验对端 uid == 0（agent 是 root）。
 * 恶意 App 自己 am start 时只能给出自己的 socket，uid 对不上，回传会被拒。
 */

/*
 * abstract namespace（sun_path[0] == 0）：不落文件系统，
 * 不受 /tmp 目录权限、App 的 mount namespace 影响，也没有清理问题。
 * name 不带前导 @，传 Intent 时再加。
 */
static int make_req_socket(char *name, size_t cap) {
    static unsigned seq = 0;
    snprintf(name, cap, "ksv-req-%d-%u", (int) getpid(), ++seq);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    size_t n = strlen(name);
    if (n + 1 > sizeof sa.sun_path) {
        close(fd);
        return -1;
    }
    memcpy(sa.sun_path + 1, name, n);
    socklen_t len = (socklen_t) (offsetof(struct sockaddr_un, sun_path) + 1 + n);
    if (bind(fd, (struct sockaddr *) &sa, len) < 0 || listen(fd, 1) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/** app 的 uid（从 data 目录属主取），取不到返回 (uid_t)-1 */
static uid_t app_uid(void) {
#ifdef KSV_AGENT_TEST
    return geteuid();
#else
    static uid_t cached = (uid_t) -1;
    static int tried = 0;
    if (!tried) {
        tried = 1;
        struct stat st;
        if (stat("/data/data/com.dsh.keystore", &st) == 0) cached = st.st_uid;
    }
    return cached;
#endif
}

/* Absolute CLOCK_MONOTONIC milliseconds; every phase shares one deadline. */
static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int deadline_left_ms(int64_t deadline) {
    int64_t now = monotonic_ms();
    if (now < 0 || now >= deadline) return 0;
    int64_t left = deadline - now;
    return left > INT_MAX ? INT_MAX : (int) left;
}

static int wait_fd_until(int fd, short events, int64_t deadline) {
    for (;;) {
        int left = deadline_left_ms(deadline);
        if (!left) return 0;
        struct pollfd pfd = {.fd = fd, .events = events};
        int rc = poll(&pfd, 1, left);
        if (rc > 0) return (pfd.revents & (events | POLLERR | POLLHUP | POLLNVAL)) ? 1 : -1;
        if (rc == 0) return 0;
        if (errno != EINTR) return -1;
    }
}

static int read_deadline(int fd, void *dst, size_t n, int64_t deadline) {
    unsigned char *p = dst;
    size_t off = 0;
    while (off < n) {
        int ready = wait_fd_until(fd, POLLIN, deadline);
        if (ready <= 0) return -1;
        ssize_t got = read(fd, p + off, n - off);
        if (got > 0) { off += (size_t) got; continue; }
        if (got == 0) return -1;
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        return -1;
    }
    return 0;
}

/**
 * 读取一个候选 App 回帧。任何失败均保持 pl 可安全 free，调用者丢弃该连接。
 */
static int ksv_read_app_response(int cfd, uid_t want, unsigned rid,
                                 int64_t deadline, ksv_frame_t *f, buf_t *pl) {
    buf_init(pl);
    memset(f, 0, sizeof *f);
    struct ucred cr;
    socklen_t cl = sizeof cr;
    if (want == (uid_t) -1 ||
        getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) != 0 || cl != sizeof cr ||
        cr.uid != want) return -1;

    unsigned char hdr[KSV_HDR_LEN];
    if (read_deadline(cfd, hdr, sizeof hdr, deadline) != 0) return -1;
    if (hdr[0] != KSV_MAGIC0 || hdr[1] != KSV_MAGIC1 || hdr[2] != KSV_MAGIC2 ||
        hdr[3] != KSV_VERSION || hdr[6] != 0 || hdr[7] != 0) return -1;
    unsigned len = be32(hdr + 12);
    if (len > KSV_MAX_PAYLOAD) return -1;
    f->version = hdr[3]; f->opcode = hdr[4]; f->status = hdr[5];
    f->request_id = be32(hdr + 8);
    if (len) {
        buf_reserve(pl, len);
        if (read_deadline(cfd, pl->p, len, deadline) != 0) {
            free(pl->p); buf_init(pl); memset(f, 0, sizeof *f); return -1;
        }
        pl->len = len;
    }
    if (f->request_id != rid) {
        free(pl->p); buf_init(pl); memset(f, 0, sizeof *f); return -1;
    }
    return 0;
}

static int ksv_recv_app_frame(int lfd, uid_t want, int64_t deadline, unsigned rid,
                              ksv_frame_t *f, buf_t *pl) {
    buf_init(pl);
    memset(f, 0, sizeof *f);
    for (;;) {
        int ready = wait_fd_until(lfd, POLLIN, deadline);
        if (ready <= 0) return -1;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -1;
        }
        int flags = fcntl(cfd, F_GETFL);
        if (flags >= 0) (void) fcntl(cfd, F_SETFL, flags | O_NONBLOCK);
        int rc = ksv_read_app_response(cfd, want, rid, deadline, f, pl);
        close(cfd);
        if (rc == 0) return 0;
        free(pl->p); buf_init(pl); memset(f, 0, sizeof *f);
        if (deadline_left_ms(deadline) == 0) return -1;
        /* Wrong uid/rid, truncated or malformed connections are discarded. */
    }
}

static unsigned next_reqid(void) {
    static unsigned seq = 0;
    return ((((unsigned) getpid()) & 0xffffu) << 16) ^ (++seq);
}

/**
 * 把一帧请求交给 App（am start + abstract socket 回传）并等回帧。
 * 成功返回 0，响应帧在 *f / *pl 里，调用方负责 free(pl->p)。
 */
#ifndef SIGN_LOCK_PATH
#define SIGN_LOCK_PATH "/data/adb/modules/keystore-ssh/ksv-agent.lock"
#endif
#define AM_KILL_GRACE_MS 250

/* Lock file is persistent and root-only; never unlink it (flock inode identity matters). */
static const char *sign_lock_path(void) {
#ifdef KSV_AGENT_TEST
    static char path[PATH_MAX];
    const char *root = getenv("KSV_TEST_ROOT");
    if (!root || !*root || snprintf(path, sizeof path, "%s/ksv-agent-sign.lock", root) >= (int) sizeof path) return NULL;
    return path;
#else
    return SIGN_LOCK_PATH;
#endif
}

static int open_sign_lock(void) {
    const char *path = sign_lock_path();
    if (!path) { errno = EINVAL; return -1; }
    int fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    struct stat st;
#ifdef KSV_AGENT_TEST
    uid_t lock_owner = geteuid();
#else
    uid_t lock_owner = 0;
#endif
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != lock_owner ||
        (st.st_mode & 077) != 0 || st.st_nlink != 1) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    return fd;
}

static int lock_until(int fd, int64_t deadline) {
    for (;;) {
        /* Check before acquisition, then again after it: flock may succeed just
         * after a waiter wakes past its deadline and the lock becomes free. */
        if (!deadline_left_ms(deadline)) { errno = ETIMEDOUT; return -1; }
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            if (deadline_left_ms(deadline)) return 0;
            (void) flock(fd, LOCK_UN);
            errno = ETIMEDOUT;
            return -1;
        }
        if (errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR) return -1;
        int left = deadline_left_ms(deadline);
        if (!left) { errno = ETIMEDOUT; return -1; }
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        if (pause.tv_nsec > left * 1000000L) pause.tv_nsec = left * 1000000L;
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }
}

static int wait_child_until(pid_t pid, int64_t deadline, int *status) {
    for (;;) {
        pid_t rc = waitpid(pid, status, WNOHANG);
        if (rc == pid) return 0;
        if (rc < 0 && errno != EINTR) return -1;
        int left = deadline_left_ms(deadline);
        if (!left) break;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        if (pause.tv_nsec > left * 1000000L) pause.tv_nsec = left * 1000000L;
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {}
    }
    (void) kill(pid, SIGTERM);
    int64_t grace = monotonic_ms() + AM_KILL_GRACE_MS;
    while (deadline_left_ms(grace) > 0) {
        pid_t rc = waitpid(pid, status, WNOHANG);
        if (rc == pid) return -1;
        if (rc < 0 && errno != EINTR) return -1;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
        nanosleep(&pause, NULL);
    }
    (void) kill(pid, SIGKILL);
    while (waitpid(pid, status, 0) < 0 && errno == EINTR) {}
    return -1;
}

static int ksv_call_app(unsigned char opcode, unsigned rid, const buf_t *req,
                        ksv_frame_t *f, buf_t *pl) {
    buf_init(pl);
    memset(f, 0, sizeof *f);
    int64_t start = monotonic_ms();
    if (start < 0) return -1;
    int64_t deadline = start + SIGN_TIMEOUT_MS;
    int lockfd = open_sign_lock();
    if (lockfd < 0) { klog("打开签名串行锁失败: %s", strerror(errno)); return -1; }
    int rc = -1, lfd = -1;
    char *b64 = NULL;
    pid_t pid = -1;
    int child_status = 0;
    if (lock_until(lockfd, deadline) != 0) goto done;
    if (!deadline_left_ms(deadline)) { errno = ETIMEDOUT; goto done; }

    char sock_name[128];
    lfd = make_req_socket(sock_name, sizeof sock_name);
    if (lfd < 0) { klog("建回传 socket 失败"); goto done; }
    char sock_arg[160];
    snprintf(sock_arg, sizeof sock_arg, "@%s", sock_name);
    buf_t frame; buf_init(&frame);
    unsigned char hdr[KSV_HDR_LEN] = {0};
    hdr[0] = KSV_MAGIC0; hdr[1] = KSV_MAGIC1; hdr[2] = KSV_MAGIC2;
    hdr[3] = KSV_VERSION; hdr[4] = opcode;
    put_be32(hdr + 8, rid); put_be32(hdr + 12, (unsigned) req->len);
    buf_put(&frame, hdr, KSV_HDR_LEN);
    if (req->len) buf_put(&frame, req->p, req->len);
    b64 = b64_encode(frame.p, frame.len);
    free(frame.p);
    if (!b64) goto done;
    char *argv[] = {"am", "start", "-n", SIGN_COMPONENT,
                    "--es", "ksv", b64, "--es", "sock", sock_arg, NULL};
    /* Do not launch a biometric prompt for a request already past deadline. */
    if (!deadline_left_ms(deadline)) { errno = ETIMEDOUT; goto done; }
    pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (devnull >= 0) { dup2(devnull, 1); dup2(devnull, 2); }
        execv(AM_PATH, argv);
        _exit(127);
    }
    if (pid < 0) { klog("fork 失败: %s", strerror(errno)); goto done; }
    if (wait_child_until(pid, deadline, &child_status) != 0) { pid = -1; goto done; }
    pid = -1;
    free(b64); b64 = NULL;
    rc = ksv_recv_app_frame(lfd, app_uid(), deadline, rid, f, pl);
    if (rc != 0) klog("app 无响应/超时（没拉起或指纹未通过）");
done:
    if (pid > 0) {
        (void) kill(pid, SIGTERM);
        int64_t grace = monotonic_ms() + AM_KILL_GRACE_MS;
        while (deadline_left_ms(grace) > 0) {
            pid_t wr = waitpid(pid, &child_status, WNOHANG);
            if (wr == pid) { pid = -1; break; }
            if (wr < 0 && errno != EINTR) { pid = -1; break; }
            struct timespec pause = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};
            nanosleep(&pause, NULL);
        }
        if (pid > 0) { (void) kill(pid, SIGKILL); while (waitpid(pid, &child_status, 0) < 0 && errno == EINTR) {} }
    }
    free(b64);
    if (lfd >= 0) close(lfd);
    if (rc != 0) { free(pl->p); buf_init(pl); memset(f, 0, sizeof *f); }
    (void) flock(lockfd, LOCK_UN);
    close(lockfd);
    return rc;
}

/**
 * 让 app 对 data 签名（SSH 通道）。返回 malloc 的 SSH 格式签名，失败返回 NULL。
 * key_blob / key_len 是公钥 blob 原始字节，app 用它定位条目。
 */
static unsigned char *ask_app_sign(const unsigned char *key_blob, size_t key_len,
                                   const unsigned char *data, size_t data_len,
                                   const char *peer_ip,
                                   const unsigned char *hostkey, size_t hostkey_len,
                                   const unsigned char *session_id, size_t session_id_len,
                                   const unsigned char *bind_sig, size_t bind_sig_len,
                                   size_t *sig_out_len) {
    if (data_len > KSV_MAX_DATA) {
        klog("待签数据 %zuB 超过上限", data_len);
        return NULL;
    }

    buf_t req;
    buf_init(&req);
    tlv_put_u8(&req, KSV_TAG_SCOPE, KSV_SCOPE_SSH);
    tlv_put(&req, KSV_TAG_PUBBLOB, key_blob, key_len);
    tlv_put(&req, KSV_TAG_DATA, data, data_len);
    if (hostkey && hostkey_len) tlv_put(&req, KSV_TAG_HOSTKEY, hostkey, hostkey_len);
    if (session_id && session_id_len) tlv_put(&req, KSV_TAG_SESSION_ID, session_id, session_id_len);
    if (bind_sig && bind_sig_len) tlv_put(&req, KSV_TAG_BIND_SIG, bind_sig, bind_sig_len);
    if (peer_ip) tlv_put_str(&req, KSV_TAG_PEER, peer_ip);

    ksv_frame_t rf;
    buf_t rpl;
    unsigned char *sig = NULL;
    if (ksv_call_app(KSV_OP_SIGN, next_reqid(), &req, &rf, &rpl) == 0) {
        if (rf.opcode == KSV_OP_SIGN_OK && rf.status == KSV_OK) {
            tlv_t t;
            tlv_init(&t, &rpl);
            unsigned char tag;
            const unsigned char *v;
            size_t n;
            while (tlv_next(&t, &tag, &v, &n) == 1) {
                if (tag == KSV_TAG_SIG && n > 0 && n <= KSV_MAX_SIG) {
                    sig = malloc(n);
                    if (sig) {
                        memcpy(sig, v, n);
                        *sig_out_len = n;
                    }
                    break;
                }
            }
            if (!sig) klog("app 回了 SIGN_OK 但没带签名");
        } else {
            log_ksv_msg(&rpl, rf.opcode, rf.status);
        }
        free(rpl.p);
    }
    free(req.p);
    return sig;
}

// ---------------------------------------------------------------- KSV 请求处理
//
// PC 端通过 KSV 帧协议请求 APK 签名和证书查询（规范见 PROTOCOL.md）。
// agent 只做参数校验和转发，从不接触私钥。

/* 只放行 v2/v3 会用到的签名算法，避免任意 JCA 算法名透传给 App */
static int apk_alg_allowed(const char *alg) {
    static const char *ok[] = {
            "SHA256withRSA", "SHA512withRSA",
            "SHA256withECDSA", "SHA512withECDSA",
    };
    for (size_t i = 0; i < sizeof ok / sizeof ok[0]; i++) {
        if (strcmp(alg, ok[i]) == 0) return 1;
    }
    return 0;
}

/** 从 TLV 里取指定 tag 的文本值；缺失或超长返回 0 */
static int tlv_copy_str(const buf_t *pl, unsigned char want, char *out, size_t cap) {
    tlv_t t;
    tlv_init(&t, pl);
    unsigned char tag;
    const unsigned char *v;
    size_t n;
    while (tlv_next(&t, &tag, &v, &n) == 1) {
        if (tag == want && n > 0 && n < cap) {
            memcpy(out, v, n);
            out[n] = 0;
            return 1;
        }
    }
    return 0;
}

/**
 * SIGN：PC 请求 APK 签名。这里只校验参数，真正解私钥的是 App。
 * App 的 status 原样回给 PC，让 PC 能区分"用户拒绝"和"超时"。
 */
static void ksv_do_sign(int fd, const ksv_frame_t *f, const buf_t *pl, const char *peer_ip) {
    if (f->status != KSV_OK) {
        ksv_reply_err(fd, f->request_id, KSV_EBADREQ, "请求帧 status 必须为 0");
        return;
    }

    char alg[64] = {0};
    char keyref[160] = {0};
    unsigned scope = 0;
    const unsigned char *data = NULL;
    size_t data_len = 0;

    tlv_t t;
    tlv_init(&t, pl);
    unsigned char tag;
    const unsigned char *v;
    size_t n;
    int count = 0;
    while (tlv_next(&t, &tag, &v, &n) == 1) {
        if (++count > KSV_MAX_TLV) {
            ksv_reply_err(fd, f->request_id, KSV_EBADREQ, "TLV 过多");
            return;
        }
        switch (tag) {
            case KSV_TAG_SCOPE:
                if (n >= 1) scope = v[0];
                break;
            case KSV_TAG_ALG:
                if (n > 0 && n < sizeof alg) { memcpy(alg, v, n); alg[n] = 0; }
                break;
            case KSV_TAG_KEY:
                if (n > 0 && n < sizeof keyref) { memcpy(keyref, v, n); keyref[n] = 0; }
                break;
            case KSV_TAG_DATA:
                data = v;
                data_len = n;
                break;
            default:
                break;      /* 未知 tag 跳过 */
        }
    }

    if (!(scope & KSV_SCOPE_APK)) {
        ksv_reply_err(fd, f->request_id, KSV_EBADREQ, "SCOPE 不含 APK");
        return;
    }
    if (!alg[0] || !keyref[0] || !data || data_len == 0) {
        ksv_reply_err(fd, f->request_id, KSV_EBADREQ, "缺少 alg/key/data");
        return;
    }
    if (!apk_alg_allowed(alg)) {
        klog("拒绝未白名单的签名算法: %s", alg);
        ksv_reply_err(fd, f->request_id, KSV_EALG, alg);
        return;
    }
    if (data_len > KSV_MAX_DATA) {
        ksv_reply_err(fd, f->request_id, KSV_ETOOBIG, "data 超过 32KiB");
        return;
    }

    /* 转发给 app：重建一份只含已知字段的 TLV，再补 PEER */
    buf_t req;
    buf_init(&req);
    tlv_put_u8(&req, KSV_TAG_SCOPE, KSV_SCOPE_APK);
    tlv_put(&req, KSV_TAG_ALG, alg, strlen(alg));
    tlv_put(&req, KSV_TAG_KEY, keyref, strlen(keyref));
    tlv_put(&req, KSV_TAG_DATA, data, data_len);
    if (peer_ip) tlv_put_str(&req, KSV_TAG_PEER, peer_ip);

    ksv_frame_t rf;
    buf_t rpl;
    int rc = ksv_call_app(KSV_OP_SIGN, next_reqid(), &req, &rf, &rpl);
    free(req.p);
    if (rc != 0) {
        ksv_reply_err(fd, f->request_id, KSV_ETIMEOUT, "app 无响应");
        return;
    }
    klog("APK 签名: alg=%s key=%s -> opcode=%u status=%u", alg, keyref, rf.opcode, rf.status);
    if (rf.opcode != KSV_OP_SIGN_OK && rf.opcode != KSV_OP_ERR) {
        ksv_reply_err(fd, f->request_id, KSV_EINTERNAL, "app 回了意外的 opcode");
    } else {
        ksv_write_frame(fd, rf.opcode, rf.status, f->request_id, rpl.p, rpl.len);
    }
    free(rpl.p);
}

/** CERT：取公钥证书链，不碰私钥、不弹指纹 */
static void ksv_do_cert(int fd, const ksv_frame_t *f, const buf_t *pl, const char *peer_ip) {
    if (f->status != KSV_OK) {
        ksv_reply_err(fd, f->request_id, KSV_EBADREQ, "请求帧 status 必须为 0");
        return;
    }
    char keyref[160] = {0};
    if (!tlv_copy_str(pl, KSV_TAG_KEY, keyref, sizeof keyref)) {
        ksv_reply_err(fd, f->request_id, KSV_EBADREQ, "缺少 key");
        return;
    }

    buf_t req;
    buf_init(&req);
    tlv_put(&req, KSV_TAG_KEY, keyref, strlen(keyref));
    if (peer_ip) tlv_put_str(&req, KSV_TAG_PEER, peer_ip);

    ksv_frame_t rf;
    buf_t rpl;
    int rc = ksv_call_app(KSV_OP_CERT, next_reqid(), &req, &rf, &rpl);
    free(req.p);
    if (rc != 0) {
        ksv_reply_err(fd, f->request_id, KSV_ETIMEOUT, "app 无响应");
        return;
    }
    klog("证书查询: key=%s -> opcode=%u status=%u", keyref, rf.opcode, rf.status);
    if (rf.opcode != KSV_OP_CERT_OK && rf.opcode != KSV_OP_ERR) {
        ksv_reply_err(fd, f->request_id, KSV_EINTERNAL, "app 回了意外的 opcode");
    } else {
        ksv_write_frame(fd, rf.opcode, rf.status, f->request_id, rpl.p, rpl.len);
    }
    free(rpl.p);
}

/** 列出 APK 证书目录：只读 keys.xml 公开字段，不经过 App/TEE，不弹指纹。 */
static void ksv_do_list_apk(int fd, const ksv_frame_t *f) {
    if (f->status != KSV_OK) {
        ksv_reply_err(fd, f->request_id, KSV_EBADREQ, "请求帧 status 必须为 0");
        return;
    }
    ksv_entry_t *entries = NULL;
    int n = load_entries(&entries);
    buf_t out;
    buf_init(&out);
    int count = 0;
    for (int i = 0; i < n; i++) {
        ksv_entry_t *e = &entries[i];
        if (!e->type || strcmp(e->type, "apk")) continue;
        buf_t ent;
        buf_init(&ent);
        if (e->id && *e->id) tlv_put_str(&ent, KSV_TAG_KEY, e->id);
        if (e->label) tlv_put_str(&ent, KSV_TAG_LABEL, e->label);
        if (e->alg && *e->alg) tlv_put_str(&ent, KSV_TAG_ALG, e->alg);
        int certs = 0;
        const char *p = e->cert ? e->cert : "";
        while (*p && certs < KSV_MAX_TLV - 4) {
            const char *nl = strchr(p, '\n');
            size_t l = nl ? (size_t) (nl - p) : strlen(p);
            while (l > 0 && (p[l - 1] == '\r' || p[l - 1] == ' ' || p[l - 1] == '\t')) l--;
            if (l > 0) {
                char *line = malloc(l + 1);
                if (!line) goto oom;
                memcpy(line, p, l); line[l] = 0;
                size_t dlen = 0;
                unsigned char *der = b64_decode(line, &dlen);
                free(line);
                if (!der) goto oom;
                if (dlen > KSV_MAX_CERT) {
                    free(der);
                    free(ent.p); free(out.p); free_entries(entries, n);
                    ksv_reply_err(fd, f->request_id, KSV_ETOOBIG, "证书过大");
                    return;
                }
                if (dlen > 0) {
                    tlv_put(&ent, KSV_TAG_CERT, der, dlen);
                    certs++;
                }
                free(der);
            }
            if (!nl) break;
            p = nl + 1;
        }
        if (count >= KSV_MAX_TLV || out.len + 3 + ent.len > KSV_MAX_PAYLOAD) {
            free(ent.p); free(out.p); free_entries(entries, n);
            ksv_reply_err(fd, f->request_id, KSV_ETOOBIG, "APK 证书列表过大");
            return;
        }
        tlv_put(&out, KSV_TAG_APK_ENTRY, ent.p, ent.len);
        free(ent.p);
        count++;
        klog("APK 列表条目: id=%s label=%s certs=%d",
             e->id ? e->id : "", e->label ? e->label : "", certs);
    }
    free_entries(entries, n);
    ksv_write_frame(fd, KSV_OP_LIST_APK_OK, KSV_OK, f->request_id, out.p, out.len);
    free(out.p);
    return;
oom:
    free_entries(entries, n);
    free(out.p);
    ksv_reply_err(fd, f->request_id, KSV_EINTERNAL, "内存不足");
}

/** KSV 帧通道主循环：HELLO/PING 自己回，SIGN/CERT 转给 App */
static void handle_ksv_conn(int fd, const char *peer_ip, const unsigned char *first4) {
    const unsigned char *magic = first4;
    for (;;) {
        ksv_frame_t f;
        buf_t pl;
        int rc = ksv_read_frame(fd, magic, &f, &pl);
        magic = NULL;
        if (rc == -2) {
            ksv_reply_err(fd, 0, KSV_EVERSION, "协议版本不支持");
            free(pl.p);
            break;
        }
        if (rc != 0) {
            free(pl.p);
            break;
        }
        switch (f.opcode) {
            case KSV_OP_HELLO:
            case KSV_OP_PING: {
                buf_t b;
                buf_init(&b);
                tlv_put_str(&b, KSV_TAG_CLIENT, KSV_AGENT_VERSION);
                tlv_put_u8(&b, KSV_TAG_SCOPE, KSV_SCOPE_SSH | KSV_SCOPE_APK);
                ksv_write_frame(fd,
                                f.opcode == KSV_OP_HELLO ? KSV_OP_HELLO_OK : KSV_OP_PING_OK,
                                KSV_OK, f.request_id, b.p, b.len);
                free(b.p);
                break;
            }
            case KSV_OP_SIGN:
                ksv_do_sign(fd, &f, &pl, peer_ip);
                break;
            case KSV_OP_CERT:
                ksv_do_cert(fd, &f, &pl, peer_ip);
                break;
            case KSV_OP_LIST_APK:
                ksv_do_list_apk(fd, &f);
                break;
            case KSV_OP_BYE:
                free(pl.p);
                return;
            default:
                ksv_reply_err(fd, f.request_id, KSV_EOPNOTSUPP, "未知 opcode");
                break;
        }
        free(pl.p);
    }
}

// ---------------------------------------------------------------- 连接处理

typedef struct {
    unsigned char *hostkey;     /* 服务器 host key blob（来自 session-bind） */
    size_t hostkey_len;
    unsigned char *session_id;  /* KEX exchange hash */
    size_t session_id_len;
    unsigned char *bind_sig;    /* 服务器对 session_id 的签名（app 端用 BC 验签） */
    size_t bind_sig_len;
} conn_ctx_t;

/** SSH agent 协议循环。first_hdr 是连接首 4 字节（包长），已经读过了。 */
static void handle_ssh_conn(int fd, const char *peer_ip, const unsigned char *first_hdr) {
    conn_ctx_t ctx = {0};
    buf_t pkt;
    buf_init(&pkt);
    int first = 1;
    for (;;) {
        int rc = first ? read_packet_hdr(fd, first_hdr, &pkt) : read_packet(fd, &pkt);
        first = 0;
        if (rc != 0) break;
        unsigned type = pkt.p[0];
        buf_t resp;
        buf_init(&resp);

        if (type == SSH_AGENTC_EXTENSION) {
            /* OpenSSH 扩展：query / session-bind@openssh.com
             * session-bind 里带着服务器 host key（含服务器对 session 的签名），
             * 这是 agent 能拿到的唯一可信服务器身份。 */
            size_t pos = 1;
            const unsigned char *name = NULL;
            size_t nlen = 0;
            if (read_string(pkt.p, pkt.len, &pos, &name, &nlen) != 0) {
                buf_put(&resp, (unsigned char[]) {SSH_AGENT_EXTENSION_FAILURE}, 1);
            } else if (nlen == 24 && memcmp(name, "session-bind@openssh.com", 24) == 0) {
                const unsigned char *hk = NULL, *sid = NULL, *sig = NULL;
                size_t hlen = 0, slen = 0, siglen2 = 0;
                if (read_string(pkt.p, pkt.len, &pos, &hk, &hlen) == 0 &&
                    read_string(pkt.p, pkt.len, &pos, &sid, &slen) == 0 &&
                    read_string(pkt.p, pkt.len, &pos, &sig, &siglen2) == 0 &&
                    hlen > 0 && hlen < 65536 && slen > 0 && slen < 4096 &&
                    siglen2 > 0 && siglen2 < 65536) {
                    /* 先全部申请成功再替换，避免半新半旧的状态 */
                    unsigned char *nhk = malloc(hlen);
                    unsigned char *nsid = malloc(slen);
                    unsigned char *nsig = malloc(siglen2);
                    if (nhk && nsid && nsig) {
                        memcpy(nhk, hk, hlen);
                        memcpy(nsid, sid, slen);
                        memcpy(nsig, sig, siglen2);
                        free(ctx.hostkey); free(ctx.session_id); free(ctx.bind_sig);
                        ctx.hostkey = nhk;
                        ctx.hostkey_len = hlen;
                        ctx.session_id = nsid;
                        ctx.session_id_len = slen;
                        ctx.bind_sig = nsig;
                        ctx.bind_sig_len = siglen2;
                        klog("session-bind: hostkey %zuB sid %zuB sig %zuB (from %s)",
                             hlen, slen, siglen2, peer_ip);
                        buf_put(&resp, (unsigned char[]) {SSH_AGENT_SUCCESS}, 1);
                    } else {
                        free(nhk); free(nsid); free(nsig);
                        buf_put(&resp, (unsigned char[]) {SSH_AGENT_EXTENSION_FAILURE}, 1);
                    }
                } else {
                    buf_put(&resp, (unsigned char[]) {SSH_AGENT_EXTENSION_FAILURE}, 1);
                }
            } else if (nlen == 5 && memcmp(name, "query", 5) == 0) {
                static const char kExt[] = "session-bind@openssh.com";
                buf_put(&resp, (unsigned char[]) {SSH_AGENT_EXTENSION_RESPONSE}, 1);
                buf_string(&resp, "query", 5);
                buf_string(&resp, kExt, sizeof kExt - 1);
            } else {
                klog("unsupported extension %.*s", (int) nlen, name);
                buf_put(&resp, (unsigned char[]) {SSH_AGENT_EXTENSION_FAILURE}, 1);
            }

        } else if (type == SSH2_AGENTC_REQUEST_IDENTITIES) {
            ksv_key_t *keys = NULL;
            int n = load_pubkeys(&keys);

            // 先收集能解析的条目，再一次性写答案（避免计数和内容对不上）
            buf_t list;
            buf_init(&list);
            unsigned count = 0;
            for (int i = 0; i < n; i++) {
                size_t blen = 0;
                unsigned char *blob = b64_decode(keys[i].pub, &blen);
                if (blob) {
                    buf_string(&list, blob, blen);
                    buf_string(&list, keys[i].comment, strlen(keys[i].comment));
                    count++;
                    free(blob);
                }
                free(keys[i].pub);
                free(keys[i].comment);
            }
            free(keys);

            buf_put(&resp, (unsigned char[]) {SSH2_AGENT_IDENTITIES_ANSWER}, 1);
            buf_u32(&resp, count);
            if (list.len) buf_put(&resp, list.p, list.len);
            free(list.p);
            klog("identities -> %u key(s)", count);

        } else if (type == SSH2_AGENTC_SIGN_REQUEST) {
            size_t pos = 1;
            const unsigned char *keyblob = NULL, *data = NULL;
            size_t keylen = 0, datalen = 0;
            int ok = read_string(pkt.p, pkt.len, &pos, &keyblob, &keylen) == 0
                  && read_string(pkt.p, pkt.len, &pos, &data, &datalen) == 0;
            if (!ok) {
                buf_put(&resp, (unsigned char[]) {SSH_AGENT_FAILURE}, 1);
            } else {
                /* 打印 key blob 类型：hostbound 请求的类型名是 publickey-hostbound-v00@openssh.com */
                {
                    size_t p2 = 0;
                    const unsigned char *kt = NULL;
                    size_t ktl = 0;
                    if (read_string(keyblob, keylen, &p2, &kt, &ktl) == 0)
                        klog("sign req keytype=%.*s blob_len=%zu", (int) ktl, kt, keylen);
                }
                size_t siglen = 0;
                unsigned char *sig = ask_app_sign(keyblob, keylen, data, datalen, peer_ip,
                                   ctx.hostkey, ctx.hostkey_len,
                                   ctx.session_id, ctx.session_id_len,
                                   ctx.bind_sig, ctx.bind_sig_len,
                                   &siglen);
                if (sig) {
                    buf_put(&resp, (unsigned char[]) {SSH2_AGENT_SIGN_RESPONSE}, 1);
                    buf_string(&resp, sig, siglen);
                    free(sig);
                    klog("signed %zu bytes", datalen);
                } else {
                    buf_put(&resp, (unsigned char[]) {SSH_AGENT_FAILURE}, 1);
                }
            }

        } else {
            buf_put(&resp, (unsigned char[]) {SSH_AGENT_FAILURE}, 1);
            klog("unsupported msg %u", type);
        }

        if (write_packet(fd, &resp) < 0) {
            free(resp.p);
            break;
        }
        free(resp.p);
        free(pkt.p);
        pkt.p = NULL;       // read_packet 失败时 pkt 还是上一次的指针，别free两遍
    }
    free(pkt.p);
    free(ctx.hostkey);
    free(ctx.session_id);
    free(ctx.bind_sig);
}

/**
 * 连接入口：只读 4 字节判断走哪套协议。
 * KSV 魔数是 0x4B535601，远超 SSH agent 的包长上限 0x00100000，
 * 两种协议不可能互相误判——不需要 poll、不需要 peek、不需要超时。
 */
static void handle_conn(int fd, const char *peer_ip) {
    unsigned char hdr[4];
    if (read_full(fd, hdr, 4) != 0) return;
    if (hdr[0] == KSV_MAGIC0 && hdr[1] == KSV_MAGIC1 && hdr[2] == KSV_MAGIC2) {
        if (hdr[3] != KSV_VERSION) {
            ksv_reply_err(fd, 0, KSV_EVERSION, "协议版本不支持");
            return;
        }
        handle_ksv_conn(fd, peer_ip, hdr);
        return;
    }
    handle_ssh_conn(fd, peer_ip, hdr);
}

// ---------------------------------------------------------------- UDP 发现

// 局域网内 PC 发 KSV_DISCOVER 到 7023，这里回个端口号
static int setup_discovery(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(DISCOVERY_PORT);
    if (bind(fd, (struct sockaddr *) &sa, sizeof sa) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void answer_discovery(int fd) {
    char req[64];
    struct sockaddr_in from;
    socklen_t flen = sizeof from;
    ssize_t n = recvfrom(fd, req, sizeof req - 1, 0, (struct sockaddr *) &from, &flen);
    if (n <= 0) return;
    req[n] = '\0';
    if (strcmp(req, DISCOVER_PROBE) != 0) return;

    char resp[16];
    int n2 = snprintf(resp, sizeof resp, "%d", g_listen_port);
    sendto(fd, resp, (size_t) n2, 0, (struct sockaddr *) &from, flen);
}

// ---------------------------------------------------------------- unix socket

/**
 * 监听一个 unix 域 socket，供本机进程（openssh）直接使用。
 *
 * 路径由启动参数给出，本程序不猜默认值。绑定前会清掉上次运行残留的
 * socket 文件；路径上如果是普通文件/目录就拒绝，避免误删。
 * 权限交给调用方（server.sh 按需 chmod），这里只保证 bind+listen。
 */
static int setup_unix_listener(const char *path) {
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof sa.sun_path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    strcpy(sa.sun_path, path);

    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            errno = EEXIST;     // 路径已被别的文件占了，不能动
            return -1;
        }
        unlink(path);           // 上次的残留 socket 文件
    } else if (errno != ENOENT) {
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (bind(fd, (struct sockaddr *) &sa, sizeof sa) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    if (listen(fd, 16) < 0) {
        int e = errno;
        close(fd);
        unlink(path);
        errno = e;
        return -1;
    }
    /* 本机普通用户（openssh/git）也要能连。socket 只把请求转给 App，
     * 真正签名仍要 App 内指纹放行，放宽到 0666 不降低私钥安全性。 */
    if (chmod(path, 0666) != 0)
        klog("chmod %s 0666 失败: %s（本机非 root 的 ssh 可能连不上）", path, strerror(errno));
    return fd;
}

// ---------------------------------------------------------------- socket 防删除
//
// socket 摆在 /tmp 这种谁都能动的地方，清理脚本一跑就没了：监听 fd 还在，
// 但路径没了，新的连接连不上。--lock 启用时用 inotify 盯住父目录：
// 文件被删就重新 bind，被改名就按 inode 找出来改回去。
// 父目录自己都不在了就跳过，不管。

typedef struct {
    const char *path;               // socket 路径
    char dir[PATH_MAX];             // 父目录
    char base[NAME_MAX + 1];        // 文件名
    int sfd;                        // 当前监听 fd
    int ifd;                        // inotify fd，-1 表示没装上
    dev_t dev;                      // 正在监听的 socket 文件身份
    ino_t ino;
} sock_guard_t;

/** 把 path 拆成父目录 + 文件名；必须带目录（否则没地方装 inotify）。 */
static int guard_split(const char *path, char *dir, size_t dirlen,
                       char *base, size_t baselen) {
    const char *slash = strrchr(path, '/');
    if (!slash) return -1;
    size_t dl = (size_t) (slash - path);
    if (dl == 0 || dl >= dirlen) return -1;
    memcpy(dir, path, dl);
    dir[dl] = 0;
    const char *b = slash + 1;
    if (!*b || strlen(b) >= baselen) return -1;
    strcpy(base, b);
    return 0;
}

/** 装上父目录的 watch。目录不存在/不是目录就失败。 */
static int guard_watch(sock_guard_t *g) {
    if (g->ifd >= 0) return 0;
    int fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (fd < 0) return -1;
    int wd = inotify_add_watch(fd, g->dir,
                               IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE_SELF |
                               IN_MOVE_SELF | IN_ONLYDIR);
    if (wd < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    g->ifd = fd;
    return 0;
}

/** 把事件队列读空；watch 自己没了（目录被删/被移走）就丢掉 ifd。 */
static void guard_drain(sock_guard_t *g) {
    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    while (g->ifd >= 0) {
        ssize_t n = read(g->ifd, buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;                  // EAGAIN：读干净了
        }
        if (n == 0) break;
        for (char *p = buf; p < buf + n; ) {
            struct inotify_event *ev = (struct inotify_event *) p;
            if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED)) {
                close(g->ifd);
                g->ifd = -1;
                return;
            }
            p += sizeof(struct inotify_event) + ev->len;
        }
    }
}

/** socket 被改名了：按 dev/ino 在父目录里找出来，rename 回原名。 */
static int guard_restore_name(sock_guard_t *g) {
    int dfd = open(g->dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return -1;
    DIR *d = fdopendir(dfd);
    if (!d) { close(dfd); return -1; }

    char found[NAME_MAX + 1];
    found[0] = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        struct stat s;
        if (fstatat(dirfd(d), de->d_name, &s, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (s.st_dev == g->dev && s.st_ino == g->ino) {
            snprintf(found, sizeof found, "%s", de->d_name);
            break;
        }
    }

    int ok = -1;
    if (found[0] && renameat(dirfd(d), found, dirfd(d), g->base) == 0) {
        klog("socket 被改名为 %s，已改回 %s", found, g->base);
        ok = 0;
    }
    closedir(d);
    return ok;
}

/** bind 一个新的 socket 并接管监听；失败返回 -1。 */
static int guard_bind(sock_guard_t *g) {
    int fd = setup_unix_listener(g->path);
    if (fd < 0) return -1;
    if (g->sfd >= 0) close(g->sfd);
    g->sfd = fd;
    struct stat st;
    if (lstat(g->path, &st) == 0) {
        g->dev = st.st_dev;
        g->ino = st.st_ino;
    }
    return 0;
}

/** socket 文件不对了就修：改名了改回去，删了就重建；目录不在就跳过。 */
static void guard_repair(sock_guard_t *g) {
    if (g->ifd < 0) guard_watch(g);     // watch 丢过（目录被移走又回来）就补上

    struct stat st;
    if (lstat(g->path, &st) == 0 && S_ISSOCK(st.st_mode) &&
        st.st_dev == g->dev && st.st_ino == g->ino)
        return;                         // 还是原来那个

    struct stat d;
    if (stat(g->dir, &d) != 0 || !S_ISDIR(d.st_mode))
        return;                         // 目录不在，没地方放，跳过

    if (guard_restore_name(g) == 0) return;
    if (guard_bind(g) == 0) klog("unix socket %s 不见了，已重新监听", g->path);
    else klog("重建 unix socket %s 失败: %s", g->path, strerror(errno));
}

/** 初次建 socket + 装 watch。bind 失败才算致命（和原来的行为一致）。 */
static int guard_start(sock_guard_t *g, const char *path) {
    memset(g, 0, sizeof *g);
    g->path = path;
    g->sfd = -1;
    g->ifd = -1;
    if (guard_split(path, g->dir, sizeof g->dir, g->base, sizeof g->base) != 0) {
        errno = EINVAL;
        return -1;
    }
    if (guard_bind(g) != 0) return -1;
    if (guard_watch(g) != 0)
        klog("inotify 监视 %s 装不上（%s），socket 被删不会自动恢复",
             g->dir, strerror(errno));
    return 0;
}

/**
 * 探测 unix socket 是否还有活着的监听者：connect 成功就说明有人 listen，
 * 顺便用 SO_PEERCRED 拿到对端 pid。返回 1=活着，0=不存在或只是残留文件。
 */
static int socket_alive(const char *path, pid_t *out_pid) {
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof sa.sun_path) return 0;
    strcpy(sa.sun_path, path);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    int alive = 0;
    if (connect(fd, (struct sockaddr *) &sa, sizeof sa) == 0) {
        alive = 1;
        if (out_pid) {
            struct ucred cr;
            socklen_t cl = sizeof cr;
            *out_pid = 0;
            if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) == 0) *out_pid = cr.pid;
        }
    }
    close(fd);
    return alive;
}

// ---------------------------------------------------------------- 守护化
// 这一节原来是 magisk/service.sh 里的 shell 逻辑：等 boot、日志文件、
// 单实例检查。现在全部搬进本程序（后台化交给启动脚本的 &）。
//
// 单实例不再用锁文件：unix socket 在、而且连得上，就说明另一个实例活着
// （还能从 SO_PEERCRED 拿到它的 pid）；连不上就是上次留下的死 socket，
// 直接清掉重绑。

/** 打开日志文件：存在就截断重写，不做轮转。 */
static int open_log(const char *path) {
    return open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
}

/** 把 stdout/stderr 接到日志文件。 */
static void redirect_log(int fd) {
    if (fd < 0) return;
    dup2(fd, STDOUT_FILENO);
    dup2(fd, STDERR_FILENO);
    if (fd > STDERR_FILENO) close(fd);
}

// ---------------------------------------------------------------- 入口

static void usage(const char *argv0) {
    fprintf(stderr,
            "用法: %s [-s <unix socket>] [-p <tcp 端口>] [-l <日志>] "
            "[--lock]\n"
            "  -s, --socket <路径>   unix socket 路径，给本机 openssh 当 SSH_AUTH_SOCK；\n"
            "                        这个 socket 还连得上就说明已有实例在跑，直接退出\n"
            "  -p, --port <端口>     TCP 端口（默认 %d；被占用时退避到随机端口）\n"
            "  -l, --log <文件>      日志文件：存在就截断重写，然后接管 stdout/stderr\n"
            "      --lock            给 unix socket 上锁（配合 -s）：文件被删就重建、\n"
            "                        被改名就改回去（父目录不在时跳过）\n"
            "  -h, --help            显示本帮助\n",
            argv0, LISTEN_PORT);
}

/** 绑定 TCP 监听；port=0 表示让内核分配随机端口。失败返回 -1。 */
static int make_tcp_listener(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((uint16_t) port);
    if (bind(fd, (struct sockaddr *) &sa, sizeof sa) < 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/** 子进程：恢复可 waitpid 的 SIGCHLD 处置，再处理一条连接。 */
static int worker_sigchld_default(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);
    return sigaction(SIGCHLD, &sa, NULL);
}

static void spawn_conn(int c, const char *peer, int lfd, int sfd, int dfd) {
    if (fork() == 0) {
        if (worker_sigchld_default() != 0) _exit(1);
        close(lfd);
        if (sfd >= 0) close(sfd);
        if (dfd >= 0) close(dfd);
        handle_conn(c, peer);
        close(c);
        _exit(0);
    }
    close(c);
}

int main(int argc, char **argv) {
    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    const char *sock_path = NULL;
    const char *log_path = NULL;
    int want_port = LISTEN_PORT;
    int sock_lock = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-s") || !strcmp(argv[i], "--socket")) {
            if (++i >= argc) { usage(argv[0]); return 1; }
            sock_path = argv[i];
        } else if (!strcmp(argv[i], "-p") || !strcmp(argv[i], "--port")) {
            if (++i >= argc) { usage(argv[0]); return 1; }
            char *end = NULL;
            long v = strtol(argv[i], &end, 10);
            if (!end || *end || v <= 0 || v > 65535) {
                klog("端口无效: %s", argv[i]);
                return 1;
            }
            want_port = (int) v;
        } else if (!strcmp(argv[i], "-l") || !strcmp(argv[i], "--log")) {
            if (++i >= argc) { usage(argv[0]); return 1; }
            log_path = argv[i];
        } else if (!strcmp(argv[i], "--lock")) {
            sock_lock = 1;
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            usage(argv[0]);
            return 0;
        } else if (argv[i][0] != '-' && !sock_path) {
            sock_path = argv[i];        // 兼容 server.sh 直接传一个位置参数
        } else {
            usage(argv[0]);
            return 1;
        }
    }

    // 日志：存在就截断重写，然后接管 stdout/stderr
    if (log_path) {
        int lf = open_log(log_path);
        if (lf < 0) {
            fprintf(stderr, "打开日志 %s 失败: %s\n", log_path, strerror(errno));
        } else {
            redirect_log(lf);
        }
    }

    // 单实例：socket 文件在而且连得上，说明另一个实例正活着
    if (sock_path) {
        pid_t owner = 0;
        if (socket_alive(sock_path, &owner)) {
            klog("已有实例在运行（%s，pid=%d），退出", sock_path, (int) owner);
            return 0;
        }
    }

    int lfd = make_tcp_listener(want_port);
    if (lfd < 0) {
        // 端口被占就退避：让内核随机挑一个，UDP 发现会把真实端口报出去
        klog("TCP %d 绑定失败（%s），退避到随机端口", want_port, strerror(errno));
        lfd = make_tcp_listener(0);
        if (lfd < 0) { perror("bind"); return 1; }
    }
    {
        struct sockaddr_in got;
        socklen_t gl = sizeof got;
        if (getsockname(lfd, (struct sockaddr *) &got, &gl) == 0) {
            g_listen_port = ntohs(got.sin_port);
        }
    }
    klog("ksv-agent listening on 0.0.0.0:%d", g_listen_port);

    int sfd = -1;
    sock_guard_t guard;
    int has_guard = 0;
    memset(&guard, 0, sizeof guard);
    if (sock_path && sock_lock) {
        if (guard_start(&guard, sock_path) != 0) {
            klog("unix socket %s 监听失败: %s", sock_path, strerror(errno));
            close(lfd);
            return 1;
        }
        has_guard = 1;
        sfd = guard.sfd;
        klog("unix socket: %s（本机 openssh 可 export SSH_AUTH_SOCK=%s，已加锁）",
             sock_path, sock_path);
    } else if (sock_path) {
        sfd = setup_unix_listener(sock_path);
        if (sfd < 0) {
            klog("unix socket %s 监听失败: %s", sock_path, strerror(errno));
            close(lfd);
            return 1;
        }
        klog("unix socket: %s（本机 openssh 可 export SSH_AUTH_SOCK=%s）", sock_path, sock_path);
    }

    int dfd = setup_discovery();
    if (dfd >= 0) klog("UDP 发现在 %d 上待命", DISCOVERY_PORT);

    for (;;) {
        if (has_guard) sfd = guard.sfd;
        struct pollfd pfd[5];
        int nfds = 0;
        int i_lfd = nfds++;
        pfd[i_lfd].fd = lfd;
        pfd[i_lfd].events = POLLIN;
        pfd[i_lfd].revents = 0;
        int i_dfd = -1, i_sfd = -1, i_ifd = -1;
        if (dfd >= 0) {
            i_dfd = nfds++;
            pfd[i_dfd].fd = dfd;
            pfd[i_dfd].events = POLLIN;
            pfd[i_dfd].revents = 0;
        }
        if (sfd >= 0) {
            i_sfd = nfds++;
            pfd[i_sfd].fd = sfd;
            pfd[i_sfd].events = POLLIN;
            pfd[i_sfd].revents = 0;
        }
        if (has_guard && guard.ifd >= 0) {
            i_ifd = nfds++;
            pfd[i_ifd].fd = guard.ifd;
            pfd[i_ifd].events = POLLIN;
            pfd[i_ifd].revents = 0;
        }

        int pr = poll(pfd, nfds, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }

        // socket 被删/被改名：处理完事件后修一下，fd 可能换了，重进 poll
        if (i_ifd >= 0 && (pfd[i_ifd].revents & POLLIN)) {
            guard_drain(&guard);
            guard_repair(&guard);
            continue;
        }
        if (i_dfd >= 0 && (pfd[i_dfd].revents & POLLIN)) answer_discovery(dfd);
        // TCP 连接（PC 侧）
        if (pfd[i_lfd].revents & POLLIN) {
            struct sockaddr_in peer;
            socklen_t plen = sizeof peer;
            int c = accept(lfd, (struct sockaddr *) &peer, &plen);
            if (c < 0) {
                if (errno == EINTR) continue;
                perror("accept");
                break;
            }
            char peer_ip[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &peer.sin_addr, peer_ip, sizeof peer_ip) == NULL) {
                strcpy(peer_ip, "?");
            }
            spawn_conn(c, peer_ip, lfd, sfd, dfd);
        }

        // unix socket 连接（本机 openssh）
        if (i_sfd >= 0 && (pfd[i_sfd].revents & POLLIN)) {
            int c = accept(sfd, NULL, NULL);
            if (c < 0) {
                if (errno != EINTR) perror("accept(unix)");
                continue;
            }
            spawn_conn(c, "unix", lfd, sfd, dfd);
        }
    }
    if (has_guard && guard.ifd >= 0) close(guard.ifd);
    if (sfd >= 0) {
        close(sfd);
        if (sock_path) unlink(sock_path);    // 退出时清掉 socket 文件
    }
    if (dfd >= 0) close(dfd);
    close(lfd);
    return 0;
}
