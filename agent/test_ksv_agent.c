/* Host-only regressions: no listening sockets, Android device, or UI. */
#define _GNU_SOURCE
#include <stddef.h>
#include <assert.h>
#define KSV_AGENT_TEST 1
#define AM_PATH "/proc/self/exe"
#define main ksv_agent_program_main
#include "ksv-agent.c"
#undef main

static int fake_am(int argc, char **argv) {
    if (argc < 10 || strcmp(argv[1], "start") || argv[9][0] != '@') return 20;
    size_t request_len = 0;
    unsigned char *request = b64_decode(argv[6], &request_len);
    if (!request || request_len < KSV_HDR_LEN) { free(request); return 21; }
    unsigned rid = be32(request + 8); free(request);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0); if (fd < 0) return 22;
    struct sockaddr_un sa; memset(&sa, 0, sizeof sa); sa.sun_family = AF_UNIX;
    size_t n = strlen(argv[9] + 1);
    if (n + 1 > sizeof sa.sun_path) { close(fd); return 23; }
    memcpy(sa.sun_path + 1, argv[9] + 1, n);
    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
    if (connect(fd, (struct sockaddr *)&sa, len) != 0) { close(fd); return 24; }
    int rc = ksv_write_frame(fd, KSV_OP_SIGN_OK, KSV_OK, rid, NULL, 0);
    close(fd); return rc == 0 ? 0 : 25;
}

static void pair_open(int fd[2]) {
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
}

static void test_connection_eof(void) {
    for (int first = 0; first < 2; first++) {
        int fd[2]; pair_open(fd);
        unsigned char payload[] = {KSV_TAG_CLIENT, 0, 1, 'x'};
        assert(ksv_write_frame(fd[0], KSV_OP_HELLO, KSV_OK, 7, payload, sizeof payload) == 0);
        assert(ksv_write_frame(fd[0], KSV_OP_PING, KSV_OK, 8, payload, sizeof payload) == 0);
        assert(shutdown(fd[0], SHUT_WR) == 0);
        unsigned char magic[4];
        if (first) assert(read_full(fd[1], magic, 4) == 0);
        handle_ksv_conn(fd[1], "local-test", first ? magic : NULL);
        for (unsigned rid = 7; rid <= 8; rid++) {
            ksv_frame_t f; buf_t pl;
            assert(ksv_read_frame(fd[0], NULL, &f, &pl) == 0);
            assert(f.request_id == rid && f.status == KSV_OK);
            assert(f.opcode == (rid == 7 ? KSV_OP_HELLO_OK : KSV_OP_PING_OK));
            free(pl.p);
        }
        close(fd[0]); close(fd[1]);
    }
}

static void frame_failure(const unsigned char *data, size_t n, int first4, int want,
                          int allocated) {
    int fd[2]; pair_open(fd);
    if (n) assert(write_all(fd[0], data, n) == 0);
    assert(shutdown(fd[0], SHUT_WR) == 0);
    buf_t pl; ksv_frame_t f;
    memset(&pl, 0xa5, sizeof pl);
    assert(ksv_read_frame(fd[1], first4 ? data : NULL, &f, &pl) == want);
    if (!allocated) assert(pl.p == NULL && pl.cap == 0 && pl.len == 0);
    free(pl.p);
    close(fd[0]); close(fd[1]);
}

static void test_frame_failures(void) {
    unsigned char h[KSV_HDR_LEN] = {'K', 'S', 'V', 1, KSV_OP_PING};
    frame_failure(h, 0, 0, -1, 0); /* clean EOF */
    frame_failure(h, 7, 0, -1, 0); /* half header */
    frame_failure(h, 3, 1, -1, 0); /* pre-read magic, truncated remainder */
    h[0] = 'X'; frame_failure(h, sizeof h, 0, -1, 0); h[0] = 'K';
    h[3] = 2; frame_failure(h, sizeof h, 0, -2, 0); h[3] = 1;
    h[7] = 1; frame_failure(h, sizeof h, 0, -1, 0); h[7] = 0;
    put_be32(h + 12, KSV_MAX_PAYLOAD + 1);
    frame_failure(h, sizeof h, 0, -1, 0);
    put_be32(h + 12, 12);
    frame_failure(h, sizeof h, 0, -1, 1); /* allocated payload, EOF */
}

static void text_put(buf_t *b, const char *s) { buf_put(b, s, strlen(s)); }

static void pref_string(buf_t *b, const char *name, const char *json) {
    text_put(b, "<string other='a>b' name = '"); text_put(b, name); text_put(b, "'>");
    for (; *json; json++) {
        switch (*json) {
            case '&': text_put(b, "&amp;"); break;
            case '<': text_put(b, "&lt;"); break;
            case '>': text_put(b, "&gt;"); break;
            case '\'': text_put(b, "&apos;"); break;
            case '"': text_put(b, "&quot;"); break;
            default: buf_put(b, json, 1); break;
        }
    }
    text_put(b, "</string>");
}

static int prefs_result(buf_t *xml, ksv_key_t **keys) {
    text_put(xml, "</map>"); buf_put(xml, "", 1);
    int n = parse_prefs_pubkeys((const char *) xml->p, keys);
    free(xml->p);
    return n;
}

static void prefs_start(buf_t *xml) {
    buf_init(xml);
    text_put(xml, "<?xml version='1.0' encoding='utf-8' standalone='yes'?><map>");
}

static const char old_json[] =
    "[{\"pubBlob\":\"b2xk\",\"label\":\"old\",\"type\":\"ssh\"},"
    "{\"type\":\"apk\",\"label\":\"apk\",\"pubBlob\":\"eA==\"}]";
static const char new_json[] =
    "{\"pu\\u0062Blob\":\"bmV3\",\"unknown\":{\"label\":\"fake\","
    "\"pubBlob\":\"bad\",\"array\":[true,null,false,-1.2e+3]},"
    "\"label\":\"quote \\\" slash \\\\ line\\n\\t \\u4e2d\\u6587 \\ud83d\\udd12 & < > '\","
    "\"id\":\"new\",\"type\":\"s\\u0073h\"}";

static void test_storage(void) {
    buf_t xml; ksv_key_t *keys = NULL;
    prefs_start(&xml);
    /* Marker text inside a label/comment must not be interpreted as migration. */
    text_put(&xml, "<!-- <int name='vault_storage_version' value='2'/> -->");
    pref_string(&xml, "unrelated", "vault_storage_version");
    pref_string(&xml, "key_entries", old_json);
    assert(prefs_result(&xml, &keys) == 0 && keys == NULL);

    for (int before = 0; before < 2; before++) {
        prefs_start(&xml);
        if (before) text_put(&xml, "<int value='2' name='vault_storage_version' />");
        pref_string(&xml, "key_entries", old_json); /* stale old record must never reappear */
        pref_string(&xml, "entry_new", new_json);
        pref_string(&xml, "entry_apk", "{\"pubBlob\":\"eA==\",\"type\":\"apk\",\"label\":\"apk\"}");
        pref_string(&xml, "entry_empty", "{\"type\":\"ssh\",\"pubBlob\":\"\"}");
        pref_string(&xml, "entry_unknown", "{\"type\":\"future\",\"pubBlob\":\"eA==\"}");
        text_put(&xml, "<string name='entry_numeric'>{\"type\":\"ssh\",\"pubBlob\":\"eA==\","
                       "\"label\":\"&#65;&#x1f512;&amp;&lt;&gt;\\&quot;&apos;\"}</string>");
        if (!before) text_put(&xml, "<int name='vault_storage_version' value='2'/>");
        assert(prefs_result(&xml, &keys) == 2);
        assert(!strcmp(keys[0].pub, "bmV3"));
        assert(!strcmp(keys[0].comment, "quote \" slash \\ line\n\t 中文 🔒 & < > '"));
        assert(!strcmp(keys[1].comment, "A🔒&<>\"'"));
        free_pubkeys(keys, 2);
    }

    prefs_start(&xml);
    pref_string(&xml, "key_entries", old_json);
    text_put(&xml, "<int name='vault_storage_version' value='2'/>");
    assert(prefs_result(&xml, &keys) == 0 && keys == NULL);
    prefs_start(&xml);
    pref_string(&xml, "key_entries", "not json");
    text_put(&xml, "<int name='vault_storage_version' value='2'/>");
    assert(prefs_result(&xml, &keys) == 0 && keys == NULL);

    /* Every prefix includes truncated quotes, escapes, Unicode and surrogate pairs. */
    for (size_t i = 0; i < strlen(new_json); i++) {
        char *prefix = strndup(new_json, i);
        assert(prefix);
        prefs_start(&xml);
        text_put(&xml, "<int name='vault_storage_version' value='2'/>");
        pref_string(&xml, "entry_truncated", prefix);
        free(prefix);
        assert(prefs_result(&xml, &keys) == -1 && keys == NULL);
    }
    const char *bad[] = {"&", "&#", "&#x", "&#x;", "&#0;", "&#x110000;", "&bad;"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        assert(unescape_xml(bad[i], strlen(bad[i])) == NULL);
    }
    prefs_start(&xml);
    pref_string(&xml, "entry_new", new_json);
    text_put(&xml, "<int name='vault_storage_version' value='1'/>");
    assert(prefs_result(&xml, &keys) == 0 && keys == NULL);
    assert(parse_prefs_pubkeys("<map><string name='entry_x'>&invalid;</string></map>", &keys) == -1);
}

static void test_app_response(void) {
    for (int test = 0; test < 5; test++) {
        int fd[2]; pair_open(fd);
        unsigned char payload[] = {KSV_TAG_MSG, 0, 1, 'x'};
        assert(ksv_write_frame(fd[0], KSV_OP_SIGN_OK, KSV_OK, 42, payload, sizeof payload) == 0);
        assert(shutdown(fd[0], SHUT_WR) == 0);
        buf_t pl; ksv_frame_t f;
        memset(&pl, 0xa5, sizeof pl);
        uid_t want = test == 1 ? (uid_t) -1 : test == 2 ? getuid() + 1 : getuid();
        unsigned rid = test == 3 ? 43 : 42;
        int cfd = test == 4 ? -1 : fd[1];
        int64_t deadline = monotonic_ms() + 500;
        assert(ksv_read_app_response(cfd, want, rid, deadline, &f, &pl) == (test ? -1 : 0));
        if (test) assert(pl.p == NULL && pl.len == 0 && pl.cap == 0);
        free(pl.p);
        close(fd[0]); close(fd[1]);
    }
}

static void test_list_apk(void) {
    /* 一条 SSH + 一条 APK：目录解析、SSH 过滤、LIST_APK 响应（不调用 App） */
    buf_t xml;
    prefs_start(&xml);
    text_put(&xml, "<int name='vault_storage_version' value='2'/>");
    pref_string(&xml, "entry_ssh1",
        "{\"id\":\"ssh1\",\"type\":\"ssh\",\"label\":\"opafRace\",\"pubBlob\":\"bmV3\"}");
    pref_string(&xml, "entry_apk1",
        "{\"id\":\"apk1\",\"type\":\"apk\",\"label\":\"黄金\",\"sigAlg\":\"SHA256withRSA\","
        "\"cert\":\"AQID\\nBAUG\"}");
    text_put(&xml, "</map>");
    buf_put(&xml, "", 1);

    ksv_entry_t *entries = NULL;
    int en = parse_prefs_entries((const char *) xml.p, &entries);
    assert(en == 2);
    assert(!strcmp(entries[0].id, "ssh1") && !strcmp(entries[0].type, "ssh"));
    assert(!strcmp(entries[1].id, "apk1") && !strcmp(entries[1].label, "黄金"));
    assert(!strcmp(entries[1].alg, "SHA256withRSA"));
    assert(!strcmp(entries[1].cert, "AQID\nBAUG"));
    free_entries(entries, en);

    ksv_key_t *keys = NULL;
    int kn = parse_prefs_pubkeys((const char *) xml.p, &keys);
    assert(kn == 1 && !strcmp(keys[0].pub, "bmV3") && !strcmp(keys[0].comment, "opafRace"));
    free_pubkeys(keys, kn);

    const char *root = getenv("KSV_TEST_ROOT");
    assert(root && *root);
    char path[PATH_MAX];
    assert(snprintf(path, sizeof path, "%s/prefs-%d.xml", root, (int) getpid()) < (int) sizeof path);
    FILE *fp = fopen(path, "wb");
    assert(fp);
    assert(fwrite(xml.p, 1, xml.len - 1, fp) == xml.len - 1);
    fclose(fp);
    free(xml.p);
    assert(setenv("KSV_TEST_PREFS", path, 1) == 0);

    int fd[2];
    pair_open(fd);
    assert(ksv_write_frame(fd[0], KSV_OP_LIST_APK, KSV_OK, 9, NULL, 0) == 0);
    assert(shutdown(fd[0], SHUT_WR) == 0);
    handle_ksv_conn(fd[1], "local-test", NULL);
    ksv_frame_t f;
    buf_t pl;
    assert(ksv_read_frame(fd[0], NULL, &f, &pl) == 0);
    assert(f.opcode == KSV_OP_LIST_APK_OK && f.status == KSV_OK && f.request_id == 9);
    int seen = 0;
    for (size_t pos = 0; pos + 3 <= pl.len;) {
        unsigned char tag = pl.p[pos];
        size_t n = ((size_t) pl.p[pos + 1] << 8) | pl.p[pos + 2];
        assert(pos + 3 + n <= pl.len);
        if (tag == KSV_TAG_APK_ENTRY) {
            seen++;
            const unsigned char *q = pl.p + pos + 3;
            size_t qn = n, qpos = 0;
            int certs = 0;
            while (qpos + 3 <= qn) {
                unsigned char t2 = q[qpos];
                size_t l2 = ((size_t) q[qpos + 1] << 8) | q[qpos + 2];
                assert(qpos + 3 + l2 <= qn);
                const unsigned char *v = q + qpos + 3;
                if (t2 == KSV_TAG_KEY)
                    assert(l2 == 4 && !memcmp(v, "apk1", 4));
                else if (t2 == KSV_TAG_LABEL)
                    assert(l2 == 6 && !memcmp(v, "黄金", 6));
                else if (t2 == KSV_TAG_ALG)
                    assert(l2 == 13 && !memcmp(v, "SHA256withRSA", 13));
                else if (t2 == KSV_TAG_CERT) {
                    if (certs == 0) assert(l2 == 3 && !memcmp(v, "\1\2\3", 3));
                    if (certs == 1) assert(l2 == 3 && !memcmp(v, "\4\5\6", 3));
                    certs++;
                }
                qpos += 3 + l2;
            }
            assert(qpos == qn && certs == 2);
        }
        pos += 3 + n;
    }
    assert(seen == 1);
    free(pl.p);
    close(fd[0]);
    close(fd[1]);
    assert(unsetenv("KSV_TEST_PREFS") == 0);
    assert(unlink(path) == 0);
}

static int test_listener(char *name, size_t cap) {
    snprintf(name, cap, "ksv-test-%d-%ld", (int)getpid(), (long)monotonic_ms());
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_un sa; memset(&sa, 0, sizeof sa); sa.sun_family = AF_UNIX;
    size_t n = strlen(name); assert(n + 1 <= sizeof sa.sun_path);
    memcpy(sa.sun_path + 1, name, n);
    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
    assert(bind(fd, (struct sockaddr *)&sa, len) == 0);
    assert(listen(fd, 4) == 0);
    return fd;
}

static void test_bad_callback_then_good(int first_bad_rid) {
    char name[96]; int lfd = test_listener(name, sizeof name);
    pid_t child = fork(); assert(child >= 0);
    if (child == 0) {
        struct sockaddr_un sa; memset(&sa, 0, sizeof sa); sa.sun_family = AF_UNIX;
        memcpy(sa.sun_path + 1, name, strlen(name));
        socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));
        int fd = socket(AF_UNIX, SOCK_STREAM, 0); if (fd < 0 || connect(fd, (struct sockaddr *)&sa, len) != 0) _exit(2);
        if (first_bad_rid) {
            assert(ksv_write_frame(fd, KSV_OP_SIGN_OK, KSV_OK, 41, NULL, 0) == 0);
        } else {
            unsigned char bad[KSV_HDR_LEN] = {'X','S','V',KSV_VERSION,KSV_OP_SIGN_OK};
            assert(write_all(fd, bad, sizeof bad) == 0);
        }
        close(fd);
        fd = socket(AF_UNIX, SOCK_STREAM, 0); if (fd < 0 || connect(fd, (struct sockaddr *)&sa, len) != 0) _exit(3);
        assert(ksv_write_frame(fd, KSV_OP_SIGN_OK, KSV_OK, 42, NULL, 0) == 0);
        close(fd); _exit(0);
    }
    buf_t pl; ksv_frame_t f;
    assert(ksv_recv_app_frame(lfd, getuid(), monotonic_ms() + 2000, 42, &f, &pl) == 0);
    assert(f.request_id == 42 && f.opcode == KSV_OP_SIGN_OK && pl.len == 0);
    free(pl.p); close(lfd);
    int status; assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_total_deadline_and_child_reap(void) {
    char name[96]; int lfd = test_listener(name, sizeof name);
    buf_t pl; ksv_frame_t f;
    int64_t before = monotonic_ms();
    assert(ksv_recv_app_frame(lfd, getuid(), before + 90, 42, &f, &pl) == -1);
    int64_t elapsed = monotonic_ms() - before;
    assert(elapsed >= 70 && elapsed < 500);
    close(lfd);

    pid_t child = fork(); assert(child >= 0);
    if (child == 0) { struct timespec ts = {.tv_sec = 4}; nanosleep(&ts, NULL); _exit(0); }
    before = monotonic_ms(); int status = 0;
    assert(wait_child_until(child, before + 80, &status) == -1);
    elapsed = monotonic_ms() - before;
    assert(elapsed >= 60 && elapsed < 1000);
    assert(waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD);
}

static void test_expired_deadline_does_not_take_free_lock(void) {
    const char *root = getenv("KSV_TEST_ROOT"); assert(root && *root);
    char path[PATH_MAX];
    assert(snprintf(path, sizeof path, "%s/ksv-agent-expired-lock-%d", root, (int)getpid()) < (int)sizeof path);
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600); assert(fd >= 0);
    int64_t expired = monotonic_ms() - 1;
    errno = 0;
    assert(lock_until(fd, expired) == -1 && errno == ETIMEDOUT);
    /* The failed attempt must release/never take the free lock. */
    assert(flock(fd, LOCK_EX | LOCK_NB) == 0);
    assert(flock(fd, LOCK_UN) == 0);
    close(fd);
    assert(unlink(path) == 0);
}

static void test_cross_process_lock(void) {
    const char *root = getenv("KSV_TEST_ROOT"); assert(root && *root);
    char path[PATH_MAX];
    assert(snprintf(path, sizeof path, "%s/ksv-agent-lock-test-%d", root, (int)getpid()) < (int)sizeof path);
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600); assert(fd >= 0);
    assert(flock(fd, LOCK_EX) == 0);
    int ready[2], acquired[2]; assert(pipe(ready) == 0 && pipe(acquired) == 0);
    pid_t child = fork(); assert(child >= 0);
    if (child == 0) {
        close(ready[0]); close(acquired[0]); close(fd);
        int cfd = open(path, O_RDWR | O_CLOEXEC); if (cfd < 0) _exit(2);
        char mark = 'r'; if (write(ready[1], &mark, 1) != 1) _exit(3);
        int64_t began = monotonic_ms();
        if (lock_until(cfd, began + 1500) != 0) _exit(4);
        mark = 'a'; if (write(acquired[1], &mark, 1) != 1) _exit(5);
        (void) flock(cfd, LOCK_UN); close(cfd); _exit(0);
    }
    close(ready[1]); close(acquired[1]);
    char mark;
    assert(read(ready[0], &mark, 1) == 1 && mark == 'r');
    struct timespec pause = {.tv_sec = 0, .tv_nsec = 100 * 1000 * 1000};
    nanosleep(&pause, NULL);
    struct pollfd pfd = {.fd = acquired[0], .events = POLLIN};
    assert(poll(&pfd, 1, 0) == 0);
    assert(flock(fd, LOCK_UN) == 0);
    close(fd);
    assert(read(acquired[0], &mark, 1) == 1 && mark == 'a');
    int status; assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    close(ready[0]); close(acquired[0]);
    assert(unlink(path) == 0);
}

static void test_ksv_call_app_under_sigchld_ignored(void) {
    const char *root = getenv("KSV_TEST_ROOT"); assert(root && *root);
    char lock_path[PATH_MAX];
    assert(snprintf(lock_path, sizeof lock_path, "%s/ksv-agent-sign.lock", root) < (int)sizeof lock_path);
    (void) unlink(lock_path);
    struct sigaction ign, old; memset(&ign, 0, sizeof ign);
    ign.sa_handler = SIG_IGN; sigemptyset(&ign.sa_mask);
    assert(sigaction(SIGCHLD, &ign, &old) == 0);
    int go[2], result_pipe[2]; assert(pipe(go) == 0 && pipe(result_pipe) == 0);
    pid_t worker = fork(); assert(worker >= 0);
    if (worker == 0) {
        close(go[1]); close(result_pipe[0]);
        char start; if (read(go[0], &start, 1) != 1) _exit(2);
        close(go[0]);
        if (worker_sigchld_default() != 0) _exit(3);
        buf_t req; buf_init(&req); ksv_frame_t f; buf_t pl;
        int rc = ksv_call_app(KSV_OP_SIGN, 0x12345678, &req, &f, &pl);
        char result = rc == 0 && f.request_id == 0x12345678 && f.opcode == KSV_OP_SIGN_OK ? 'Y' : 'N';
        free(pl.p);
        if (write(result_pipe[1], &result, 1) != 1) _exit(4);
        _exit(result == 'Y' ? 0 : 5);
    }
    close(go[0]); close(result_pipe[1]);
    assert(sigaction(SIGCHLD, &old, NULL) == 0);
    char start = 'G'; assert(write(go[1], &start, 1) == 1); close(go[1]);
    char result = 0;
    assert(read(result_pipe[0], &result, 1) == 1 && result == 'Y');
    close(result_pipe[0]); int status;
    assert(waitpid(worker, &status, 0) == worker && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(unlink(lock_path) == 0);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "start")) return fake_am(argc, argv);
    signal(SIGPIPE, SIG_IGN);
    alarm(10);
    test_frame_failures();
    test_connection_eof();
    test_storage();
    test_app_response();
    test_list_apk();
    test_bad_callback_then_good(0);
    test_bad_callback_then_good(1);
    test_total_deadline_and_child_reap();
    test_expired_deadline_does_not_take_free_lock();
    test_cross_process_lock();
    test_ksv_call_app_under_sigchld_ignored();
    puts("PASS: callback retry/rid, deadline/reap, expired lock deadline, flock contention, ksv_call_app under inherited SIGCHLD ignore");
    return 0;
}
