#include "martyrdom.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void die_err(const char *ctx, MartyrdomStatus st, MartyrdomError *err) {
    fprintf(stderr, "FAIL [%s]: status=%d msg=%s\n",
            ctx, (int)st, err ? martyrdom_error_message(err) : "(null)");
    if (err) martyrdom_error_free(err);
    exit(1);
}

#define CHECK_OK(ctx, expr)                                                   \
    do {                                                                      \
        MartyrdomError *_err = NULL;                                          \
        MartyrdomStatus _st = (expr);                                         \
        if (_st != MARTYRDOM_STATUS_OK) {                                     \
            die_err((ctx), _st, _err);                                        \
        }                                                                     \
        assert(_err == NULL);                                                 \
    } while (0)

/* Tiny JSON string field extractor for test fixtures: finds "key":"value". */
static int extract_json_string(const char *json, const char *key, char *out, size_t out_cap) {
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\":\"", key);
    const char *p = strstr(json, pattern);
    if (!p) return 0;
    p += strlen(pattern);
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_cap) {
        if (*p == '\\' && p[1]) {
            p++;
        }
        out[i++] = *p++;
    }
    out[i] = '\0';
    return i > 0;
}

static int find_file_id_by_name(const char *files_json, const char *name, char *out, size_t out_cap) {
    char pattern[256];
    snprintf(pattern, sizeof(pattern), "\"name\":\"%s\"", name);
    const char *pos = strstr(files_json, pattern);
    if (!pos) return 0;
    const char *obj_start = pos;
    while (obj_start > files_json && *obj_start != '{') {
        obj_start--;
    }
    return extract_json_string(obj_start, "id", out, out_cap);
}

static void write_bytes_file(const char *path, const uint8_t *data, size_t len) {
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    if (len > 0) {
        assert(fwrite(data, 1, len, f) == len);
    }
    assert(fclose(f) == 0);
}

static void write_text_file(const char *path, const char *text) {
    write_bytes_file(path, (const uint8_t *)text, strlen(text));
}

static uint8_t *read_whole_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    assert(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    assert(sz >= 0);
    assert(fseek(f, 0, SEEK_SET) == 0);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
    assert(buf != NULL);
    if (sz > 0) {
        assert(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
    }
    buf[sz] = 0;
    assert(fclose(f) == 0);
    *out_len = (size_t)sz;
    return buf;
}

static void wait_sources_ready(const MartyrdomCore *core, const char *case_id, size_t expected_ready) {
    for (int i = 0; i < 200; i++) {
        MartyrdomBuffer buf = {0};
        CHECK_OK("list_sources_wait", martyrdom_list_sources(core, case_id, &buf, &_err));
        size_t ready_count = 0;
        const char *p = (const char *)buf.data;
        while ((p = strstr(p, "\"status\":\"ready\"")) != NULL) {
            ready_count++;
            p += 16;
        }
        martyrdom_buffer_free(buf);
        if (ready_count >= expected_ready) {
            return;
        }
        usleep(50000);
    }
    fprintf(stderr, "FAIL: sources did not reach ready count %zu\n", expected_ready);
    exit(1);
}

typedef struct EventCounter {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int count;
    int saw_case_notice;
} EventCounter;

static void on_event(const uint8_t *json, size_t len, void *user_data) {
    EventCounter *ec = (EventCounter *)user_data;
    assert(json != NULL);
    assert(len > 0);
    assert(json[len] == '\0');
    pthread_mutex_lock(&ec->mu);
    ec->count += 1;
    if (strstr((const char *)json, "case.notice") != NULL) {
        ec->saw_case_notice = 1;
    }
    pthread_cond_broadcast(&ec->cv);
    pthread_mutex_unlock(&ec->mu);
}

typedef struct ExtractProgressState {
    int calls;
    uint64_t last_bytes;
    uint64_t last_files;
    uint64_t last_folders;
} ExtractProgressState;

static void on_extract_progress(uint64_t bytes, uint64_t files, uint64_t folders, void *user_data) {
    ExtractProgressState *st = (ExtractProgressState *)user_data;
    st->calls += 1;
    st->last_bytes = bytes;
    st->last_files = files;
    st->last_folders = folders;
}

static const uint8_t TINY_PNG_1X1[70] = {
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00,
    0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0xf0,
    0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x89, 0x99, 0x3d, 0x1d, 0x00, 0x00,
    0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
};

static void write_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
    dst[2] = (uint8_t)((v >> 16) & 0xffu);
    dst[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void write_u64_le(uint8_t *dst, uint64_t v) {
    write_u32_le(dst, (uint32_t)(v & 0xffffffffu));
    write_u32_le(dst + 4, (uint32_t)(v >> 32));
}

static void write_u32_be(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24) & 0xffu);
    dst[1] = (uint8_t)((v >> 16) & 0xffu);
    dst[2] = (uint8_t)((v >> 8) & 0xffu);
    dst[3] = (uint8_t)(v & 0xffu);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <workspace_dir> <evidence_dir> <techniques_root> [disk_image_path]\n", argv[0]);
        return 2;
    }
    const char *workspace_dir = argv[1];
    const char *evidence_dir = argv[2];
    const char *techniques_root = argv[3];
    const char *disk_image_path = (argc >= 5 && argv[4][0] != '\0') ? argv[4] : NULL;

    /* Prepare extra workbench fixture files inside evidence_dir */
    char path_buf[2048];
    snprintf(path_buf, sizeof(path_buf), "%s/page.html", evidence_dir);
    write_text_file(path_buf, "<!doctype html><h1>Safe HTML Source</h1><script>alert(1)</script>");

    snprintf(path_buf, sizeof(path_buf), "%s/notes.md", evidence_dir);
    write_text_file(path_buf, "# Case Notes\n\n- Inspect evidence carefully\n- Verify hashes\n");

    snprintf(path_buf, sizeof(path_buf), "%s/tiny.png", evidence_dir);
    write_bytes_file(path_buf, TINY_PNG_1X1, sizeof(TINY_PNG_1X1));

    snprintf(path_buf, sizeof(path_buf), "%s/WifiConfigStore.xml", evidence_dir);
    write_text_file(
        path_buf,
        "<List><Network>"
        "<string name=\"SSID\">TestNet</string>"
        "<string name=\"PreSharedKey\">secret-omitted</string>"
        "</Network></List>");

    /* Create a second evidence directory for snapshot comparison */
    char evidence_dir_b[1024];
    snprintf(evidence_dir_b, sizeof(evidence_dir_b), "%s_b", evidence_dir);
    mkdir(evidence_dir_b, 0700);
    snprintf(path_buf, sizeof(path_buf), "%s/hello.txt", evidence_dir_b);
    write_text_file(path_buf, "Martyrdom ABI fixture modified in snapshot B");
    snprintf(path_buf, sizeof(path_buf), "%s/added.txt", evidence_dir_b);
    write_text_file(path_buf, "Brand new file in snapshot B");

    /* 1. Version, error code names & capabilities */
    assert(martyrdom_abi_version() == MARTYRDOM_ABI_VERSION);
    assert(martyrdom_version() != NULL && strlen(martyrdom_version()) > 0);
    assert(strcmp(martyrdom_error_code_name(MARTYRDOM_STATUS_OK), "ok") == 0);
    assert(strcmp(martyrdom_error_code_name(MARTYRDOM_STATUS_INVALID_ARGUMENT), "invalid_argument") == 0);
    assert(strcmp(martyrdom_error_code_name(MARTYRDOM_STATUS_CANCELED), "canceled") == 0);
    assert(strcmp(martyrdom_error_code_name(MARTYRDOM_STATUS_PANIC), "panic") == 0);
    assert(strcmp(martyrdom_error_code_name(MARTYRDOM_STATUS_FORBIDDEN), "forbidden") == 0);
    uint64_t caps = martyrdom_capabilities();
    assert((caps & MARTYRDOM_CAP_COORDINATOR) != 0);
    assert((caps & MARTYRDOM_CAP_SECRETS) != 0);
    assert((caps & MARTYRDOM_CAP_EVENTS) != 0);
    assert((caps & MARTYRDOM_CAP_REGISTRY) != 0);
    assert((caps & MARTYRDOM_CAP_ACCOUNTS) != 0);
    assert((caps & MARTYRDOM_CAP_WORKBENCH) != 0);
    assert((caps & MARTYRDOM_CAP_LIVE_SESSION) != 0);

    /* 1b. Live session validation errors & NULL free */
    martyrdom_session_free(NULL);
    MartyrdomSession *bad_session = NULL;
    MartyrdomError *sess_err = NULL;
    assert(martyrdom_session_connect(0, "", &bad_session, &sess_err) == MARTYRDOM_STATUS_INVALID_ARGUMENT);
    assert(bad_session == NULL && sess_err != NULL);
    martyrdom_error_free(sess_err);
    sess_err = NULL;
    assert(martyrdom_session_connect(12345, "not-a-64-char-hex-token", &bad_session, &sess_err) == MARTYRDOM_STATUS_INVALID_ARGUMENT);
    assert(bad_session == NULL && sess_err != NULL);
    martyrdom_error_free(sess_err);
    sess_err = NULL;
    assert(martyrdom_session_connect(12345, NULL, &bad_session, &sess_err) == MARTYRDOM_STATUS_INVALID_ARGUMENT);
    assert(bad_session == NULL && sess_err != NULL);
    martyrdom_error_free(sess_err);
    sess_err = NULL;
    assert(martyrdom_session_connect(12345, "0000000000000000000000000000000000000000000000000000000000000000", NULL, &sess_err) == MARTYRDOM_STATUS_INVALID_ARGUMENT);
    assert(sess_err != NULL);
    martyrdom_error_free(sess_err);
    sess_err = NULL;

    /* 2. Null-pointer & error accessors */
    MartyrdomError *err = NULL;
    MartyrdomBuffer buf = {0};
    MartyrdomStatus st = martyrdom_list_cases(NULL, &buf, &err);
    assert(st == MARTYRDOM_STATUS_INVALID_ARGUMENT);
    assert(err != NULL);
    assert(martyrdom_error_code(err) == MARTYRDOM_STATUS_INVALID_ARGUMENT);
    assert(martyrdom_error_message(err) != NULL && strlen(martyrdom_error_message(err)) > 0);
    martyrdom_error_free(err);
    err = NULL;
    assert(martyrdom_error_code(NULL) == MARTYRDOM_STATUS_OK);
    assert(martyrdom_error_message(NULL) == NULL);

    /* 3. Cancel token lifecycle */
    MartyrdomCancelToken *cancel = martyrdom_cancel_token_new();
    assert(cancel != NULL);
    assert(!martyrdom_cancel_token_is_canceled(cancel));
    martyrdom_cancel_token_cancel(cancel);
    assert(martyrdom_cancel_token_is_canceled(cancel));
    martyrdom_cancel_token_free(cancel);

    /* 4. Browse filesystem (stateless) */
    CHECK_OK("browse_filesystem", martyrdom_browse_filesystem(evidence_dir, "directory", &buf, &_err));
    assert(buf.data != NULL && strstr((const char *)buf.data, "currentPath") != NULL);
    martyrdom_buffer_free(buf);

    /* 5. Open core with explicit JSON config */
    char config_json[2048];
    snprintf(config_json, sizeof(config_json),
             "{\"dataDir\":\"%s\",\"techniqueRoot\":\"%s\",\"techniqueDevRoot\":\"\"}",
             workspace_dir, techniques_root);
    MartyrdomCore *core = NULL;
    CHECK_OK("core_open", martyrdom_core_open(config_json, &core, &_err));
    assert(core != NULL);

    /* Exclusive workspace lock must reject second open on same workspace */
    MartyrdomCore *core2 = NULL;
    st = martyrdom_core_open(config_json, &core2, &err);
    assert(st == MARTYRDOM_STATUS_CONFLICT);
    assert(core2 == NULL && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* Open second independent core via env in a separate directory */
    char ws2[1024];
    snprintf(ws2, sizeof(ws2), "%s_env", workspace_dir);
    setenv("MARTYRDOM_DATA_DIR", ws2, 1);
    setenv("MARTYRDOM_TECHNIQUE_ROOT", techniques_root, 1);
    setenv("MARTYRDOM_TECHNIQUE_DEV_ROOT", "", 1);
    MartyrdomCore *env_core = NULL;
    CHECK_OK("core_open_env", martyrdom_core_open_env(&env_core, &_err));
    assert(env_core != NULL);
    martyrdom_core_free(env_core);

    /* 6. Health, runtime diagnostics, deletion capabilities, techniques */
    CHECK_OK("health", martyrdom_health(core, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"status\":\"ok\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("runtime_diagnostics", martyrdom_runtime_diagnostics(core, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"optionalTools\"") != NULL);
    assert(strstr((const char *)buf.data, "\"techniqueCount\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("memory_symbol_root", martyrdom_memory_symbol_root(&buf, &_err));
    assert(buf.len > 0);
    martyrdom_buffer_free(buf);

    CHECK_OK("deletion_capabilities", martyrdom_deletion_capabilities(core, &buf, &_err));
    assert(strstr((const char *)buf.data, "deleteCases") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("list_techniques", martyrdom_list_techniques(core, &buf, &_err));
    assert(buf.len > 2 && buf.data[0] == '[');
    martyrdom_buffer_free(buf);

    /* 7. Subscribe to live events before creating a case */
    EventCounter counter;
    pthread_mutex_init(&counter.mu, NULL);
    pthread_cond_init(&counter.cv, NULL);
    counter.count = 0;
    counter.saw_case_notice = 0;

    MartyrdomSubscription *sub = NULL;
    CHECK_OK("subscribe_events", martyrdom_subscribe_events(core, NULL, on_event, &counter, &sub, &_err));
    assert(sub != NULL);

    /* Open pull-based EventStream alongside callback subscription */
    MartyrdomEventStream *ev_stream = NULL;
    CHECK_OK("event_stream_open", martyrdom_event_stream_open(core, NULL, 64, &ev_stream, &_err));
    assert(ev_stream != NULL);
    bool stream_has_ev = true;
    bool stream_closed = true;
    CHECK_OK("event_stream_next_empty", martyrdom_event_stream_next(ev_stream, 0, &stream_has_ev, &stream_closed, &buf, &_err));
    assert(!stream_has_ev && !stream_closed);
    martyrdom_buffer_free(buf);

    /* 8. Case CRUD: create, list, get, update, audit events */
    CHECK_OK("create_case", martyrdom_create_case(
        core,
        "{\"name\":\"C ABI Case\",\"number\":\"ABI-001\",\"examiner\":\"Tester\",\"description\":\"C99 verification\"}",
        &buf, &_err));
    char case_id[128] = {0};
    char updated_at[128] = {0};
    assert(extract_json_string((const char *)buf.data, "id", case_id, sizeof(case_id)));
    assert(extract_json_string((const char *)buf.data, "updatedAt", updated_at, sizeof(updated_at)));
    martyrdom_buffer_free(buf);

    CHECK_OK("list_cases", martyrdom_list_cases(core, &buf, &_err));
    assert(strstr((const char *)buf.data, case_id) != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("get_case", martyrdom_get_case(core, case_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "C ABI Case") != NULL);
    martyrdom_buffer_free(buf);

    char update_req[512];
    snprintf(update_req, sizeof(update_req),
             "{\"updatedAt\":\"%s\",\"name\":\"C ABI Case Renamed\"}", updated_at);
    CHECK_OK("update_case", martyrdom_update_case(core, case_id, update_req, &buf, &_err));
    assert(strstr((const char *)buf.data, "C ABI Case Renamed") != NULL);
    martyrdom_buffer_free(buf);

    /* Wait briefly for live event delivery */
    pthread_mutex_lock(&counter.mu);
    for (int i = 0; i < 40 && !counter.saw_case_notice; i++) {
        pthread_mutex_unlock(&counter.mu);
        usleep(25000);
        pthread_mutex_lock(&counter.mu);
    }
    assert(counter.saw_case_notice == 1);
    pthread_mutex_unlock(&counter.mu);

    /* Unsubscribe must join cleanly */
    martyrdom_subscription_free(sub);
    sub = NULL;

    /* Pull live event from EventStream */
    int pulled_notice = 0;
    for (int i = 0; i < 40 && !pulled_notice; i++) {
        CHECK_OK("event_stream_next", martyrdom_event_stream_next(ev_stream, 50, &stream_has_ev, &stream_closed, &buf, &_err));
        assert(!stream_closed);
        if (stream_has_ev) {
            assert(buf.data != NULL && buf.len > 0);
            if (strstr((const char *)buf.data, "case.notice") != NULL) {
                pulled_notice = 1;
            }
            martyrdom_buffer_free(buf);
        }
    }
    assert(pulled_notice == 1);
    assert(martyrdom_event_stream_dropped(ev_stream) == 0);
    martyrdom_event_stream_free(ev_stream);
    ev_stream = NULL;

    /* Event replay & audit events */
    CHECK_OK("recent_events", martyrdom_recent_events(core, case_id, 50, &buf, &_err));
    assert(strstr((const char *)buf.data, "case.notice") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("list_events_after", martyrdom_list_events_after(core, case_id, 0, 50, &buf, &_err));
    assert(buf.data[0] == '[');
    martyrdom_buffer_free(buf);

    CHECK_OK("list_audit_events", martyrdom_list_audit_events(core, case_id, 50, &buf, &_err));
    assert(buf.data[0] == '[');
    martyrdom_buffer_free(buf);

    /* 9. Secret bag exercises + strict rejection of secrets in JSON */
    MartyrdomSecretBag *bag = martyrdom_secret_bag_new();
    assert(bag != NULL);
    const char *pw = "ephemeral-pass";
    const char *hex_key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    CHECK_OK("bag_bitlocker", martyrdom_secret_bag_set_bitlocker_unlock(bag, "vol:1", (const uint8_t *)"123456-123456-123456-123456-123456-123456-123456-123456", 55, &_err));
    CHECK_OK("bag_analysis", martyrdom_secret_bag_add_analysis_secret(bag, "org.martyrdom.aes.recovery", "keyHex", MARTYRDOM_SECRET_RAW_KEY_HEX, (const uint8_t *)hex_key, 64, &_err));
    CHECK_OK("bag_firefox", martyrdom_secret_bag_set_firefox_primary_password(bag, (const uint8_t *)pw, strlen(pw), &_err));
    CHECK_OK("bag_chrom_pw", martyrdom_secret_bag_set_chromium_safe_storage_password(bag, (const uint8_t *)pw, strlen(pw), &_err));
    CHECK_OK("bag_chrom_key", martyrdom_secret_bag_set_chromium_master_key_hex(bag, (const uint8_t *)hex_key, 64, &_err));
    CHECK_OK("bag_elec_pw", martyrdom_secret_bag_set_electron_safe_storage_password(bag, (const uint8_t *)pw, strlen(pw), &_err));
    CHECK_OK("bag_elec_key", martyrdom_secret_bag_set_electron_master_key_hex(bag, (const uint8_t *)hex_key, 64, &_err));
    martyrdom_secret_bag_clear(bag);
    martyrdom_secret_bag_free(bag);

    /* Reject plaintext secret embedded in JSON */
    char bad_src_json[1024];
    snprintf(bad_src_json, sizeof(bad_src_json),
             "{\"name\":\"Bad\",\"path\":\"%s\",\"kind\":\"disk-image\",\"bitlockerUnlock\":{\"volumeObjectId\":\"vol:1\",\"recoveryPassword\":\"secret\"}}",
             evidence_dir);
    st = martyrdom_create_source(core, case_id, bad_src_json, NULL, &buf, &err);
    assert(st == MARTYRDOM_STATUS_BAD_REQUEST && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* 10. Create directory data sources A & B (+ optional disk image) */
    char src_req[2048];
    snprintf(src_req, sizeof(src_req),
             "{\"name\":\"Fixture Dir\",\"path\":\"%s\",\"kind\":\"directory\",\"techniqueIds\":[]}",
             evidence_dir);
    CHECK_OK("create_source", martyrdom_create_source(core, case_id, src_req, NULL, &buf, &_err));
    char source_id[128] = {0};
    assert(extract_json_string((const char *)buf.data, "id", source_id, sizeof(source_id)));
    martyrdom_buffer_free(buf);

    snprintf(src_req, sizeof(src_req),
             "{\"name\":\"Fixture Dir B\",\"path\":\"%s\",\"kind\":\"directory\",\"techniqueIds\":[]}",
             evidence_dir_b);
    CHECK_OK("create_source_b", martyrdom_create_source(core, case_id, src_req, NULL, &buf, &_err));
    char source_b_id[128] = {0};
    assert(extract_json_string((const char *)buf.data, "id", source_b_id, sizeof(source_b_id)));
    martyrdom_buffer_free(buf);

    size_t expected_sources = 2;
    char disk_source_id[128] = {0};
    if (disk_image_path != NULL) {
        snprintf(src_req, sizeof(src_req),
                 "{\"name\":\"Fixture FAT Disk\",\"path\":\"%s\",\"kind\":\"disk-image\",\"techniqueIds\":[]}",
                 disk_image_path);
        CHECK_OK("create_disk_source", martyrdom_create_source(core, case_id, src_req, NULL, &buf, &_err));
        assert(extract_json_string((const char *)buf.data, "id", disk_source_id, sizeof(disk_source_id)));
        martyrdom_buffer_free(buf);
        expected_sources = 3;
    }

    wait_sources_ready(core, case_id, expected_sources);

    /* 11. Export destination check */
    char safe_export[1024];
    snprintf(safe_export, sizeof(safe_export), "%s/out.bin", workspace_dir);
    CHECK_OK("export_destination", martyrdom_export_destination(core, safe_export, &buf, &_err));
    assert(buf.len > 0);
    martyrdom_buffer_free(buf);

    /* 12. Source O(1) lookup, summary, hierarchy, files, content range, strings */
    CHECK_OK("get_source", martyrdom_get_source(core, case_id, source_id, &buf, &_err));
    assert(strstr((const char *)buf.data, source_id) != NULL);
    assert(strstr((const char *)buf.data, "Fixture Dir") != NULL);
    martyrdom_buffer_free(buf);

    st = martyrdom_memory_platform(core, case_id, source_id, &buf, &err);
    assert(st == MARTYRDOM_STATUS_CONFLICT && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    CHECK_OK("source_summary", martyrdom_source_summary(core, case_id, source_id, 10, &buf, &_err));
    assert(strstr((const char *)buf.data, source_id) != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("source_file_roots", martyrdom_source_file_roots(core, case_id, source_id, NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "items") != NULL);
    char dir_id[256] = {0};
    const char *dir_kind = strstr((const char *)buf.data, "\"kind\":\"directory\"");
    assert(dir_kind != NULL);
    const char *dir_start = dir_kind;
    while (dir_start > (const char *)buf.data && *dir_start != '{') dir_start--;
    assert(extract_json_string(dir_start, "id", dir_id, sizeof(dir_id)));
    martyrdom_buffer_free(buf);

    char list_src_q[256];
    snprintf(list_src_q, sizeof(list_src_q), "{\"dataSourceId\":\"%s\",\"limit\":100}", source_id);
    CHECK_OK("list_files", martyrdom_list_files(core, case_id, list_src_q, &buf, &_err));
    assert(strstr((const char *)buf.data, "hello.txt") != NULL);
    char file_id[256] = {0};
    char html_file_id[256] = {0};
    char notes_file_id[256] = {0};
    char png_file_id[256] = {0};
    char wifi_file_id[256] = {0};
    char db_file_id[256] = {0};
    assert(find_file_id_by_name((const char *)buf.data, "hello.txt", file_id, sizeof(file_id)));
    assert(find_file_id_by_name((const char *)buf.data, "page.html", html_file_id, sizeof(html_file_id)));
    assert(find_file_id_by_name((const char *)buf.data, "notes.md", notes_file_id, sizeof(notes_file_id)));
    assert(find_file_id_by_name((const char *)buf.data, "tiny.png", png_file_id, sizeof(png_file_id)));
    assert(find_file_id_by_name((const char *)buf.data, "WifiConfigStore.xml", wifi_file_id, sizeof(wifi_file_id)));
    int has_sample_db = find_file_id_by_name((const char *)buf.data, "sample.db", db_file_id, sizeof(db_file_id));

    /* O(1) direct file lookup */
    MartyrdomBuffer one_file_buf = {0};
    CHECK_OK("get_file", martyrdom_get_file(core, case_id, file_id, &one_file_buf, &_err));
    assert(strstr((const char *)one_file_buf.data, file_id) != NULL);
    assert(strstr((const char *)one_file_buf.data, "hello.txt") != NULL);
    martyrdom_buffer_free(one_file_buf);

    /* Copy single file JSON object for martyrdom_is_image_slack */
    const char *hello_pos = strstr((const char *)buf.data, "\"name\":\"hello.txt\"");
    assert(hello_pos != NULL);
    const char *obj_start = hello_pos;
    while (obj_start > (const char *)buf.data && *obj_start != '{') obj_start--;
    const char *obj_end = strchr(hello_pos, '}');
    assert(obj_end != NULL);
    size_t obj_len = (size_t)(obj_end - obj_start + 1);
    char *file_obj_json = (char *)malloc(obj_len + 1);
    memcpy(file_obj_json, obj_start, obj_len);
    file_obj_json[obj_len] = '\0';
    martyrdom_buffer_free(buf);

    bool is_slack = true;
    CHECK_OK("is_image_slack", martyrdom_is_image_slack(core, case_id, file_obj_json, &is_slack, &_err));
    assert(is_slack == false);
    free(file_obj_json);

    /* File children on directory returns children; on regular file rejects with BAD_REQUEST */
    CHECK_OK("file_children_dir", martyrdom_file_children(core, case_id, source_id, dir_id, NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "items") != NULL);
    assert(strstr((const char *)buf.data, "hello.txt") != NULL || strstr((const char *)buf.data, "nested.txt") != NULL);
    martyrdom_buffer_free(buf);

    st = martyrdom_file_children(core, case_id, source_id, file_id, NULL, &buf, &err);
    assert(st == MARTYRDOM_STATUS_BAD_REQUEST && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* Read file range */
    MartyrdomContentSlice slice = {0};
    CHECK_OK("read_file_range", martyrdom_read_file_range(core, case_id, file_id, 0, 1024, &slice, &_err));
    assert(slice.bytes.len > 0);
    assert(memcmp(slice.bytes.data, "Martyrdom ABI fixture", 21) == 0);
    assert(slice.mime_type.len > 0);
    martyrdom_content_slice_free(slice);

    /* Read strings page */
    CHECK_OK("read_strings_page", martyrdom_read_strings_page(core, case_id, file_id, "{\"minimumLength\":4}", NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "Martyrdom ABI fixture") != NULL);
    martyrdom_buffer_free(buf);

    /* 13. Jobs, technique runs, coverage, progress, progress snapshot */
    CHECK_OK("list_jobs", martyrdom_list_jobs(core, case_id, &buf, &_err));
    assert(buf.data[0] == '[');
    martyrdom_buffer_free(buf);

    CHECK_OK("list_technique_runs", martyrdom_list_technique_runs(core, case_id, source_id, &buf, &_err));
    assert(buf.data[0] == '[');
    martyrdom_buffer_free(buf);

    CHECK_OK("technique_coverage", martyrdom_technique_coverage(core, case_id, &buf, &_err));
    assert(buf.data[0] == '[');
    martyrdom_buffer_free(buf);

    CHECK_OK("analysis_progress", martyrdom_analysis_progress(core, case_id, source_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "jobs") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("analysis_progress_snapshot", martyrdom_analysis_progress_snapshot(core, case_id, source_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "aggregate") != NULL);
    martyrdom_buffer_free(buf);

    /* Analysis validation error paths */
    st = martyrdom_start_analysis(core, case_id, source_id, "{\"firefoxPrimaryPassword\":\"oops\"}", NULL, &buf, &err);
    assert(st == MARTYRDOM_STATUS_BAD_REQUEST && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    st = martyrdom_start_memory_analysis(core, case_id, source_id, "{\"techniqueIds\":[]}", "{}", NULL, &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    st = martyrdom_cancel_analysis_job(core, case_id, source_id, "missing-job", &buf, &err);
    assert(st == MARTYRDOM_STATUS_NOT_FOUND && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    st = martyrdom_retry_analysis_job(core, case_id, source_id, "missing-job", &buf, &err);
    assert(st == MARTYRDOM_STATUS_NOT_FOUND && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* BitLocker probe & memory source error paths */
    st = martyrdom_probe_bitlocker_source(core, evidence_dir, &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    st = martyrdom_create_memory_source(core, case_id, "{\"name\":\"Mem\",\"path\":\"/nonexistent/mem.raw\",\"kind\":\"memory\"}", "{}", &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    st = martyrdom_verified_memory_path(core, case_id, source_id, &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* 14. Artifacts, facets, taxonomy, file types, email clients, web tree, nav presence, reveal/favicon */
    CHECK_OK("list_artifacts", martyrdom_list_artifacts(core, case_id, NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "items") != NULL);
    martyrdom_buffer_free(buf);

    st = martyrdom_get_artifact(core, case_id, "missing-artifact", &buf, &err);
    assert(st == MARTYRDOM_STATUS_NOT_FOUND && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    CHECK_OK("artifact_facets", martyrdom_artifact_facets(core, case_id, source_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "declared") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("artifact_taxonomy", martyrdom_artifact_taxonomy(core, case_id, source_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"categories\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("plan_technique_selection_defaults", martyrdom_plan_technique_selection(
        core, case_id, source_id, "directory", "{\"preset\":\"defaults\"}", &buf, &_err));
    assert(strstr((const char *)buf.data, "\"sourceKind\":\"directory\"") != NULL);
    assert(strstr((const char *)buf.data, "\"runnable\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("plan_technique_selection_missing", martyrdom_plan_technique_selection(
        core, case_id, source_id, "directory", "{\"preset\":\"missing\"}", &buf, &_err));
    assert(strstr((const char *)buf.data, "\"runnable\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("plan_technique_selection_custom", martyrdom_plan_technique_selection(
        core, NULL, NULL, "directory", "{\"selection\":[\"org.martyrdom.nonexistent\"]}", &buf, &_err));
    assert(strstr((const char *)buf.data, "org.martyrdom.nonexistent") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("file_type_facets", martyrdom_file_type_facets(core, case_id, source_id, NULL, 50, &buf, &_err));
    assert(strstr((const char *)buf.data, "items") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("email_clients", martyrdom_email_clients(core, case_id, source_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "clients") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("web_artifact_tree", martyrdom_web_artifact_tree(core, case_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "profiles") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("navigation_presence", martyrdom_navigation_presence(core, case_id, source_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"files\":true") != NULL);
    martyrdom_buffer_free(buf);

    st = martyrdom_artifact_source_file(core, case_id, source_id, "missing-artifact", &buf, &err);
    assert(st == MARTYRDOM_STATUS_NOT_FOUND && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    MartyrdomSecretBuffer sec_buf = {0};
    st = martyrdom_reveal_artifact_secret(core, case_id, source_id, "missing-artifact", "/attributes/secret", &sec_buf, &err);
    assert(st == MARTYRDOM_STATUS_NOT_FOUND && err != NULL);
    martyrdom_error_free(err);
    err = NULL;
    martyrdom_secret_buffer_free(sec_buf);

    st = martyrdom_favicon_png(core, case_id, "missing-artifact", &buf, &err);
    assert(st == MARTYRDOM_STATUS_NOT_FOUND && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* 15. Registry endpoints */
    CHECK_OK("registry_candidates", martyrdom_registry_hive_candidates(core, case_id, source_id, NULL, 50, &buf, &_err));
    assert(strstr((const char *)buf.data, "items") != NULL);
    martyrdom_buffer_free(buf);

    char locator_json[1024];
    snprintf(locator_json, sizeof(locator_json),
             "{\"caseId\":\"%s\",\"dataSourceId\":\"%s\",\"fileId\":\"%s\"}",
             case_id, source_id, file_id);
    CHECK_OK("registry_file", martyrdom_registry_file(core, locator_json, &buf, &_err));
    assert(strstr((const char *)buf.data, file_id) != NULL);
    martyrdom_buffer_free(buf);

    MartyrdomCancelToken *reg_cancel = martyrdom_cancel_token_new();
    st = martyrdom_open_registry_hive(core, locator_json, reg_cancel, &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    char reg_keys_req[1536];
    snprintf(reg_keys_req, sizeof(reg_keys_req), "{\"locator\":%s,\"parentPath\":\"\"}", locator_json);
    st = martyrdom_registry_subkeys(core, reg_keys_req, reg_cancel, &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    char reg_vals_req[1536];
    snprintf(reg_vals_req, sizeof(reg_vals_req), "{\"locator\":%s,\"keyPath\":\"\"}", locator_json);
    st = martyrdom_registry_values(core, reg_vals_req, reg_cancel, &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    char reg_search_req[1536];
    snprintf(reg_search_req, sizeof(reg_search_req), "{\"locator\":%s,\"query\":\"test\",\"scope\":\"all\"}", locator_json);
    st = martyrdom_registry_search(core, reg_search_req, reg_cancel, &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;
    martyrdom_cancel_token_free(reg_cancel);

    /* 16. Accounts & credentials */
    CHECK_OK("search_accounts", martyrdom_search_accounts(core, case_id, source_id, NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "items") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("get_account", martyrdom_get_account(core, case_id, source_id, "missing-acct", &buf, &_err));
    assert(strcmp((const char *)buf.data, "null") == 0);
    martyrdom_buffer_free(buf);

    st = martyrdom_list_account_attributes(core, case_id, source_id, "{\"accountId\":\"missing-acct\"}", &buf, &err);
    assert(st == MARTYRDOM_STATUS_NOT_FOUND && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    st = martyrdom_list_account_associations(core, case_id, source_id, "{\"accountId\":\"missing-acct\"}", &buf, &err);
    assert(st == MARTYRDOM_STATUS_NOT_FOUND && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    st = martyrdom_list_account_credentials(core, case_id, source_id, "{\"accountId\":\"missing-acct\"}", &buf, &err);
    assert(st == MARTYRDOM_STATUS_NOT_FOUND && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    CHECK_OK("get_account_credential", martyrdom_get_account_credential(core, case_id, source_id, "missing-acct", "missing-cred", &sec_buf, &_err));
    assert(strcmp((const char *)sec_buf.data, "null") == 0);
    martyrdom_secret_buffer_free(sec_buf);

    /* ========================================================================
     * 17. Workbench: Extraction & Hex Search (2)
     * ======================================================================== */
    char extract_dest[1024];
    snprintf(extract_dest, sizeof(extract_dest), "%s_extract", workspace_dir);
    mkdir(extract_dest, 0700);

    /* Directory sources must be rejected for extraction with UNAVAILABLE */
    st = martyrdom_extract_file(core, case_id, file_id, extract_dest, 0, NULL, NULL, NULL, &buf, &err);
    assert(st == MARTYRDOM_STATUS_UNAVAILABLE && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* Pre-canceled extract_file must immediately return CANCELED */
    MartyrdomCancelToken *pre_cancel = martyrdom_cancel_token_new();
    martyrdom_cancel_token_cancel(pre_cancel);
    st = martyrdom_extract_file(core, case_id, file_id, extract_dest, 0, pre_cancel, NULL, NULL, &buf, &err);
    assert(st == MARTYRDOM_STATUS_CANCELED && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* Real disk-image extraction with progress callback when FAT image is provided */
    if (disk_source_id[0] != '\0') {
        char disk_files_q[256];
        snprintf(disk_files_q, sizeof(disk_files_q), "{\"dataSourceId\":\"%s\",\"limit\":100}", disk_source_id);
        CHECK_OK("list_disk_files", martyrdom_list_files(core, case_id, disk_files_q, &buf, &_err));
        char disk_file_id[256] = {0};
        assert(find_file_id_by_name((const char *)buf.data, "PAYLOAD.TXT", disk_file_id, sizeof(disk_file_id))
            || find_file_id_by_name((const char *)buf.data, "payload.txt", disk_file_id, sizeof(disk_file_id)));
        martyrdom_buffer_free(buf);

        MartyrdomCancelToken *ext_cancel = martyrdom_cancel_token_new();
        ExtractProgressState prog = {0};
        CHECK_OK("extract_file", martyrdom_extract_file(
            core, case_id, disk_file_id, extract_dest, 0, ext_cancel, on_extract_progress, &prog, &buf, &_err));
        assert(strstr((const char *)buf.data, "\"files\":1") != NULL);
        assert(prog.calls >= 1);
        assert(prog.last_bytes > 0);
        assert(prog.last_files == 1);
        martyrdom_buffer_free(buf);
        martyrdom_cancel_token_free(ext_cancel);
    }

    /* Hex search (text mode and hex mode) */
    CHECK_OK("hex_search_text", martyrdom_hex_search_file(
        core, case_id, file_id, "{\"query\":\"ABI fixture\",\"mode\":\"text\",\"startOffset\":0,\"maxMatches\":8}", NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"start\":10") != NULL);
    martyrdom_buffer_free(buf);

    MartyrdomCancelToken *hex_cancel = martyrdom_cancel_token_new();
    CHECK_OK("hex_search_hex", martyrdom_hex_search_file(
        core, case_id, file_id, "{\"query\":\"hex: 61 72 74 79\",\"maxMatches\":4}", hex_cancel, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"start\":1") != NULL);
    assert(strstr((const char *)buf.data, "\"end\":4") != NULL);
    martyrdom_buffer_free(buf);
    martyrdom_cancel_token_free(hex_cancel);

    /* ========================================================================
     * 18. Workbench: Previews & Classifiers (8)
     * ======================================================================== */
    CHECK_OK("classify_png", martyrdom_classify_file("image/png", "photo.png", &buf, &_err));
    assert(strstr((const char *)buf.data, "\"viewerKind\":\"image\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("classify_sqlite", martyrdom_classify_file("application/x-sqlite3", "sample.db", &buf, &_err));
    assert(strstr((const char *)buf.data, "\"viewerKind\":\"sqlite\"") != NULL);
    assert(strstr((const char *)buf.data, "\"structuredKind\":\"sqlite\"") != NULL);
    martyrdom_buffer_free(buf);

    /* Safe HTML source preview */
    MartyrdomSafePreview preview = {0};
    CHECK_OK("decode_safe_preview_html", martyrdom_decode_safe_preview(core, case_id, html_file_id, 0, &preview, &_err));
    assert(preview.kind == MARTYRDOM_PREVIEW_HTML_SOURCE);
    assert(preview.width == 0 && preview.height == 0);
    assert(preview.data.len > 0);
    assert(strstr((const char *)preview.data.data, "Safe HTML Source") != NULL);
    martyrdom_safe_preview_free(preview);

    /* Safe RGBA image preview */
    memset(&preview, 0, sizeof(preview));
    CHECK_OK("decode_safe_preview_png", martyrdom_decode_safe_preview(core, case_id, png_file_id, 0, &preview, &_err));
    assert(preview.kind == MARTYRDOM_PREVIEW_IMAGE_RGBA);
    assert(preview.width == 1 && preview.height == 1);
    assert(preview.data.len == 4);
    assert(preview.data.data[0] == 255 && preview.data.data[1] == 0 && preview.data.data[2] == 0 && preview.data.data[3] == 255);
    martyrdom_safe_preview_free(preview);

    /* Structured preview + direct SQLite preview */
    if (has_sample_db) {
        CHECK_OK("structured_preview_db", martyrdom_structured_preview(core, case_id, db_file_id, 0, &buf, &_err));
        assert(strstr((const char *)buf.data, "\"kind\":\"sqlite\"") != NULL);
        assert(strstr((const char *)buf.data, "items") != NULL);
        martyrdom_buffer_free(buf);

        snprintf(path_buf, sizeof(path_buf), "%s/sample.db", evidence_dir);
        size_t db_len = 0;
        uint8_t *db_bytes = read_whole_file(path_buf, &db_len);
        CHECK_OK("parse_sqlite_preview", martyrdom_parse_sqlite_preview(db_bytes, db_len, &buf, &_err));
        assert(strstr((const char *)buf.data, "items") != NULL);
        martyrdom_buffer_free(buf);
        free(db_bytes);
    } else {
        st = martyrdom_structured_preview(core, case_id, file_id, 0, &buf, &err);
        assert((st == MARTYRDOM_STATUS_UNAVAILABLE || st == MARTYRDOM_STATUS_BAD_REQUEST) && err != NULL);
        martyrdom_error_free(err);
        err = NULL;

        const uint8_t not_db[16] = "not a sqlite db";
        st = martyrdom_parse_sqlite_preview(not_db, sizeof(not_db), &buf, &err);
        assert(st == MARTYRDOM_STATUS_BAD_REQUEST && err != NULL);
        martyrdom_error_free(err);
        err = NULL;
    }

    /* NTFS $I30 INDEX_ROOT parser */
    uint8_t i30_bytes[1024];
    memset(i30_bytes, 0, sizeof(i30_bytes));
    i30_bytes[0] = 0x30;
    i30_bytes[4] = 1;
    i30_bytes[9] = 4;
    write_u32_le(i30_bytes + 16, 16);
    write_u32_le(i30_bytes + 20, 120);
    write_u32_le(i30_bytes + 24, 1008);
    i30_bytes[32] = 42;
    i30_bytes[38] = 7;
    i30_bytes[40] = 88;
    i30_bytes[42] = 72;
    i30_bytes[48] = 5;
    write_u64_le(i30_bytes + 56, UINT64_C(116444736000000001));
    i30_bytes[96] = 123;
    i30_bytes[104] = 32;
    const uint8_t fn_hdr[8] = { 3, 1, 'a', 0, 'b', 0, 'c', 0 };
    memcpy(i30_bytes + 112, fn_hdr, sizeof(fn_hdr));
    i30_bytes[128] = 16;
    i30_bytes[132] = 2;
    CHECK_OK("parse_i30", martyrdom_parse_i30(i30_bytes, sizeof(i30_bytes), &buf, &_err));
    assert(strstr((const char *)buf.data, "NTFS $I30") != NULL);
    assert(strstr((const char *)buf.data, "\"filename\":\"abc\"") != NULL);
    martyrdom_buffer_free(buf);

    /* Finder AppleDouble preview */
    uint8_t appledouble[44];
    memset(appledouble, 0, sizeof(appledouble));
    const uint8_t ad_magic[8] = { 0, 5, 22, 7, 0, 2, 0, 0 };
    memcpy(appledouble, ad_magic, 8);
    appledouble[25] = 1;
    write_u32_be(appledouble + 26, 2);
    write_u32_be(appledouble + 30, 38);
    write_u32_be(appledouble + 34, 6);
    memcpy(appledouble + 38, "secret", 6);
    CHECK_OK("parse_finder_preview", martyrdom_parse_finder_preview("._secret", appledouble, sizeof(appledouble), &buf, &_err));
    assert(strstr((const char *)buf.data, "AppleDouble") != NULL);
    assert(strstr((const char *)buf.data, "\"resourceForkBytes\":6") != NULL);
    assert(strstr((const char *)buf.data, "secret") == NULL);
    martyrdom_buffer_free(buf);

    /* Wi-Fi XML preview */
    CHECK_OK("wifi_preview", martyrdom_wifi_preview(
        core, case_id, wifi_file_id, "{\"keys\":[[\"SSID\",\"TestNet\"]]}", 0, &buf, &_err));
    assert(strstr((const char *)buf.data, "TestNet") != NULL);
    assert(strstr((const char *)buf.data, "secret-omitted") == NULL);
    martyrdom_buffer_free(buf);

    /* Image preflight (valid 1x1 24bpp BMP + invalid TIFF) */
    uint8_t tiny_bmp[58];
    memset(tiny_bmp, 0, sizeof(tiny_bmp));
    tiny_bmp[0] = 'B';
    tiny_bmp[1] = 'M';
    write_u32_le(tiny_bmp + 2, 58);
    write_u32_le(tiny_bmp + 10, 54);
    write_u32_le(tiny_bmp + 14, 40);
    write_u32_le(tiny_bmp + 18, 1);
    write_u32_le(tiny_bmp + 22, 1);
    tiny_bmp[26] = 1;
    tiny_bmp[28] = 24;
    CHECK_OK("preflight_bmp", martyrdom_preflight_image("bmp", tiny_bmp, sizeof(tiny_bmp), &buf, &_err));
    assert(strstr((const char *)buf.data, "\"width\":1") != NULL);
    assert(strstr((const char *)buf.data, "\"height\":1") != NULL);
    martyrdom_buffer_free(buf);

    const uint8_t bad_tiff[8] = { 'B', 'A', 'D', 'T', 'I', 'F', 'F', 0 };
    st = martyrdom_preflight_image("tiff", bad_tiff, sizeof(bad_tiff), &buf, &err);
    assert(st == MARTYRDOM_STATUS_BAD_REQUEST && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* Safe HTML document parser */
    const char *raw_html = "<!doctype html><html><head><title>C99 Safe</title></head><body><script>evil()</script><p>Clean body</p></body></html>";
    CHECK_OK("parse_safe_html", martyrdom_parse_safe_html(
        (const uint8_t *)raw_html, strlen(raw_html), &buf, &_err));
    assert(strstr((const char *)buf.data, "C99 Safe") != NULL);
    assert(strstr((const char *)buf.data, "Clean body") != NULL);
    assert(strstr((const char *)buf.data, "evil()") == NULL);
    martyrdom_buffer_free(buf);

    /* ========================================================================
     * 19. Workbench: Lab Analyzers (2)
     * ======================================================================== */
    CHECK_OK("lab_list_readers", martyrdom_lab_list_readers(&buf, &_err));
    assert(strstr((const char *)buf.data, "\"id\":\"notes\"") != NULL);
    assert(strstr((const char *)buf.data, "\"id\":\"calendar\"") != NULL);
    martyrdom_buffer_free(buf);

    MartyrdomBuffer sheet_buf = {0};
    CHECK_OK("lab_run_action_notes", martyrdom_lab_run_action(
        core, case_id, notes_file_id, "{\"kind\":\"records\",\"reader\":\"notes\"}", &buf, &sheet_buf, &_err));
    assert(strstr((const char *)buf.data, "Case Notes") != NULL);
    assert(sheet_buf.len == 0);
    martyrdom_buffer_free(buf);
    martyrdom_buffer_free(sheet_buf);

    if (has_sample_db) {
        CHECK_OK("lab_run_action_schema", martyrdom_lab_run_action(
            core, case_id, db_file_id, "{\"kind\":\"schema\"}", &buf, NULL, &_err));
        assert(strstr((const char *)buf.data, "items") != NULL);
        martyrdom_buffer_free(buf);

        CHECK_OK("lab_run_action_rows", martyrdom_lab_run_action(
            core, case_id, db_file_id, "{\"kind\":\"rows\",\"table\":\"items\",\"offset\":0}", &buf, NULL, &_err));
        assert(strstr((const char *)buf.data, "alpha") != NULL);
        martyrdom_buffer_free(buf);
    }

    /* ========================================================================
     * 20. Workbench: Investigation Workspaces (8 + cancellation checks)
     * ======================================================================== */
    CHECK_OK("file_biography", martyrdom_file_biography(core, case_id, file_id, NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"links\"") != NULL);
    martyrdom_buffer_free(buf);

    st = martyrdom_file_biography(core, case_id, file_id, pre_cancel, &buf, &err);
    assert(st == MARTYRDOM_STATUS_CANCELED && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    CHECK_OK("compare_snapshots", martyrdom_compare_snapshots(core, case_id, source_id, source_b_id, NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"differences\"") != NULL);
    assert(strstr((const char *)buf.data, "added.txt") != NULL);
    martyrdom_buffer_free(buf);

    st = martyrdom_compare_snapshots(core, case_id, source_id, source_b_id, pre_cancel, &buf, &err);
    assert(st == MARTYRDOM_STATUS_CANCELED && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    CHECK_OK("activity_sessions", martyrdom_activity_sessions(core, case_id, source_id, 0, NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"gapMinutes\":30") != NULL);
    martyrdom_buffer_free(buf);

    st = martyrdom_activity_sessions(core, case_id, source_id, 0, pre_cancel, &buf, &err);
    assert(st == MARTYRDOM_STATUS_CANCELED && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    CHECK_OK("evidence_links_downloads", martyrdom_evidence_links(core, case_id, source_id, "downloads", NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"mode\":\"downloads\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("evidence_links_devices", martyrdom_evidence_links(core, case_id, NULL, "devices", NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"mode\":\"devices\"") != NULL);
    martyrdom_buffer_free(buf);

    st = martyrdom_evidence_links(core, case_id, source_id, "downloads", pre_cancel, &buf, &err);
    assert(st == MARTYRDOM_STATUS_CANCELED && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    MartyrdomBuffer rgba_buf = {0};
    CHECK_OK("gallery_analyze_file", martyrdom_gallery_analyze_file(
        core, case_id, png_file_id, false, &buf, &rgba_buf, &_err));
    assert(strstr((const char *)buf.data, "\"hasRgba\":true") != NULL);
    assert(strstr((const char *)buf.data, "\"width\":1") != NULL);
    assert(rgba_buf.len == 4);
    martyrdom_buffer_free(buf);
    martyrdom_buffer_free(rgba_buf);

    const char *cluster_items_json =
        "["
        "{\"fileId\":\"f1\",\"dataSourceId\":\"s1\",\"name\":\"a.png\",\"path\":\"/a.png\","
        "\"digest\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"width\":1,\"height\":1,\"fingerprintHex\":\"0000000000000000\",\"text\":\"\",\"info\":\"1x1\",\"gps\":[],\"cameraModels\":[]},"
        "{\"fileId\":\"f2\",\"dataSourceId\":\"s2\",\"name\":\"b.png\",\"path\":\"/b.png\","
        "\"digest\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"width\":1,\"height\":1,\"fingerprintHex\":\"0000000000000000\",\"text\":\"\",\"info\":\"1x1\",\"gps\":[],\"cameraModels\":[]}"
        "]";
    CHECK_OK("gallery_cluster", martyrdom_gallery_cluster(
        cluster_items_json, "{\"grouped\":true,\"exactDuplicatesOnly\":true}", &buf, &_err));
    assert(strstr((const char *)buf.data, "\"matchedItems\":2") != NULL);
    assert(strstr((const char *)buf.data, "Matching SHA-256") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("case_coverage", martyrdom_case_coverage(core, case_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"sources\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("geolocation_extract", martyrdom_geolocation_extract(core, case_id, NULL, NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"points\"") != NULL);
    martyrdom_buffer_free(buf);

    st = martyrdom_geolocation_extract(core, case_id, NULL, pre_cancel, &buf, &err);
    assert(st == MARTYRDOM_STATUS_CANCELED && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* ========================================================================
     * 21. Workbench: Investigation Snapshot, Views, Notebook & HTML Report (18)
     * ======================================================================== */
    MartyrdomInvestigationSnapshot *snap = NULL;
    st = martyrdom_investigation_snapshot_load(core, case_id, pre_cancel, &snap, &err);
    assert(st == MARTYRDOM_STATUS_CANCELED && snap == NULL && err != NULL);
    martyrdom_error_free(err);
    err = NULL;
    martyrdom_cancel_token_free(pre_cancel);
    pre_cancel = NULL;

    CHECK_OK("investigation_snapshot_load", martyrdom_investigation_snapshot_load(core, case_id, NULL, &snap, &_err));
    assert(snap != NULL);

    CHECK_OK("investigation_snapshot_summary", martyrdom_investigation_snapshot_summary(snap, &buf, &_err));
    assert(strstr((const char *)buf.data, case_id) != NULL);
    assert(strstr((const char *)buf.data, "\"rowCount\":") != NULL);
    assert(strstr((const char *)buf.data, "\"partial\":") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("investigation_snapshot_get_item", martyrdom_investigation_snapshot_get_item(snap, source_id, file_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "hello.txt") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("investigation_snapshot_get_item_missing", martyrdom_investigation_snapshot_get_item(snap, source_id, "missing-item", &buf, &_err));
    assert(strcmp((const char *)buf.data, "null") == 0);
    martyrdom_buffer_free(buf);

    CHECK_OK("investigation_snapshot_page_items", martyrdom_investigation_snapshot_page_items(snap, 0, 10, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"total\":") != NULL);
    assert(strstr((const char *)buf.data, "\"items\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("investigation_query", martyrdom_investigation_query(snap, "hello.txt", 50, &buf, &_err));
    assert(strstr((const char *)buf.data, "hello.txt") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("investigation_timeline", martyrdom_investigation_timeline(snap, "{\"bucketCount\":8,\"limit\":50}", &buf, &_err));
    assert(strstr((const char *)buf.data, "\"buckets\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("investigation_conversations", martyrdom_investigation_conversations(snap, NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"totalMessages\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("investigation_graph_anchors", martyrdom_investigation_graph_anchors(snap, "hello.txt", 25, &buf, &_err));
    assert(strstr((const char *)buf.data, "hello.txt") != NULL);
    martyrdom_buffer_free(buf);

    char graph_req[512];
    snprintf(graph_req, sizeof(graph_req),
             "{\"source\":\"%s\",\"id\":\"%s\",\"field\":\"file\",\"page\":0,\"pageSize\":20}",
             source_id, file_id);
    CHECK_OK("investigation_graph_neighbors", martyrdom_investigation_graph_neighbors(snap, graph_req, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"anchor\"") != NULL);
    assert(strstr((const char *)buf.data, "\"availableFields\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("investigation_similarity_references", martyrdom_investigation_similarity_references(snap, "phash", NULL, 50, &buf, &_err));
    assert(buf.data[0] == '[');
    martyrdom_buffer_free(buf);

    CHECK_OK("investigation_similarity_find", martyrdom_investigation_similarity_find(
        snap, "{\"referenceSource\":\"src\",\"referenceId\":\"missing\",\"metric\":\"phash\",\"maxDistance\":8}", &buf, &_err));
    assert(strstr((const char *)buf.data, "\"metric\":\"phash\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("investigation_history", martyrdom_investigation_history(snap, "{\"limit\":50}", &buf, &_err));
    assert(strstr((const char *)buf.data, "\"counts\"") != NULL);
    martyrdom_buffer_free(buf);

    martyrdom_investigation_snapshot_free(snap);
    snap = NULL;

    /* Notebook load, upsert, HTML report render, remove */
    CHECK_OK("notebook_load_empty", martyrdom_notebook_load(core, case_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"entries\":[]") != NULL);
    martyrdom_buffer_free(buf);

    char nb_entry[512];
    snprintf(nb_entry, sizeof(nb_entry),
             "{\"source\":\"%s\",\"kind\":\"file\",\"id\":\"%s\",\"title\":\"<script>xss</script>\",\"note\":\"Verified finding\"}",
             source_id, file_id);
    CHECK_OK("notebook_upsert", martyrdom_notebook_upsert(core, case_id, nb_entry, &buf, &_err));
    assert(strstr((const char *)buf.data, "Verified finding") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("report_render_html", martyrdom_report_render_html(
        core, case_id, "{\"title\":\"C ABI Report\",\"author\":\"Tester\",\"includeNotes\":true}", &buf, &_err));
    assert(strstr((const char *)buf.data, "default-src 'none'") != NULL);
    assert(strstr((const char *)buf.data, "&lt;script&gt;xss&lt;/script&gt;") != NULL);
    assert(strstr((const char *)buf.data, "Verified finding") != NULL);
    martyrdom_buffer_free(buf);

    char html_out_path[1024];
    snprintf(html_out_path, sizeof(html_out_path), "%s/report.html", workspace_dir);
    CHECK_OK("report_write_html", martyrdom_report_write_html(
        core, case_id, html_out_path, "{\"title\":\"C ABI Report\",\"author\":\"Tester\",\"includeNotes\":true}", &buf, &_err));
    assert(buf.len > 0);
    martyrdom_buffer_free(buf);

    /* Noclobber must reject overwriting existing HTML report with CONFLICT */
    st = martyrdom_report_write_html(core, case_id, html_out_path, NULL, &buf, &err);
    assert(st == MARTYRDOM_STATUS_CONFLICT && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    CHECK_OK("notebook_remove", martyrdom_notebook_remove(core, case_id, source_id, "file", file_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"entries\":[]") != NULL);
    martyrdom_buffer_free(buf);

    /* ========================================================================
     * 22. Workbench: Memory, Linux Snapshot & Firmware (11)
     * ======================================================================== */
    st = martyrdom_linux_snapshot_build(core, case_id, source_id, &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    CHECK_OK("memory_explorer_load", martyrdom_memory_explorer_load(core, case_id, source_id, source_b_id, true, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"primary\"") != NULL);
    assert(strstr((const char *)buf.data, "\"other\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("memory_compare_sources", martyrdom_memory_compare_sources(core, case_id, source_id, source_b_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"sections\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("memory_timeline", martyrdom_memory_timeline(core, case_id, source_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"events\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("memory_process_tree", martyrdom_memory_process_tree(
        core, case_id, source_id, "{\"query\":\"init\",\"terminatedOnly\":false}", &buf, &_err));
    assert(strstr((const char *)buf.data, "\"note\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("memory_related_evidence", martyrdom_memory_related_evidence(
        core, case_id, source_id, source_b_id, "{\"pid\":1}", &buf, &_err));
    assert(strstr((const char *)buf.data, "\"pairs\"") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("memory_coverage", martyrdom_memory_coverage(core, case_id, source_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"techniqueRuns\"") != NULL);
    assert(strstr((const char *)buf.data, "\"loadedCounts\"") != NULL);
    martyrdom_buffer_free(buf);

    /* Memory timeline CSV export: rejects path inside registered evidence with CONFLICT */
    char bad_csv_path[1024];
    snprintf(bad_csv_path, sizeof(bad_csv_path), "%s/memory_timeline.csv", evidence_dir);
    size_t csv_rows = 999;
    st = martyrdom_memory_export_timeline_csv(
        core, case_id, source_id, bad_csv_path, &csv_rows, &err);
    assert(st == MARTYRDOM_STATUS_CONFLICT && csv_rows == 0 && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* Valid export path on a non-memory source with 0 process events fails closed */
    char mem_csv_path[1024];
    snprintf(mem_csv_path, sizeof(mem_csv_path), "%s/memory_timeline.csv", workspace_dir);
    st = martyrdom_memory_export_timeline_csv(
        core, case_id, source_id, mem_csv_path, &csv_rows, &err);
    assert(st != MARTYRDOM_STATUS_OK && csv_rows == 0 && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    char mem_ws[1024];
    snprintf(mem_ws, sizeof(mem_ws), "%s_mem_ws", workspace_dir);
    mkdir(mem_ws, 0700);
    st = martyrdom_memory_snapshot_attach(core, case_id, source_id, mem_ws, &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    st = martyrdom_memory_snapshot_run(core, case_id, source_id, mem_ws, &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    /* Firmware scan (on a real file; succeeds when bwrap+binwalk are available, fails closed otherwise) */
    snprintf(path_buf, sizeof(path_buf), "%s/hello.txt", evidence_dir);
    st = martyrdom_firmware_scan(path_buf, &buf, &err);
    if (st == MARTYRDOM_STATUS_OK) {
        assert(err == NULL);
        assert(strstr((const char *)buf.data, "\"sha256\"") != NULL);
        assert(strstr((const char *)buf.data, "\"entropy64kib\"") != NULL);
        martyrdom_buffer_free(buf);
    } else {
        assert(err != NULL && strlen(martyrdom_error_message(err)) > 0);
        martyrdom_error_free(err);
        err = NULL;
    }

    char fw_dest[1024];
    snprintf(fw_dest, sizeof(fw_dest), "%s_fw_out", workspace_dir);
    mkdir(fw_dest, 0700);
    st = martyrdom_firmware_import(path_buf, fw_dest, "{\"candidateIndex\":0}", &buf, &err);
    assert(st != MARTYRDOM_STATUS_OK && err != NULL);
    martyrdom_error_free(err);
    err = NULL;

    char fw_tree[1024], fw_rootfs[1200], fw_etc[1400];
    snprintf(fw_tree, sizeof(fw_tree), "%s_fw_tree", workspace_dir);
    snprintf(fw_rootfs, sizeof(fw_rootfs), "%s/rootfs", fw_tree);
    snprintf(fw_etc, sizeof(fw_etc), "%s/etc", fw_rootfs);
    mkdir(fw_tree, 0700);
    mkdir(fw_rootfs, 0700);
    mkdir(fw_etc, 0700);
    snprintf(path_buf, sizeof(path_buf), "%s/os-release", fw_etc);
    write_text_file(path_buf, "NAME=\"TestFW\"\nVERSION_ID=\"1.0\"\n");
    CHECK_OK("firmware_inspect_tree", martyrdom_firmware_inspect_tree(fw_tree, &buf, &_err));
    assert(strstr((const char *)buf.data, "TestFW") != NULL);
    assert(strstr((const char *)buf.data, "inventory.jsonl") != NULL);
    martyrdom_buffer_free(buf);

    char fw_lower[1024], fw_upper[1024], fw_merged[1024];
    snprintf(fw_lower, sizeof(fw_lower), "%s_fw_lower", workspace_dir);
    snprintf(fw_upper, sizeof(fw_upper), "%s_fw_upper", workspace_dir);
    snprintf(fw_merged, sizeof(fw_merged), "%s_fw_merged", workspace_dir);
    mkdir(fw_lower, 0700);
    mkdir(fw_upper, 0700);
    snprintf(path_buf, sizeof(path_buf), "%s/base.conf", fw_lower);
    write_text_file(path_buf, "mode=factory\n");
    snprintf(path_buf, sizeof(path_buf), "%s/base.conf", fw_upper);
    write_text_file(path_buf, "mode=updated\n");
    snprintf(path_buf, sizeof(path_buf), "%s/extra.conf", fw_upper);
    write_text_file(path_buf, "extra=1\n");
    CHECK_OK("firmware_merge_overlay", martyrdom_firmware_merge_overlay(fw_lower, fw_upper, fw_merged, false, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"regularFiles\":2") != NULL);
    assert(strstr((const char *)buf.data, "\"action\":\"changed\"") != NULL);
    assert(strstr((const char *)buf.data, "\"action\":\"added\"") != NULL);
    martyrdom_buffer_free(buf);

    /* 23. Portable export & import */
    MartyrdomBuffer pkg = {0};
    CHECK_OK("export_case", martyrdom_export_case(core, case_id, &pkg, &_err));
    assert(pkg.len > 0);

    CHECK_OK("import_case", martyrdom_import_case(core, pkg.data, pkg.len, &buf, &_err));
    char imported_case_id[128] = {0};
    assert(extract_json_string((const char *)buf.data, "id", imported_case_id, sizeof(imported_case_id)));
    martyrdom_buffer_free(buf);
    martyrdom_buffer_free(pkg);

    /* 24. Delete sources & delete cases */
    CHECK_OK("delete_source", martyrdom_delete_source(core, case_id, source_id, &_err));
    CHECK_OK("delete_source_b", martyrdom_delete_source(core, case_id, source_b_id, &_err));
    if (disk_source_id[0] != '\0') {
        CHECK_OK("delete_disk_source", martyrdom_delete_source(core, case_id, disk_source_id, &_err));
    }
    CHECK_OK("delete_case_orig", martyrdom_delete_case(core, case_id, &_err));
    CHECK_OK("delete_case_imported", martyrdom_delete_case(core, imported_case_id, &_err));

    martyrdom_core_free(core);
    pthread_mutex_destroy(&counter.mu);
    pthread_cond_destroy(&counter.cv);

    printf("C99 ABI suite passed all 167 symbol checks!\n");
    return 0;
}
