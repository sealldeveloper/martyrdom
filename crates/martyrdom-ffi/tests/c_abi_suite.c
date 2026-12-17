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

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <workspace_dir> <evidence_dir> <techniques_root>\n", argv[0]);
        return 2;
    }
    const char *workspace_dir = argv[1];
    const char *evidence_dir = argv[2];
    const char *techniques_root = argv[3];

    /* 1. Version & capabilities */
    assert(martyrdom_abi_version() == MARTYRDOM_ABI_VERSION);
    assert(martyrdom_version() != NULL && strlen(martyrdom_version()) > 0);
    uint64_t caps = martyrdom_capabilities();
    assert((caps & MARTYRDOM_CAP_COORDINATOR) != 0);
    assert((caps & MARTYRDOM_CAP_SECRETS) != 0);
    assert((caps & MARTYRDOM_CAP_EVENTS) != 0);
    assert((caps & MARTYRDOM_CAP_REGISTRY) != 0);
    assert((caps & MARTYRDOM_CAP_ACCOUNTS) != 0);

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

    /* 6. Health, deletion capabilities, techniques */
    CHECK_OK("health", martyrdom_health(core, &buf, &_err));
    assert(strstr((const char *)buf.data, "\"status\":\"ok\"") != NULL);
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

    /* 10. Create directory data source (no techniques so ingest finishes immediately) */
    char src_req[1024];
    snprintf(src_req, sizeof(src_req),
             "{\"name\":\"Fixture Dir\",\"path\":\"%s\",\"kind\":\"directory\",\"techniqueIds\":[]}",
             evidence_dir);
    CHECK_OK("create_source", martyrdom_create_source(core, case_id, src_req, NULL, &buf, &_err));
    char source_id[128] = {0};
    assert(extract_json_string((const char *)buf.data, "id", source_id, sizeof(source_id)));
    martyrdom_buffer_free(buf);

    /* Wait until source indexing reaches ready */
    int ready = 0;
    for (int i = 0; i < 120; i++) {
        CHECK_OK("list_sources", martyrdom_list_sources(core, case_id, &buf, &_err));
        if (strstr((const char *)buf.data, "\"status\":\"ready\"") != NULL) {
            ready = 1;
            martyrdom_buffer_free(buf);
            break;
        }
        martyrdom_buffer_free(buf);
        usleep(50000);
    }
    assert(ready == 1);

    /* 11. Export destination check */
    char safe_export[1024];
    snprintf(safe_export, sizeof(safe_export), "%s/out.bin", workspace_dir);
    CHECK_OK("export_destination", martyrdom_export_destination(core, safe_export, &buf, &_err));
    assert(buf.len > 0);
    martyrdom_buffer_free(buf);

    /* 12. Source summary, hierarchy, files, content range, strings */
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

    CHECK_OK("list_files", martyrdom_list_files(core, case_id, "{\"limit\":50}", &buf, &_err));
    assert(strstr((const char *)buf.data, "hello.txt") != NULL);
    char file_id[256] = {0};
    /* Find the file object containing hello.txt */
    const char *hello_pos = strstr((const char *)buf.data, "hello.txt");
    assert(hello_pos != NULL);
    /* Scan backwards to its opening '{' */
    const char *obj_start = hello_pos;
    while (obj_start > (const char *)buf.data && *obj_start != '{') obj_start--;
    assert(extract_json_string(obj_start, "id", file_id, sizeof(file_id)));

    /* Copy single file JSON object for martyrdom_is_image_slack */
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

    /* Analysis validation error paths (secrets in JSON rejected; nonexistent job cancel/retry -> NotFound) */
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

    /* BitLocker probe & memory source error paths (verifies symbol linkage & validation) */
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

    /* 14. Artifacts, facets, file types, email clients, web tree, nav presence, reveal/favicon error paths */
    CHECK_OK("list_artifacts", martyrdom_list_artifacts(core, case_id, NULL, &buf, &_err));
    assert(strstr((const char *)buf.data, "items") != NULL);
    martyrdom_buffer_free(buf);

    CHECK_OK("artifact_facets", martyrdom_artifact_facets(core, case_id, source_id, &buf, &_err));
    assert(strstr((const char *)buf.data, "declared") != NULL);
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

    /* 15. Registry endpoints (candidates + locator validation + cancel token) */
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

    /* Non-hive text file fails cleanly on open/subkeys/values/search */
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

    /* 17. Portable export & import */
    MartyrdomBuffer pkg = {0};
    CHECK_OK("export_case", martyrdom_export_case(core, case_id, &pkg, &_err));
    assert(pkg.len > 0);

    CHECK_OK("import_case", martyrdom_import_case(core, pkg.data, pkg.len, &buf, &_err));
    char imported_case_id[128] = {0};
    assert(extract_json_string((const char *)buf.data, "id", imported_case_id, sizeof(imported_case_id)));
    martyrdom_buffer_free(buf);
    martyrdom_buffer_free(pkg);

    /* 18. Delete source & delete cases */
    CHECK_OK("delete_source", martyrdom_delete_source(core, case_id, source_id, &_err));
    CHECK_OK("delete_case_orig", martyrdom_delete_case(core, case_id, &_err));
    CHECK_OK("delete_case_imported", martyrdom_delete_case(core, imported_case_id, &_err));

    martyrdom_core_free(core);
    pthread_mutex_destroy(&counter.mu);
    pthread_cond_destroy(&counter.cv);

    printf("C99 ABI suite passed all 86 symbol checks!\n");
    return 0;
}
