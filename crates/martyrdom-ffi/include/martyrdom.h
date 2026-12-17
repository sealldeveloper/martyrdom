#ifndef MARTYRDOM_H
#define MARTYRDOM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
#  if defined(MARTYRDOM_BUILDING_DLL)
#    define MARTYRDOM_API __declspec(dllexport)
#  elif defined(MARTYRDOM_STATIC)
#    define MARTYRDOM_API
#  else
#    define MARTYRDOM_API __declspec(dllimport)
#  endif
#else
#  define MARTYRDOM_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define MARTYRDOM_ABI_VERSION 1u

/* Capability flags returned by martyrdom_capabilities(). */
#define MARTYRDOM_CAP_COORDINATOR (UINT64_C(1) << 0)
#define MARTYRDOM_CAP_SECRETS     (UINT64_C(1) << 1)
#define MARTYRDOM_CAP_EVENTS      (UINT64_C(1) << 2)
#define MARTYRDOM_CAP_REGISTRY    (UINT64_C(1) << 3)
#define MARTYRDOM_CAP_ACCOUNTS    (UINT64_C(1) << 4)
#define MARTYRDOM_CAP_WORKBENCH   (UINT64_C(1) << 5)

typedef enum MartyrdomStatus {
    MARTYRDOM_STATUS_OK = 0,
    MARTYRDOM_STATUS_INVALID_ARGUMENT = 1,
    MARTYRDOM_STATUS_NOT_FOUND = 2,
    MARTYRDOM_STATUS_BAD_REQUEST = 3,
    MARTYRDOM_STATUS_CONFLICT = 4,
    MARTYRDOM_STATUS_RANGE_NOT_SATISFIABLE = 5,
    MARTYRDOM_STATUS_PAYLOAD_TOO_LARGE = 6,
    MARTYRDOM_STATUS_UNAVAILABLE = 7,
    MARTYRDOM_STATUS_CANCELED = 8,
    MARTYRDOM_STATUS_IO = 9,
    MARTYRDOM_STATUS_SQLITE = 10,
    MARTYRDOM_STATUS_DUCKDB = 11,
    MARTYRDOM_STATUS_JSON = 12,
    MARTYRDOM_STATUS_TASK = 13,
    MARTYRDOM_STATUS_INTERNAL = 14,
    MARTYRDOM_STATUS_PANIC = 15
} MartyrdomStatus;

typedef enum MartyrdomSecretKind {
    MARTYRDOM_SECRET_PASSWORD = 0,
    MARTYRDOM_SECRET_RECOVERY_PASSWORD = 1,
    MARTYRDOM_SECRET_RAW_KEY_HEX = 2,
    MARTYRDOM_SECRET_TEXT = 3
} MartyrdomSecretKind;

/* Opaque handles owned by libmartyrdom. */
typedef struct MartyrdomCore MartyrdomCore;
typedef struct MartyrdomError MartyrdomError;
typedef struct MartyrdomCancelToken MartyrdomCancelToken;
typedef struct MartyrdomSecretBag MartyrdomSecretBag;
typedef struct MartyrdomSubscription MartyrdomSubscription;

/*
 * Heap buffer allocated by libmartyrdom.
 * For UTF-8 JSON/path outputs, data is NUL-terminated and len excludes the
 * trailing NUL byte (so data[len] == '\0' when data != NULL).
 * For raw binary outputs, len is the exact byte length.
 * Free with martyrdom_buffer_free().
 */
typedef struct MartyrdomBuffer {
    uint8_t *data;
    size_t len;
    size_t capacity;
} MartyrdomBuffer;

/*
 * Heap buffer containing sensitive plaintext returned by an explicit reveal
 * call (artifact secret or account credential). Always NUL-terminated for JSON
 * payloads with len excluding the trailing NUL.
 * MUST be freed with martyrdom_secret_buffer_free(), which wipes memory before
 * releasing the allocation.
 */
typedef struct MartyrdomSecretBuffer {
    uint8_t *data;
    size_t len;
    size_t capacity;
} MartyrdomSecretBuffer;

/*
 * Bounded evidence byte range returned by martyrdom_read_file_range().
 * Free with martyrdom_content_slice_free().
 */
typedef struct MartyrdomContentSlice {
    MartyrdomBuffer bytes;
    MartyrdomBuffer mime_type;
    uint64_t offset;
    uint64_t total;
    bool partial;
} MartyrdomContentSlice;

/*
 * Callback invoked on a background thread for each matching case event.
 * event_json is a NUL-terminated UTF-8 JSON object:
 *   {"caseId":"...","event":{...CaseEvent...}}
 * The pointer is valid only for the duration of the callback.
 * Do NOT call martyrdom_subscription_free() or martyrdom_core_free() from
 * inside the callback.
 */
typedef void (*MartyrdomEventCallback)(
    const uint8_t *event_json,
    size_t event_len,
    void *user_data);

/* ============================================================================
 * Versioning, Capabilities, Memory & Errors
 * ============================================================================ */

MARTYRDOM_API uint32_t martyrdom_abi_version(void);
MARTYRDOM_API const char *martyrdom_version(void);
MARTYRDOM_API uint64_t martyrdom_capabilities(void);

MARTYRDOM_API void martyrdom_buffer_free(MartyrdomBuffer buffer);
MARTYRDOM_API void martyrdom_secret_buffer_free(MartyrdomSecretBuffer buffer);
MARTYRDOM_API void martyrdom_content_slice_free(MartyrdomContentSlice slice);

MARTYRDOM_API MartyrdomStatus martyrdom_error_code(const MartyrdomError *error);
MARTYRDOM_API const char *martyrdom_error_message(const MartyrdomError *error);
MARTYRDOM_API void martyrdom_error_free(MartyrdomError *error);

/* ============================================================================
 * Cancellation Tokens
 * ============================================================================ */

MARTYRDOM_API MartyrdomCancelToken *martyrdom_cancel_token_new(void);
MARTYRDOM_API void martyrdom_cancel_token_cancel(const MartyrdomCancelToken *token);
MARTYRDOM_API bool martyrdom_cancel_token_is_canceled(const MartyrdomCancelToken *token);
MARTYRDOM_API void martyrdom_cancel_token_free(MartyrdomCancelToken *token);

/* ============================================================================
 * Coordinator Lifecycle
 * ============================================================================ */

/*
 * Open a coordinator instance using a UTF-8 JSON config object.
 * Minimal example: {"dataDir": "/path/to/workspace", "bundleRoot": "/path/to/bundle"}
 * Passing NULL or "{}" falls back to native environment defaults.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_core_open(
    const char *config_json,
    MartyrdomCore **out_core,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_core_open_env(
    MartyrdomCore **out_core,
    MartyrdomError **out_error);

MARTYRDOM_API void martyrdom_core_free(MartyrdomCore *core);

/* ============================================================================
 * Ephemeral Secret Bag (Zeroizing Inputs)
 * ============================================================================ */

MARTYRDOM_API MartyrdomSecretBag *martyrdom_secret_bag_new(void);

MARTYRDOM_API MartyrdomStatus martyrdom_secret_bag_set_bitlocker_unlock(
    MartyrdomSecretBag *bag,
    const char *volume_object_id,
    const uint8_t *recovery_password,
    size_t recovery_password_len,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_secret_bag_add_analysis_secret(
    MartyrdomSecretBag *bag,
    const char *technique_id,
    const char *slot,
    MartyrdomSecretKind kind,
    const uint8_t *value,
    size_t value_len,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_secret_bag_set_firefox_primary_password(
    MartyrdomSecretBag *bag,
    const uint8_t *value,
    size_t value_len,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_secret_bag_set_chromium_safe_storage_password(
    MartyrdomSecretBag *bag,
    const uint8_t *value,
    size_t value_len,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_secret_bag_set_chromium_master_key_hex(
    MartyrdomSecretBag *bag,
    const uint8_t *value,
    size_t value_len,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_secret_bag_set_electron_safe_storage_password(
    MartyrdomSecretBag *bag,
    const uint8_t *value,
    size_t value_len,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_secret_bag_set_electron_master_key_hex(
    MartyrdomSecretBag *bag,
    const uint8_t *value,
    size_t value_len,
    MartyrdomError **out_error);

MARTYRDOM_API void martyrdom_secret_bag_clear(MartyrdomSecretBag *bag);
MARTYRDOM_API void martyrdom_secret_bag_free(MartyrdomSecretBag *bag);

/* ============================================================================
 * Health, Catalog, Filesystem & Cases
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_health(
    const MartyrdomCore *core,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_deletion_capabilities(
    const MartyrdomCore *core,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_list_techniques(
    const MartyrdomCore *core,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* path_or_null and mode_or_null ("directory" | "disk-image") may be NULL. */
MARTYRDOM_API MartyrdomStatus martyrdom_browse_filesystem(
    const char *path_or_null,
    const char *mode_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_list_cases(
    const MartyrdomCore *core,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_get_case(
    const MartyrdomCore *core,
    const char *case_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_create_case(
    const MartyrdomCore *core,
    const char *request_json,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_update_case(
    const MartyrdomCore *core,
    const char *case_id,
    const char *request_json,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_delete_case(
    const MartyrdomCore *core,
    const char *case_id,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_export_case(
    const MartyrdomCore *core,
    const char *case_id,
    MartyrdomBuffer *out_bytes,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_import_case(
    const MartyrdomCore *core,
    const uint8_t *bytes,
    size_t len,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_export_destination(
    const MartyrdomCore *core,
    const char *path,
    MartyrdomBuffer *out_path_utf8,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_list_audit_events(
    const MartyrdomCore *core,
    const char *case_id,
    size_t limit,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* ============================================================================
 * Data Sources
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_probe_bitlocker_source(
    const MartyrdomCore *core,
    const char *path,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_list_sources(
    const MartyrdomCore *core,
    const char *case_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/*
 * secrets_or_null is optional. When non-NULL, any BitLocker unlock secret
 * stored in the bag is moved into the request and wiped from the bag.
 * Plaintext secrets embedded in request_json are rejected.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_create_source(
    const MartyrdomCore *core,
    const char *case_id,
    const char *request_json,
    MartyrdomSecretBag *secrets_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_create_memory_source(
    const MartyrdomCore *core,
    const char *case_id,
    const char *request_json,
    const char *memory_config_json,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_verified_memory_path(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    MartyrdomBuffer *out_path_utf8,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_delete_source(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_source_summary(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    uint16_t facet_limit,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* query_json_or_null may be NULL or "{}" for defaults. */
MARTYRDOM_API MartyrdomStatus martyrdom_source_file_roots(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *query_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* ============================================================================
 * Analysis, Jobs & Progress
 * ============================================================================ */

/*
 * secrets_or_null is optional. When non-NULL, ephemeral analysis secrets in
 * the bag are consumed into the request and cleared from the bag.
 * Plaintext secrets embedded in request_json are rejected.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_start_analysis(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *request_json,
    MartyrdomSecretBag *secrets_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_start_memory_analysis(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *request_json,
    const char *memory_config_json,
    MartyrdomSecretBag *secrets_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_cancel_analysis_job(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *job_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_retry_analysis_job(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *job_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_list_jobs(
    const MartyrdomCore *core,
    const char *case_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_list_technique_runs(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_technique_coverage(
    const MartyrdomCore *core,
    const char *case_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_analysis_progress(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_analysis_progress_snapshot(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* ============================================================================
 * Files, Content, Strings & Artifacts
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_list_files(
    const MartyrdomCore *core,
    const char *case_id,
    const char *query_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_file_children(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *parent_id,
    const char *query_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_is_image_slack(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_record_json,
    bool *out_is_slack,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_read_file_range(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
    uint64_t offset,
    uint64_t length,
    MartyrdomContentSlice *out_slice,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_read_strings_page(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
    const char *query_json_or_null,
    const char *cursor_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_list_artifacts(
    const MartyrdomCore *core,
    const char *case_id,
    const char *query_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_artifact_source_file(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *artifact_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/*
 * Explicit reveal of one classified artifact secret field.
 * Output is returned in a MartyrdomSecretBuffer and MUST be freed with
 * martyrdom_secret_buffer_free().
 */
MARTYRDOM_API MartyrdomStatus martyrdom_reveal_artifact_secret(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *artifact_id,
    const char *field_path,
    MartyrdomSecretBuffer *out_secret_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_artifact_facets(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* limit == 0 uses the coordinator default (100). */
MARTYRDOM_API MartyrdomStatus martyrdom_file_type_facets(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    const char *cursor_or_null,
    uint16_t limit,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_email_clients(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_favicon_png(
    const MartyrdomCore *core,
    const char *case_id,
    const char *artifact_id,
    MartyrdomBuffer *out_png_bytes,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_web_artifact_tree(
    const MartyrdomCore *core,
    const char *case_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_navigation_presence(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* ============================================================================
 * Windows Registry Hive Browsing
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_registry_hive_candidates(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    const char *cursor_or_null,
    uint16_t limit,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_registry_file(
    const MartyrdomCore *core,
    const char *locator_json,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_open_registry_hive(
    const MartyrdomCore *core,
    const char *locator_json,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_registry_subkeys(
    const MartyrdomCore *core,
    const char *request_json,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_registry_values(
    const MartyrdomCore *core,
    const char *request_json,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_registry_search(
    const MartyrdomCore *core,
    const char *request_json,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* ============================================================================
 * OS Accounts & Credentials
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_search_accounts(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    const char *query_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* Returns JSON "null" when the account does not exist in the valid scope. */
MARTYRDOM_API MartyrdomStatus martyrdom_get_account(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    const char *account_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_list_account_attributes(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    const char *query_json,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_list_account_associations(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    const char *query_json,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_list_account_credentials(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    const char *query_json,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/*
 * Explicit reveal of one account credential. Returns JSON "null" if absent.
 * MUST be freed with martyrdom_secret_buffer_free().
 */
MARTYRDOM_API MartyrdomStatus martyrdom_get_account_credential(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    const char *account_id,
    const char *credential_id,
    MartyrdomSecretBuffer *out_secret_json,
    MartyrdomError **out_error);

/* ============================================================================
 * Events & Live Subscriptions
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_list_events_after(
    const MartyrdomCore *core,
    const char *case_id,
    uint64_t after_sequence,
    size_t limit,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_recent_events(
    const MartyrdomCore *core,
    const char *case_id,
    size_t limit,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_subscribe_events(
    const MartyrdomCore *core,
    const char *case_id_or_null,
    MartyrdomEventCallback callback,
    void *user_data,
    MartyrdomSubscription **out_subscription,
    MartyrdomError **out_error);

/*
 * Unsubscribes and waits for the background event forwarder to exit before
 * returning, guaranteeing no callback invocations occur after this returns.
 */
MARTYRDOM_API void martyrdom_subscription_free(MartyrdomSubscription *subscription);

#ifdef __cplusplus
}
#endif

#endif /* MARTYRDOM_H */
