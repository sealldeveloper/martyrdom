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
#define MARTYRDOM_CAP_WORKBENCH    (UINT64_C(1) << 5)
#define MARTYRDOM_CAP_LIVE_SESSION (UINT64_C(1) << 6)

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
    MARTYRDOM_STATUS_PANIC = 15,
    MARTYRDOM_STATUS_FORBIDDEN = 16
} MartyrdomStatus;

typedef enum MartyrdomSecretKind {
    MARTYRDOM_SECRET_PASSWORD = 0,
    MARTYRDOM_SECRET_RECOVERY_PASSWORD = 1,
    MARTYRDOM_SECRET_RAW_KEY_HEX = 2,
    MARTYRDOM_SECRET_TEXT = 3
} MartyrdomSecretKind;

typedef enum MartyrdomSafePreviewKind {
    MARTYRDOM_PREVIEW_IMAGE_RGBA = 0,
    MARTYRDOM_PREVIEW_HTML_SOURCE = 1
} MartyrdomSafePreviewKind;

/* Opaque handles owned by libmartyrdom. */
typedef struct MartyrdomCore MartyrdomCore;
typedef struct MartyrdomError MartyrdomError;
typedef struct MartyrdomCancelToken MartyrdomCancelToken;
typedef struct MartyrdomSecretBag MartyrdomSecretBag;
typedef struct MartyrdomSubscription MartyrdomSubscription;
typedef struct MartyrdomEventStream MartyrdomEventStream;
typedef struct MartyrdomInvestigationSnapshot MartyrdomInvestigationSnapshot;
typedef struct MartyrdomSession MartyrdomSession;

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
 * Safe bounded preview returned by martyrdom_decode_safe_preview().
 * For MARTYRDOM_PREVIEW_IMAGE_RGBA, data holds row-major RGBA8 pixels
 * (width * height * 4 bytes).
 * For MARTYRDOM_PREVIEW_HTML_SOURCE, data holds NUL-terminated UTF-8 literal
 * source text (width == 0, height == 0).
 * Free with martyrdom_safe_preview_free().
 */
typedef struct MartyrdomSafePreview {
    MartyrdomSafePreviewKind kind;
    uint32_t width;
    uint32_t height;
    MartyrdomBuffer data;
} MartyrdomSafePreview;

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

/*
 * Optional progress callback invoked synchronously during
 * martyrdom_extract_file() with cumulative extracted counts.
 */
typedef void (*MartyrdomExtractProgressCallback)(
    uint64_t bytes,
    uint64_t files,
    uint64_t folders,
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

MARTYRDOM_API const char *martyrdom_error_code_name(MartyrdomStatus code);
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

MARTYRDOM_API MartyrdomStatus martyrdom_runtime_diagnostics(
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

MARTYRDOM_API MartyrdomStatus martyrdom_get_source(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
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

/* Returns JSON string (e.g. "windows" / "linux") or "null". */
MARTYRDOM_API MartyrdomStatus martyrdom_memory_platform(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* Returns JSON path string or "null". */
MARTYRDOM_API MartyrdomStatus martyrdom_memory_symbol_root(
    MartyrdomBuffer *out_json,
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

MARTYRDOM_API MartyrdomStatus martyrdom_get_file(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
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

MARTYRDOM_API MartyrdomStatus martyrdom_get_artifact(
    const MartyrdomCore *core,
    const char *case_id,
    const char *artifact_id,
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

/*
 * Pull-based bounded live-event stream for runtimes where background callbacks
 * are inconvenient (Python GIL, Go cgo, C++ polling loops).
 * capacity == 0 uses 256 (clamped to 1..=16384).
 */
MARTYRDOM_API MartyrdomStatus martyrdom_event_stream_open(
    const MartyrdomCore *core,
    const char *case_id_or_null,
    size_t capacity,
    MartyrdomEventStream **out_stream,
    MartyrdomError **out_error);

/*
 * Poll for the next event. timeout_ms == 0 performs a non-blocking poll.
 * On MARTYRDOM_STATUS_OK:
 *   - If *out_has_event is true, out_json holds {"caseId":"...","event":{...}}
 *     and MUST be freed with martyrdom_buffer_free().
 *   - If *out_closed is true, the underlying stream has disconnected.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_event_stream_next(
    const MartyrdomEventStream *stream,
    uint64_t timeout_ms,
    bool *out_has_event,
    bool *out_closed,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API uint64_t martyrdom_event_stream_dropped(
    const MartyrdomEventStream *stream);

MARTYRDOM_API void martyrdom_event_stream_free(MartyrdomEventStream *stream);

/* ============================================================================
 * Workbench: Extraction & Hex Search
 * ============================================================================ */

/*
 * Extract an indexed disk-image file or directory into an existing destination
 * directory. max_content_bytes == 0 uses the coordinator's max_content_bytes.
 * cancel_or_null and progress_cb_or_null are optional.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_extract_file(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
    const char *destination_path,
    uint64_t max_content_bytes,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomExtractProgressCallback progress_cb_or_null,
    void *user_data,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/*
 * Bounded byte/text search over an indexed evidence file (up to 16 MiB).
 * request_json: {"query":"...","mode":"hex"|"text","startOffset":0,"maxMatches":64}
 * mode is optional; when omitted, hex:/text: prefixes or implicit detection apply.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_hex_search_file(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
    const char *request_json,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* ============================================================================
 * Workbench: Previews & Classifiers
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_classify_file(
    const char *mime_type,
    const char *file_name,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* max_bytes == 0 uses the coordinator's max_content_bytes. */
MARTYRDOM_API MartyrdomStatus martyrdom_decode_safe_preview(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
    uint64_t max_bytes,
    MartyrdomSafePreview *out_preview,
    MartyrdomError **out_error);

MARTYRDOM_API void martyrdom_safe_preview_free(MartyrdomSafePreview preview);

/* max_bytes == 0 uses the coordinator's max_content_bytes. */
MARTYRDOM_API MartyrdomStatus martyrdom_structured_preview(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
    uint64_t max_bytes,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_parse_i30(
    const uint8_t *bytes,
    size_t len,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_parse_sqlite_preview(
    const uint8_t *bytes,
    size_t len,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_parse_finder_preview(
    const char *file_name,
    const uint8_t *bytes,
    size_t len,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/*
 * target_json: {"start":null|offset,"keys":[["SSID","..."],...]}
 * max_bytes == 0 uses the coordinator's max_content_bytes.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_wifi_preview(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
    const char *target_json,
    uint64_t max_bytes,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* kind must be "bmp" or "tiff". Returns {"width":W,"height":H}. */
MARTYRDOM_API MartyrdomStatus martyrdom_preflight_image(
    const char *kind,
    const uint8_t *bytes,
    size_t len,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* Parse untrusted UTF-8 HTML into an inert bounded SafeHtmlDocument JSON object. */
MARTYRDOM_API MartyrdomStatus martyrdom_parse_safe_html(
    const uint8_t *html_utf8,
    size_t html_len,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* ============================================================================
 * Workbench: Lab Analyzers
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_lab_list_readers(
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/*
 * Run a bounded on-demand Lab analyzer action against an indexed file.
 * action_json examples: {"kind":"schema"}, {"kind":"rows","table":"t","offset":0},
 * {"kind":"ocr"}, {"kind":"barcode"}, {"kind":"pdf","page":1,"barcode":false},
 * {"kind":"video"}, {"kind":"audio","modelPath":null}, {"kind":"records","reader":"..."}.
 * out_sheet_rgb_or_null receives raw RGB24 bytes when a contact sheet is generated.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_lab_run_action(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
    const char *action_json,
    MartyrdomBuffer *out_report_json,
    MartyrdomBuffer *out_sheet_rgb_or_null,
    MartyrdomError **out_error);

/* ============================================================================
 * Workbench: Investigation Workspaces
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_file_biography(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_compare_snapshots(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_a_id,
    const char *source_b_id,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* gap_minutes <= 0 uses the default (30 minutes). */
MARTYRDOM_API MartyrdomStatus martyrdom_activity_sessions(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    int64_t gap_minutes,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* mode must be "downloads" or "devices". */
MARTYRDOM_API MartyrdomStatus martyrdom_evidence_links(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    const char *mode,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* out_rgba_or_null receives optional thumbnail RGBA8 bytes when non-NULL. */
MARTYRDOM_API MartyrdomStatus martyrdom_gallery_analyze_file(
    const MartyrdomCore *core,
    const char *case_id,
    const char *file_id,
    bool ocr,
    MartyrdomBuffer *out_json,
    MartyrdomBuffer *out_rgba_or_null,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_gallery_cluster(
    const char *items_json,
    const char *filter_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_case_coverage(
    const MartyrdomCore *core,
    const char *case_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_geolocation_extract(
    const MartyrdomCore *core,
    const char *case_id,
    const char *query_json_or_null,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/*
 * Plan technique selection against the installed catalog for source_kind.
 * request_json_or_null: {"preset":"all"|"compatible"|"defaults"|"missing","selection":[...]}.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_plan_technique_selection(
    const MartyrdomCore *core,
    const char *case_id_or_null,
    const char *source_id_or_null,
    const char *source_kind,
    const char *request_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_artifact_taxonomy(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* ============================================================================
 * Workbench: Investigation Snapshot, Views, Notebook & HTML Report
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_investigation_snapshot_load(
    const MartyrdomCore *core,
    const char *case_id,
    const MartyrdomCancelToken *cancel_or_null,
    MartyrdomInvestigationSnapshot **out_snapshot,
    MartyrdomError **out_error);

/* Returns {"caseId":"...","rowCount":N,"partial":bool}. */
MARTYRDOM_API MartyrdomStatus martyrdom_investigation_snapshot_summary(
    const MartyrdomInvestigationSnapshot *snapshot,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* Returns JSON InvestigationItem or "null" if not present in the snapshot. */
MARTYRDOM_API MartyrdomStatus martyrdom_investigation_snapshot_get_item(
    const MartyrdomInvestigationSnapshot *snapshot,
    const char *source_id,
    const char *item_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* Returns JSON InvestigationItemPage. limit == 0 uses 250. */
MARTYRDOM_API MartyrdomStatus martyrdom_investigation_snapshot_page_items(
    const MartyrdomInvestigationSnapshot *snapshot,
    size_t offset,
    size_t limit,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API void martyrdom_investigation_snapshot_free(
    MartyrdomInvestigationSnapshot *snapshot);

/* limit == 0 uses 500. */
MARTYRDOM_API MartyrdomStatus martyrdom_investigation_query(
    const MartyrdomInvestigationSnapshot *snapshot,
    const char *query,
    size_t limit,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_investigation_timeline(
    const MartyrdomInvestigationSnapshot *snapshot,
    const char *request_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_investigation_conversations(
    const MartyrdomInvestigationSnapshot *snapshot,
    const char *request_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* limit == 0 uses 100. */
MARTYRDOM_API MartyrdomStatus martyrdom_investigation_graph_anchors(
    const MartyrdomInvestigationSnapshot *snapshot,
    const char *query_or_null,
    size_t limit,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_investigation_graph_neighbors(
    const MartyrdomInvestigationSnapshot *snapshot,
    const char *request_json,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* metric must be "phash", "dhash", or "ahash". limit == 0 uses 200. */
MARTYRDOM_API MartyrdomStatus martyrdom_investigation_similarity_references(
    const MartyrdomInvestigationSnapshot *snapshot,
    const char *metric,
    const char *filter_or_null,
    size_t limit,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_investigation_similarity_find(
    const MartyrdomInvestigationSnapshot *snapshot,
    const char *request_json,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_investigation_history(
    const MartyrdomInvestigationSnapshot *snapshot,
    const char *request_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_notebook_load(
    const MartyrdomCore *core,
    const char *case_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_notebook_upsert(
    const MartyrdomCore *core,
    const char *case_id,
    const char *entry_json,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_notebook_remove(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *kind,
    const char *entry_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_report_render_html(
    const MartyrdomCore *core,
    const char *case_id,
    const char *options_json_or_null,
    MartyrdomBuffer *out_html_utf8,
    MartyrdomError **out_error);

/*
 * Validates destination_path via export_destination(), renders the HTML report,
 * and writes atomically without overwriting an existing file.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_report_write_html(
    const MartyrdomCore *core,
    const char *case_id,
    const char *destination_path,
    const char *options_json_or_null,
    MartyrdomBuffer *out_path_utf8,
    MartyrdomError **out_error);

/* ============================================================================
 * Workbench: Memory, Linux Snapshot & Firmware
 * ============================================================================ */

MARTYRDOM_API MartyrdomStatus martyrdom_linux_snapshot_build(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_memory_explorer_load(
    const MartyrdomCore *core,
    const char *case_id,
    const char *primary_source_id,
    const char *other_source_id_or_null,
    bool other_is_disk,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_memory_compare_sources(
    const MartyrdomCore *core,
    const char *case_id,
    const char *before_source_id,
    const char *after_source_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_memory_timeline(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_memory_process_tree(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *filter_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_memory_related_evidence(
    const MartyrdomCore *core,
    const char *case_id,
    const char *memory_source_id,
    const char *disk_source_id_or_null,
    const char *filter_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_memory_coverage(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_memory_export_timeline_csv(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *destination_path,
    size_t *out_rows_written,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_memory_snapshot_attach(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *workspace_dir,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_memory_snapshot_run(
    const MartyrdomCore *core,
    const char *case_id,
    const char *source_id,
    const char *workspace_dir,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_firmware_scan(
    const char *image_path,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_firmware_import(
    const char *image_path,
    const char *destination_dir,
    const char *options_json_or_null,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_firmware_inspect_tree(
    const char *root_dir,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_firmware_merge_overlay(
    const char *lower_dir,
    const char *upper_dir,
    const char *output_dir,
    bool compare,
    MartyrdomBuffer *out_json,
    MartyrdomError **out_error);

/* ============================================================================
 * Live Session IPC & UI Control
 * ============================================================================ */

/*
 * Connect to a live Martyrdom Desktop session over authenticated loopback IPC.
 * token must be the 64-character hexadecimal session token from the desktop.
 * Free the returned handle with martyrdom_session_free().
 */
MARTYRDOM_API MartyrdomStatus martyrdom_session_connect(
    uint16_t port,
    const char *token,
    MartyrdomSession **out_session,
    MartyrdomError **out_error);

/*
 * Connect to a live Martyrdom Desktop session using MARTYRDOM_SESSION_PORT and
 * MARTYRDOM_SESSION_TOKEN from the process environment.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_session_connect_env(
    MartyrdomSession **out_session,
    MartyrdomError **out_error);

MARTYRDOM_API void martyrdom_session_free(MartyrdomSession *session);

/*
 * Invoke any non-secret live session operation (session.*, ui.*, core.*,
 * workbench.*). params_json_or_null may be NULL or empty (defaults to "{}").
 * secrets_json_or_null may be NULL or empty (when provided, parsed from a
 * zeroizing temporary copy). Rejects secret responses with
 * MARTYRDOM_STATUS_FORBIDDEN without writing to out_json_or_null.
 * out_json_or_null may be NULL when the caller does not need response JSON.
 */
MARTYRDOM_API MartyrdomStatus martyrdom_session_call(
    const MartyrdomSession *session,
    const char *op,
    const char *params_json_or_null,
    const char *secrets_json_or_null,
    MartyrdomBuffer *out_json_or_null,
    MartyrdomError **out_error);

/*
 * Invoke a live session operation that returns a binary payload alongside
 * optional metadata JSON (e.g. "core.read_file_range"). Rejects secret
 * responses with MARTYRDOM_STATUS_FORBIDDEN.
 * Free out_bytes and optional out_meta_json_or_null with martyrdom_buffer_free().
 */
MARTYRDOM_API MartyrdomStatus martyrdom_session_call_binary(
    const MartyrdomSession *session,
    const char *op,
    const char *params_json_or_null,
    const char *secrets_json_or_null,
    MartyrdomBuffer *out_meta_json_or_null,
    MartyrdomBuffer *out_bytes,
    MartyrdomError **out_error);

/*
 * Invoke a live session operation that may return sensitive plaintext
 * (e.g. "core.reveal_artifact_secret", "core.get_account_credential").
 * The JSON payload is written into a zeroizing MartyrdomSecretBuffer that MUST
 * be released with martyrdom_secret_buffer_free().
 */
MARTYRDOM_API MartyrdomStatus martyrdom_session_call_secret(
    const MartyrdomSession *session,
    const char *op,
    const char *params_json_or_null,
    const char *secrets_json_or_null,
    MartyrdomSecretBuffer *out_secret_json,
    MartyrdomError **out_error);

/* Typed live UI convenience wrappers (out_json_or_null may be NULL). */

MARTYRDOM_API MartyrdomStatus martyrdom_ui_get_state(
    const MartyrdomSession *session,
    MartyrdomBuffer *out_json_or_null,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_ui_navigate(
    const MartyrdomSession *session,
    const char *view,
    MartyrdomBuffer *out_json_or_null,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_ui_select_case(
    const MartyrdomSession *session,
    const char *case_id,
    MartyrdomBuffer *out_json_or_null,
    MartyrdomError **out_error);

/* Pass source_id_or_null == NULL to clear the active source filter. */
MARTYRDOM_API MartyrdomStatus martyrdom_ui_select_source(
    const MartyrdomSession *session,
    const char *source_id_or_null,
    MartyrdomBuffer *out_json_or_null,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_ui_select_file(
    const MartyrdomSession *session,
    const char *file_id,
    MartyrdomBuffer *out_json_or_null,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_ui_select_artifact(
    const MartyrdomSession *session,
    const char *artifact_id,
    MartyrdomBuffer *out_json_or_null,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_ui_open_tool(
    const MartyrdomSession *session,
    const char *tool,
    bool open,
    MartyrdomBuffer *out_json_or_null,
    MartyrdomError **out_error);

MARTYRDOM_API MartyrdomStatus martyrdom_ui_refresh(
    const MartyrdomSession *session,
    MartyrdomBuffer *out_json_or_null,
    MartyrdomError **out_error);

#ifdef __cplusplus
}
#endif

#endif /* MARTYRDOM_H */
