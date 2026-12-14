#ifndef MARTYRDOM_TSK_BRIDGE_H
#define MARTYRDOM_TSK_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define PM_TSK_EXPORT __declspec(dllexport)
#else
#define PM_TSK_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define PM_TSK_BRIDGE_ABI_VERSION 1u
#define PM_TSK_CAPABILITY_READ_ONLY_TSK (UINT64_C(1) << 0)
#define PM_TSK_CAPABILITY_BITLOCKER_RECOVERY_PASSWORD (UINT64_C(1) << 1)

typedef struct pm_tsk_buffer {
    uint8_t *data;
    size_t len;
} pm_tsk_buffer;

typedef int (*pm_tsk_is_canceled_fn)(void *context);
typedef void (*pm_tsk_progress_fn)(const uint8_t *json, size_t len, void *context);

/*
 * The bridge must be compiled against the exact packaged libtsk build.
 * It must open source paths/devices read-only and must not write to source media.
 */
PM_TSK_EXPORT uint32_t pm_tsk_bridge_abi_version(void);
PM_TSK_EXPORT const char *pm_tsk_version(void);

/*
 * Optional ABI-v1 extension. Bridges without this symbol are treated as legacy
 * read-only TSK bridges with no BitLocker support. A bridge must advertise the
 * BitLocker bit only when libbde is linked and the secret entry point below is
 * present. Decryption must remain random-access; a plaintext image must never
 * be materialized.
 */
PM_TSK_EXPORT uint64_t pm_tsk_bridge_capabilities(void);

/*
 * request_json is a UTF-8 object:
 *   {"protocol":"martyrdom.tsk-worker/v1","bridge_abi":1,
 *    "operation":{...BackendOperation...}}
 *
 * output must be allocated by the bridge and contain exactly one UTF-8 object:
 *   {"result":{...BackendResult...}}
 * or
 *   {"error":{"code":"...","message":"...","recoverable":true,
 *             "details":{}}}
 *
 * Long loops must call is_canceled(context), stop promptly when it returns 1,
 * and may emit ProgressUpdate JSON through progress(). Diagnostics belong on
 * stderr; never print to stdout. Return 0 for a structurally valid response.
 */
PM_TSK_EXPORT int pm_tsk_execute_json(
    const uint8_t *request_json,
    size_t request_len,
    pm_tsk_is_canceled_fn is_canceled,
    pm_tsk_progress_fn progress,
    void *context,
    pm_tsk_buffer *output);

/*
 * Optional secret-bearing entry point. request_json contains only a redacted
 * placeholder. secret is the validated 48-digit numerical recovery password
 * and must never be logged, copied into output, placed in argv/environment, or
 * retained after the call. The bridge must wipe temporary secret/key buffers.
 */
PM_TSK_EXPORT int pm_tsk_execute_json_with_secret(
    const uint8_t *request_json,
    size_t request_len,
    const uint8_t *secret,
    size_t secret_len,
    pm_tsk_is_canceled_fn is_canceled,
    pm_tsk_progress_fn progress,
    void *context,
    pm_tsk_buffer *output);

PM_TSK_EXPORT void pm_tsk_free_buffer(pm_tsk_buffer buffer);

#ifdef __cplusplus
}
#endif

#endif
