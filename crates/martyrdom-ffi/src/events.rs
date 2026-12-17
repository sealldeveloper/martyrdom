use std::{
    ffi::{c_char, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
};

use martyrdom_core::models::CaseEvent;
use serde::Serialize;

use crate::types::{
    FfiError, MartyrdomBuffer, MartyrdomCore, MartyrdomError, MartyrdomEventCallback,
    MartyrdomStatus, MartyrdomSubscription, guard_ffi, optional_cstr, require_core, require_cstr,
    require_out_ptr, write_json_out,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublishedEventEnvelope {
    case_id: String,
    event: CaseEvent,
}

#[derive(Clone, Copy)]
struct SendUserData(*mut c_void);
unsafe impl Send for SendUserData {}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_list_events_after(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    after_sequence: u64,
    limit: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let events = core.list_events_after(case_id, after_sequence, limit)?;
        write_json_out(out_json, &events)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_recent_events(
    core: *const MartyrdomCore,
    case_id: *const c_char,
    limit: usize,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let case_id = unsafe { require_cstr(case_id, "case_id") }?;
        let events = core.recent_events(case_id, limit)?;
        write_json_out(out_json, &events)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_subscribe_events(
    core: *const MartyrdomCore,
    case_id_or_null: *const c_char,
    callback: MartyrdomEventCallback,
    user_data: *mut c_void,
    out_subscription: *mut *mut MartyrdomSubscription,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let slot = unsafe { require_out_ptr(out_subscription, "out_subscription") }?;
        *slot = ptr::null_mut();
        let cb = callback.ok_or_else(|| FfiError::invalid_arg("callback must not be null"))?;
        let case_filter = unsafe { optional_cstr(case_id_or_null, "case_id") }?.map(str::to_owned);
        let user = SendUserData(user_data);

        let subscription = core.subscribe_events(case_filter, move |published| {
            let user = user;
            let envelope = PublishedEventEnvelope {
                case_id: published.case_id,
                event: published.event,
            };
            if let Ok(mut json) = serde_json::to_string(&envelope) {
                let len = json.len();
                json.push('\0');
                let ptr = json.as_ptr();
                let user_ptr = user.0;
                let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                    cb(ptr, len, user_ptr);
                }));
            }
        });

        *slot = Box::into_raw(Box::new(MartyrdomSubscription {
            inner: Some(subscription),
        }));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_subscription_free(subscription: *mut MartyrdomSubscription) {
    if !subscription.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            let mut boxed = Box::from_raw(subscription);
            if let Some(sub) = boxed.inner.take() {
                sub.unsubscribe();
            }
        }));
    }
}
