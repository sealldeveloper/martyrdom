use std::{
    ffi::{c_char, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    time::Duration,
};

use martyrdom_api::native::EventStreamNext;
use martyrdom_core::models::CaseEvent;
use serde::Serialize;

use crate::types::{
    FfiError, MartyrdomBuffer, MartyrdomCore, MartyrdomError, MartyrdomEventCallback,
    MartyrdomEventStream, MartyrdomStatus, MartyrdomSubscription, guard_ffi, optional_cstr,
    require_core, require_cstr, require_event_stream, require_out_ptr, write_json_out,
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_event_stream_open(
    core: *const MartyrdomCore,
    case_id_or_null: *const c_char,
    capacity: usize,
    out_stream: *mut *mut MartyrdomEventStream,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let core = unsafe { require_core(core) }?;
        let slot = unsafe { require_out_ptr(out_stream, "out_stream") }?;
        *slot = ptr::null_mut();
        let case_filter = unsafe { optional_cstr(case_id_or_null, "case_id") }?.map(str::to_owned);
        let effective_capacity = if capacity == 0 { 256 } else { capacity };
        let stream = core.open_event_stream(case_filter, effective_capacity);
        *slot = Box::into_raw(Box::new(MartyrdomEventStream {
            inner: Some(stream),
        }));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_event_stream_next(
    stream: *const MartyrdomEventStream,
    timeout_ms: u64,
    out_has_event: *mut bool,
    out_closed: *mut bool,
    out_json: *mut MartyrdomBuffer,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let stream = unsafe { require_event_stream(stream) }?;
        let has_event_slot = unsafe { require_out_ptr(out_has_event, "out_has_event") }?;
        let closed_slot = unsafe { require_out_ptr(out_closed, "out_closed") }?;
        let json_slot = unsafe { require_out_ptr(out_json, "out_json") }?;
        *has_event_slot = false;
        *closed_slot = false;
        *json_slot = MartyrdomBuffer::empty();

        let timeout = (timeout_ms > 0).then(|| Duration::from_millis(timeout_ms));
        match stream.next_timeout(timeout) {
            EventStreamNext::Event(published) => {
                let envelope = PublishedEventEnvelope {
                    case_id: published.case_id,
                    event: published.event,
                };
                let json = serde_json::to_string(&envelope).map_err(FfiError::json)?;
                *json_slot = MartyrdomBuffer::from_utf8(json);
                *has_event_slot = true;
            }
            EventStreamNext::Timeout => {}
            EventStreamNext::Closed => {
                *closed_slot = true;
            }
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_event_stream_dropped(
    stream: *const MartyrdomEventStream,
) -> u64 {
    if stream.is_null() {
        0
    } else {
        unsafe { (*stream).inner.as_ref().map_or(0, |s| s.dropped_count()) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_event_stream_free(stream: *mut MartyrdomEventStream) {
    if !stream.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            let mut boxed = Box::from_raw(stream);
            if let Some(s) = boxed.inner.take() {
                s.close();
            }
        }));
    }
}
