use std::ffi::c_char;

use martyrdom_core::models::{
    AnalysisSecretInput, AnalysisSecretKind, BitlockerSourceUnlock, CreateAnalysisRun,
    CreateDataSource, EphemeralSecret,
};

use crate::types::{
    FfiError, FfiResult, MartyrdomError, MartyrdomSecretKind, MartyrdomStatus, guard_ffi,
    require_cstr, require_utf8_bytes,
};

#[derive(Default)]
pub struct MartyrdomSecretBag {
    bitlocker_unlock: Option<BitlockerSourceUnlock>,
    analysis_secrets: Vec<AnalysisSecretInput>,
    firefox_primary_password: Option<EphemeralSecret>,
    chromium_safe_storage_password: Option<EphemeralSecret>,
    chromium_master_key_hex: Option<EphemeralSecret>,
    electron_safe_storage_password: Option<EphemeralSecret>,
    electron_master_key_hex: Option<EphemeralSecret>,
}

impl MartyrdomSecretBag {
    pub(crate) fn clear(&mut self) {
        self.bitlocker_unlock = None;
        self.analysis_secrets.clear();
        self.firefox_primary_password = None;
        self.chromium_safe_storage_password = None;
        self.chromium_master_key_hex = None;
        self.electron_safe_storage_password = None;
        self.electron_master_key_hex = None;
    }

    pub(crate) fn apply_to_create_source(
        &mut self,
        request: &mut CreateDataSource,
    ) -> FfiResult<()> {
        if let Some(unlock) = self.bitlocker_unlock.take() {
            request.bitlocker_unlock = Some(unlock);
        }
        Ok(())
    }

    pub(crate) fn apply_to_analysis_run(
        &mut self,
        request: &mut CreateAnalysisRun,
    ) -> FfiResult<()> {
        if !self.analysis_secrets.is_empty() {
            request.analysis_secrets = std::mem::take(&mut self.analysis_secrets);
        }
        if let Some(secret) = self.firefox_primary_password.take() {
            request.firefox_primary_password = Some(secret);
        }
        if let Some(secret) = self.chromium_safe_storage_password.take() {
            request.chromium_safe_storage_password = Some(secret);
        }
        if let Some(secret) = self.chromium_master_key_hex.take() {
            request.chromium_master_key_hex = Some(secret);
        }
        if let Some(secret) = self.electron_safe_storage_password.take() {
            request.electron_safe_storage_password = Some(secret);
        }
        if let Some(secret) = self.electron_master_key_hex.take() {
            request.electron_master_key_hex = Some(secret);
        }
        Ok(())
    }
}

pub(crate) fn reject_json_secrets_in_create_source(request: &CreateDataSource) -> FfiResult<()> {
    if request.bitlocker_unlock.is_some() {
        return Err(FfiError::bad_request(
            "BitLocker recovery passwords must be supplied via MartyrdomSecretBag, never in request JSON",
        ));
    }
    Ok(())
}

pub(crate) fn reject_json_secrets_in_analysis_run(request: &CreateAnalysisRun) -> FfiResult<()> {
    if !request.analysis_secrets.is_empty()
        || request.firefox_primary_password.is_some()
        || request.chromium_safe_storage_password.is_some()
        || request.chromium_master_key_hex.is_some()
        || request.electron_safe_storage_password.is_some()
        || request.electron_master_key_hex.is_some()
    {
        return Err(FfiError::bad_request(
            "ephemeral analysis secrets must be supplied via MartyrdomSecretBag, never in request JSON",
        ));
    }
    Ok(())
}

fn require_bag_mut<'a>(bag: *mut MartyrdomSecretBag) -> FfiResult<&'a mut MartyrdomSecretBag> {
    if bag.is_null() {
        return Err(FfiError::invalid_arg("secret bag must not be null"));
    }
    Ok(unsafe { &mut *bag })
}

#[unsafe(no_mangle)]
pub extern "C" fn martyrdom_secret_bag_new() -> *mut MartyrdomSecretBag {
    Box::into_raw(Box::new(MartyrdomSecretBag::default()))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_secret_bag_set_bitlocker_unlock(
    bag: *mut MartyrdomSecretBag,
    volume_object_id: *const c_char,
    recovery_password: *const u8,
    recovery_password_len: usize,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let bag = require_bag_mut(bag)?;
        let volume_object_id = unsafe { require_cstr(volume_object_id, "volume_object_id") }?;
        let password =
            unsafe { require_utf8_bytes(recovery_password, recovery_password_len, "recovery_password") }?;
        bag.bitlocker_unlock = Some(BitlockerSourceUnlock {
            volume_object_id: volume_object_id.to_owned(),
            recovery_password: EphemeralSecret::new(password.to_owned()),
        });
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_secret_bag_add_analysis_secret(
    bag: *mut MartyrdomSecretBag,
    technique_id: *const c_char,
    slot: *const c_char,
    kind: MartyrdomSecretKind,
    value: *const u8,
    value_len: usize,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let bag = require_bag_mut(bag)?;
        let technique_id = unsafe { require_cstr(technique_id, "technique_id") }?;
        let slot = unsafe { require_cstr(slot, "slot") }?;
        let text = unsafe { require_utf8_bytes(value, value_len, "value") }?;
        let mapped_kind = match kind {
            MartyrdomSecretKind::Password => AnalysisSecretKind::Password,
            MartyrdomSecretKind::RecoveryPassword => AnalysisSecretKind::RecoveryPassword,
            MartyrdomSecretKind::RawKeyHex => AnalysisSecretKind::RawKeyHex,
            MartyrdomSecretKind::Text => AnalysisSecretKind::Text,
        };
        if bag.analysis_secrets.len() >= 48 {
            return Err(FfiError::bad_request(
                "secret bag accepts at most 48 analysis secret entries",
            ));
        }
        bag.analysis_secrets.push(AnalysisSecretInput {
            technique_id: technique_id.to_owned(),
            slot: slot.to_owned(),
            kind: mapped_kind,
            value: EphemeralSecret::new(text.to_owned()),
        });
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_secret_bag_set_firefox_primary_password(
    bag: *mut MartyrdomSecretBag,
    value: *const u8,
    value_len: usize,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let bag = require_bag_mut(bag)?;
        let text = unsafe { require_utf8_bytes(value, value_len, "value") }?;
        bag.firefox_primary_password = Some(EphemeralSecret::new(text.to_owned()));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_secret_bag_set_chromium_safe_storage_password(
    bag: *mut MartyrdomSecretBag,
    value: *const u8,
    value_len: usize,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let bag = require_bag_mut(bag)?;
        let text = unsafe { require_utf8_bytes(value, value_len, "value") }?;
        bag.chromium_safe_storage_password = Some(EphemeralSecret::new(text.to_owned()));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_secret_bag_set_chromium_master_key_hex(
    bag: *mut MartyrdomSecretBag,
    value: *const u8,
    value_len: usize,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let bag = require_bag_mut(bag)?;
        let text = unsafe { require_utf8_bytes(value, value_len, "value") }?;
        bag.chromium_master_key_hex = Some(EphemeralSecret::new(text.to_owned()));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_secret_bag_set_electron_safe_storage_password(
    bag: *mut MartyrdomSecretBag,
    value: *const u8,
    value_len: usize,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let bag = require_bag_mut(bag)?;
        let text = unsafe { require_utf8_bytes(value, value_len, "value") }?;
        bag.electron_safe_storage_password = Some(EphemeralSecret::new(text.to_owned()));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_secret_bag_set_electron_master_key_hex(
    bag: *mut MartyrdomSecretBag,
    value: *const u8,
    value_len: usize,
    out_error: *mut *mut MartyrdomError,
) -> MartyrdomStatus {
    guard_ffi(out_error, || {
        let bag = require_bag_mut(bag)?;
        let text = unsafe { require_utf8_bytes(value, value_len, "value") }?;
        bag.electron_master_key_hex = Some(EphemeralSecret::new(text.to_owned()));
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_secret_bag_clear(bag: *mut MartyrdomSecretBag) {
    if !bag.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            unsafe { (*bag).clear() };
        }));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn martyrdom_secret_bag_free(bag: *mut MartyrdomSecretBag) {
    if !bag.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut boxed = unsafe { Box::from_raw(bag) };
            boxed.clear();
        }));
    }
}
