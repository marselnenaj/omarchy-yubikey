//! YubiKey operations through system libfido2 using nonresident credentials.
//! Credential creation may require a PIN; hmac-secret retrieval requires touch only.

use anyhow::{bail, Result};
use std::ffi::{c_char, c_int, CStr, CString};
use std::marker::PhantomData;
use std::ptr::{self, NonNull};
use zeroize::Zeroizing;

pub const RP_ID: &str = "omarchy-yubikey.keyring-unlock";

mod sys {
    use std::ffi::{c_char, c_int};

    #[repr(C)]
    pub struct fido_dev_t {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct fido_dev_info_t {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct fido_cred_t {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct fido_assert_t {
        _private: [u8; 0],
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    #[allow(dead_code)]
    pub enum fido_opt_t {
        Omit = 0,
        False = 1,
        True = 2,
    }

    pub const FIDO_DEBUG: c_int = 0x01;
    pub const FIDO_OK: c_int = 0x00;

    pub const FIDO_ERR_OPERATION_DENIED: c_int = 0x27;
    pub const FIDO_ERR_KEEPALIVE_CANCEL: c_int = 0x2d;
    pub const FIDO_ERR_NO_CREDENTIALS: c_int = 0x2e;
    pub const FIDO_ERR_USER_ACTION_TIMEOUT: c_int = 0x2f;
    pub const FIDO_ERR_PIN_INVALID: c_int = 0x31;
    pub const FIDO_ERR_PIN_BLOCKED: c_int = 0x32;
    pub const FIDO_ERR_PIN_REQUIRED: c_int = 0x36;
    pub const FIDO_ERR_ACTION_TIMEOUT: c_int = 0x3a;
    pub const FIDO_ERR_UV_INVALID: c_int = 0x3f;

    pub const COSE_ES256: c_int = -7;
    pub const FIDO_EXT_HMAC_SECRET: c_int = 0x01;

    extern "C" {
        pub fn fido_init(flags: c_int);
        pub fn fido_strerr(n: c_int) -> *const c_char;

        pub fn fido_dev_info_new(n: usize) -> *mut fido_dev_info_t;
        pub fn fido_dev_info_free(devlist_p: *mut *mut fido_dev_info_t, n: usize);
        pub fn fido_dev_info_manifest(devlist: *mut fido_dev_info_t, ilen: usize, olen: *mut usize) -> c_int;
        pub fn fido_dev_info_ptr(devlist: *const fido_dev_info_t, i: usize) -> *const fido_dev_info_t;
        pub fn fido_dev_info_path(di: *const fido_dev_info_t) -> *const c_char;
        pub fn fido_dev_info_product_string(di: *const fido_dev_info_t) -> *const c_char;

        pub fn fido_dev_new() -> *mut fido_dev_t;
        pub fn fido_dev_open(dev: *mut fido_dev_t, path: *const c_char) -> c_int;
        pub fn fido_dev_close(dev: *mut fido_dev_t) -> c_int;
        pub fn fido_dev_free(dev_p: *mut *mut fido_dev_t);
        pub fn fido_dev_cancel(dev: *mut fido_dev_t) -> c_int;
        pub fn fido_dev_make_cred(dev: *mut fido_dev_t, cred: *mut fido_cred_t, pin: *const c_char) -> c_int;
        pub fn fido_dev_get_assert(dev: *mut fido_dev_t, assert: *mut fido_assert_t, pin: *const c_char) -> c_int;

        pub fn fido_cred_new() -> *mut fido_cred_t;
        pub fn fido_cred_free(cred_p: *mut *mut fido_cred_t);
        pub fn fido_cred_set_clientdata_hash(cred: *mut fido_cred_t, ptr: *const u8, len: usize) -> c_int;
        pub fn fido_cred_set_rp(cred: *mut fido_cred_t, id: *const c_char, name: *const c_char) -> c_int;
        pub fn fido_cred_set_user(
            cred: *mut fido_cred_t,
            user_id: *const u8,
            user_id_len: usize,
            name: *const c_char,
            display_name: *const c_char,
            icon: *const c_char,
        ) -> c_int;
        pub fn fido_cred_set_type(cred: *mut fido_cred_t, cose_alg: c_int) -> c_int;
        pub fn fido_cred_set_extensions(cred: *mut fido_cred_t, flags: c_int) -> c_int;
        pub fn fido_cred_id_ptr(cred: *const fido_cred_t) -> *const u8;
        pub fn fido_cred_id_len(cred: *const fido_cred_t) -> usize;

        pub fn fido_assert_new() -> *mut fido_assert_t;
        pub fn fido_assert_free(assert_p: *mut *mut fido_assert_t);
        pub fn fido_assert_set_rp(assert: *mut fido_assert_t, id: *const c_char) -> c_int;
        pub fn fido_assert_set_clientdata_hash(assert: *mut fido_assert_t, ptr: *const u8, len: usize) -> c_int;
        pub fn fido_assert_allow_cred(assert: *mut fido_assert_t, ptr: *const u8, len: usize) -> c_int;
        pub fn fido_assert_set_up(assert: *mut fido_assert_t, up: fido_opt_t) -> c_int;
        pub fn fido_assert_set_uv(assert: *mut fido_assert_t, uv: fido_opt_t) -> c_int;
        pub fn fido_assert_set_extensions(assert: *mut fido_assert_t, flags: c_int) -> c_int;
        pub fn fido_assert_set_hmac_salt(assert: *mut fido_assert_t, ptr: *const u8, len: usize) -> c_int;
        pub fn fido_assert_count(assert: *const fido_assert_t) -> usize;
        pub fn fido_assert_id_ptr(assert: *const fido_assert_t, idx: usize) -> *const u8;
        pub fn fido_assert_id_len(assert: *const fido_assert_t, idx: usize) -> usize;
        pub fn fido_assert_hmac_secret_ptr(assert: *const fido_assert_t, idx: usize) -> *const u8;
        pub fn fido_assert_hmac_secret_len(assert: *const fido_assert_t, idx: usize) -> usize;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FidoError {
    Code(c_int),
    Allocation,
    InvalidInput,
}

impl std::fmt::Display for FidoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FidoError::Code(code) => {
                // SAFETY: fido_strerr returns a static NUL-terminated string.
                let ptr = unsafe { sys::fido_strerr(*code) };
                if ptr.is_null() {
                    write!(f, "libfido2 error 0x{code:02x}")
                } else {
                    let msg = unsafe { CStr::from_ptr(ptr) }.to_string_lossy();
                    f.write_str(&msg)
                }
            }
            FidoError::Allocation => f.write_str("libfido2 memory allocation failed"),
            FidoError::InvalidInput => f.write_str("invalid NUL byte in libfido2 input"),
        }
    }
}

impl std::error::Error for FidoError {}

fn check(rc: c_int) -> std::result::Result<(), FidoError> {
    if rc == sys::FIDO_OK {
        Ok(())
    } else {
        Err(FidoError::Code(rc))
    }
}

/// Convert a possibly null C string pointer into an owned `CString`.
///
/// SAFETY: If `ptr` is non-null, it must point to a valid NUL-terminated C string.
unsafe fn cstring_from_ptr(ptr: *const c_char) -> CString {
    if ptr.is_null() {
        CString::default()
    } else {
        unsafe { CStr::from_ptr(ptr) }.to_owned()
    }
}

/// Copy a byte buffer returned by libfido2, handling null or zero-length pointers safely.
///
/// SAFETY: If `ptr` is non-null and `len > 0`, `ptr` must be valid for `len` readable bytes.
unsafe fn bytes_from_ptr(ptr: *const u8, len: usize) -> Vec<u8> {
    if ptr.is_null() || len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec()
    }
}

fn pin_cstr(pin: &str) -> std::result::Result<Zeroizing<Vec<u8>>, FidoError> {
    if pin.as_bytes().contains(&0) {
        return Err(FidoError::InvalidInput);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(pin.len() + 1));
    bytes.extend_from_slice(pin.as_bytes());
    bytes.push(0);
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub path: CString,
    pub product: CString,
}

impl DeviceInfo {
    fn open(&self) -> std::result::Result<Device, FidoError> {
        let ptr = NonNull::new(unsafe { sys::fido_dev_new() }).ok_or(FidoError::Allocation)?;
        if let Err(err) = check(unsafe { sys::fido_dev_open(ptr.as_ptr(), self.path.as_ptr()) }) {
            let mut raw = ptr.as_ptr();
            unsafe { sys::fido_dev_free(&mut raw) };
            return Err(err);
        }
        Ok(Device { ptr })
    }
}

pub struct Device {
    ptr: NonNull<sys::fido_dev_t>,
}

impl Drop for Device {
    fn drop(&mut self) {
        unsafe {
            let _ = sys::fido_dev_close(self.ptr.as_ptr());
            let mut raw = self.ptr.as_ptr();
            sys::fido_dev_free(&mut raw);
        }
    }
}

struct DeviceList {
    ptr: NonNull<sys::fido_dev_info_t>,
    found: usize,
    capacity: usize,
}

impl DeviceList {
    fn enumerate(max: usize) -> std::result::Result<Self, FidoError> {
        let ptr = NonNull::new(unsafe { sys::fido_dev_info_new(max) }).ok_or(FidoError::Allocation)?;
        let mut found = 0;
        if let Err(err) = check(unsafe { sys::fido_dev_info_manifest(ptr.as_ptr(), max, &mut found) }) {
            let mut raw = ptr.as_ptr();
            unsafe { sys::fido_dev_info_free(&mut raw, max) };
            return Err(err);
        }
        Ok(Self { ptr, found: found.min(max), capacity: max })
    }

    fn infos(&self) -> Vec<DeviceInfo> {
        (0..self.found)
            .map(|i| unsafe {
                let info = sys::fido_dev_info_ptr(self.ptr.as_ptr(), i);
                DeviceInfo {
                    path: cstring_from_ptr(sys::fido_dev_info_path(info)),
                    product: cstring_from_ptr(sys::fido_dev_info_product_string(info)),
                }
            })
            .collect()
    }
}

impl Drop for DeviceList {
    fn drop(&mut self) {
        let mut raw = self.ptr.as_ptr();
        unsafe { sys::fido_dev_info_free(&mut raw, self.capacity) };
    }
}

struct Cred(NonNull<sys::fido_cred_t>);

impl Cred {
    fn new() -> std::result::Result<Self, FidoError> {
        NonNull::new(unsafe { sys::fido_cred_new() }).map(Self).ok_or(FidoError::Allocation)
    }

    fn as_ptr(&self) -> *mut sys::fido_cred_t {
        self.0.as_ptr()
    }
}

impl Drop for Cred {
    fn drop(&mut self) {
        let mut raw = self.0.as_ptr();
        unsafe { sys::fido_cred_free(&mut raw) };
    }
}

struct Assert(NonNull<sys::fido_assert_t>);

impl Assert {
    fn new() -> std::result::Result<Self, FidoError> {
        NonNull::new(unsafe { sys::fido_assert_new() }).map(Self).ok_or(FidoError::Allocation)
    }

    fn as_ptr(&self) -> *mut sys::fido_assert_t {
        self.0.as_ptr()
    }
}

impl Drop for Assert {
    fn drop(&mut self) {
        let mut raw = self.0.as_ptr();
        unsafe { sys::fido_assert_free(&mut raw) };
    }
}

/// Enable libfido2 debug logging when `KEYRING_UNLOCK_DEBUG` is set.
pub fn init() {
    let flags = if std::env::var_os("KEYRING_UNLOCK_DEBUG").is_some() { sys::FIDO_DEBUG } else { 0 };
    unsafe { sys::fido_init(flags) };
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect(&tr!("System random source is unavailable"));
    buf
}

pub fn devices() -> Result<Vec<(DeviceInfo, Device)>> {
    let mut found = Vec::new();
    for info in DeviceList::enumerate(8).map_err(fido_error)?.infos() {
        match info.open() {
            Ok(dev) => found.push((info, dev)),
            Err(e) => eprintln!("{}", tr!("Could not open %1: %2", info.path.to_string_lossy(), describe(&e))),
        }
    }
    Ok(found)
}

fn code(e: &FidoError) -> Option<c_int> {
    match e {
        FidoError::Code(c) => Some(*c),
        _ => None,
    }
}

/// The key touch timed out or the pending request was cancelled.
#[derive(Debug)]
pub struct NotTouched;

impl std::fmt::Display for NotTouched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&tr!("Security key touch timed out or was cancelled"))
    }
}

impl std::error::Error for NotTouched {}

fn not_touched(e: &FidoError) -> bool {
    matches!(code(e), Some(c) if [
        sys::FIDO_ERR_ACTION_TIMEOUT,
        sys::FIDO_ERR_USER_ACTION_TIMEOUT,
        sys::FIDO_ERR_OPERATION_DENIED,
        sys::FIDO_ERR_KEEPALIVE_CANCEL,
    ].contains(&c))
}

/// Cancel a pending key touch from another thread using `fido_dev_cancel`.
pub struct Cancel<'a> {
    ptr: NonNull<sys::fido_dev_t>,
    _device: PhantomData<&'a Device>,
}

// SAFETY: fido_dev_cancel only sends CTAPHID_CANCEL through the open device.
// It does not mutate state read by the pending request on the other thread.
unsafe impl Send for Cancel<'_> {}
unsafe impl Sync for Cancel<'_> {}

impl<'a> Cancel<'a> {
    pub fn new(dev: &'a Device) -> Self {
        Self { ptr: dev.ptr, _device: PhantomData }
    }

    pub fn cancel(&self) {
        unsafe {
            let _ = sys::fido_dev_cancel(self.ptr.as_ptr());
        }
    }
}

pub fn needs_pin(e: &FidoError) -> bool {
    matches!(code(e), Some(c) if c == sys::FIDO_ERR_PIN_REQUIRED || c == sys::FIDO_ERR_UV_INVALID)
}

pub fn describe(e: &FidoError) -> String {
    match code(e) {
        Some(c) if c == sys::FIDO_ERR_ACTION_TIMEOUT || c == sys::FIDO_ERR_USER_ACTION_TIMEOUT => {
            tr!("Security key touch timed out")
        }
        Some(c) if c == sys::FIDO_ERR_NO_CREDENTIALS => tr!("This key is not enrolled"),
        Some(c) if c == sys::FIDO_ERR_PIN_INVALID => tr!("Incorrect FIDO2 PIN"),
        Some(c) if c == sys::FIDO_ERR_PIN_BLOCKED => tr!("FIDO2 PIN is blocked"),
        Some(c) if c == sys::FIDO_ERR_OPERATION_DENIED || c == sys::FIDO_ERR_KEEPALIVE_CANCEL => {
            tr!("Security key touch timed out or was cancelled")
        }
        Some(c) => tr!("libfido2 error 0x%1", format!("{c:02x}")),
        None => e.to_string(),
    }
}

fn fido_error(e: FidoError) -> anyhow::Error {
    anyhow::anyhow!(describe(&e))
}

/// Create a nonresident ES256 credential with hmac-secret, requiring one touch.
pub fn make_credential(dev: &Device, pin: Option<&str>) -> std::result::Result<Vec<u8>, FidoError> {
    let cred = build_credential(&random::<32>(), &random::<16>())?;
    let pin_buf = pin.map(pin_cstr).transpose()?;
    let pin_ptr = pin_buf.as_ref().map_or(ptr::null(), |b| b.as_ptr().cast::<c_char>());
    unsafe {
        check(sys::fido_dev_make_cred(dev.ptr.as_ptr(), cred.as_ptr(), pin_ptr))?;
        Ok(bytes_from_ptr(sys::fido_cred_id_ptr(cred.as_ptr()), sys::fido_cred_id_len(cred.as_ptr())))
    }
}

fn build_credential(cdh: &[u8; 32], user_id: &[u8; 16]) -> std::result::Result<Cred, FidoError> {
    let cred = Cred::new()?;
    let rp_id = CString::new(RP_ID).map_err(|_| FidoError::InvalidInput)?;
    let rp_name = CString::new("Unlock GNOME Keyring").map_err(|_| FidoError::InvalidInput)?;
    let user_name = CString::new("keyring-unlock").map_err(|_| FidoError::InvalidInput)?;
    let display_name = CString::new("GNOME Keyring").map_err(|_| FidoError::InvalidInput)?;
    unsafe {
        check(sys::fido_cred_set_clientdata_hash(cred.as_ptr(), cdh.as_ptr(), cdh.len()))?;
        check(sys::fido_cred_set_rp(cred.as_ptr(), rp_id.as_ptr(), rp_name.as_ptr()))?;
        check(sys::fido_cred_set_user(
            cred.as_ptr(),
            user_id.as_ptr(),
            user_id.len(),
            user_name.as_ptr(),
            display_name.as_ptr(),
            ptr::null(),
        ))?;
        check(sys::fido_cred_set_type(cred.as_ptr(), sys::COSE_ES256))?;
        check(sys::fido_cred_set_extensions(cred.as_ptr(), sys::FIDO_EXT_HMAC_SECRET))?;
    }
    Ok(cred)
}

fn build_probe_assert(cdh: &[u8; 32], credential_ids: &[&[u8]]) -> std::result::Result<Assert, FidoError> {
    let assert = Assert::new()?;
    let rp_id = CString::new(RP_ID).map_err(|_| FidoError::InvalidInput)?;
    unsafe {
        check(sys::fido_assert_set_rp(assert.as_ptr(), rp_id.as_ptr()))?;
        check(sys::fido_assert_set_clientdata_hash(assert.as_ptr(), cdh.as_ptr(), cdh.len()))?;
        for id in credential_ids {
            check(sys::fido_assert_allow_cred(assert.as_ptr(), id.as_ptr(), id.len()))?;
        }
        check(sys::fido_assert_set_up(assert.as_ptr(), sys::fido_opt_t::False))?;
    }
    Ok(assert)
}

fn extract_probe_id(assert: &Assert, credential_ids: &[&[u8]]) -> Vec<u8> {
    let id = unsafe {
        if sys::fido_assert_count(assert.as_ptr()) > 0 {
            bytes_from_ptr(sys::fido_assert_id_ptr(assert.as_ptr(), 0), sys::fido_assert_id_len(assert.as_ptr(), 0))
        } else {
            Vec::new()
        }
    };
    // A key may omit the credential ID when the allow list contains only one entry.
    if id.is_empty() && credential_ids.len() == 1 {
        return credential_ids[0].to_vec();
    }
    id
}

/// Probe for a recognized credential without requiring a touch (`up=false`).
pub fn probe(dev: &Device, credential_ids: &[&[u8]]) -> Result<Option<Vec<u8>>> {
    if credential_ids.is_empty() {
        return Ok(None);
    }
    let assert = build_probe_assert(&random::<32>(), credential_ids).map_err(fido_error)?;
    match check(unsafe { sys::fido_dev_get_assert(dev.ptr.as_ptr(), assert.as_ptr(), ptr::null()) }) {
        Ok(()) => Ok(Some(extract_probe_id(&assert, credential_ids))),
        Err(e) if code(&e) == Some(sys::FIDO_ERR_NO_CREDENTIALS) => Ok(None),
        Err(e) => Err(fido_error(e)),
    }
}

fn build_hmac_assert_with_uv(
    cdh: &[u8; 32],
    credential_id: &[u8],
    salt: &[u8],
    uv: bool,
) -> std::result::Result<Assert, FidoError> {
    let assert = Assert::new()?;
    let rp_id = CString::new(RP_ID).map_err(|_| FidoError::InvalidInput)?;
    unsafe {
        check(sys::fido_assert_set_rp(assert.as_ptr(), rp_id.as_ptr()))?;
        check(sys::fido_assert_set_clientdata_hash(assert.as_ptr(), cdh.as_ptr(), cdh.len()))?;
        check(sys::fido_assert_allow_cred(assert.as_ptr(), credential_id.as_ptr(), credential_id.len()))?;
        check(sys::fido_assert_set_up(assert.as_ptr(), sys::fido_opt_t::True))?;
        if uv {
            check(sys::fido_assert_set_uv(assert.as_ptr(), sys::fido_opt_t::True))?;
        }
        check(sys::fido_assert_set_extensions(assert.as_ptr(), sys::FIDO_EXT_HMAC_SECRET))?;
        check(sys::fido_assert_set_hmac_salt(assert.as_ptr(), salt.as_ptr(), salt.len()))?;
    }
    Ok(assert)
}

#[cfg(test)]
fn build_hmac_assert(cdh: &[u8; 32], credential_id: &[u8], salt: &[u8]) -> std::result::Result<Assert, FidoError> {
    build_hmac_assert_with_uv(cdh, credential_id, salt, false)
}

fn extract_hmac_secret(assert: &Assert) -> Result<Zeroizing<Vec<u8>>> {
    unsafe {
        if sys::fido_assert_count(assert.as_ptr()) == 0 {
            bail!(tr!("Security key returned no assertion"));
        }
        let secret = Zeroizing::new(bytes_from_ptr(
            sys::fido_assert_hmac_secret_ptr(assert.as_ptr(), 0),
            sys::fido_assert_hmac_secret_len(assert.as_ptr(), 0),
        ));
        if secret.len() != 32 {
            bail!(tr!("Security key returned an invalid hmac-secret length (%1 bytes; expected 32)", secret.len()));
        }
        Ok(secret)
    }
}

/// Retrieve hmac-secret for `salt`. When `uv` is true, require FIDO2 user
/// verification (PIN/biometric) so enrollment and unlock share the UV secret.
pub fn hmac_secret_with_uv(
    dev: &Device,
    credential_id: &[u8],
    salt: &[u8],
    uv: bool,
    pin: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    let assert = build_hmac_assert_with_uv(&random::<32>(), credential_id, salt, uv).map_err(fido_error)?;
    let pin_buf = pin.map(pin_cstr).transpose().map_err(fido_error)?;
    let pin_ptr = pin_buf.as_ref().map_or(ptr::null(), |b| b.as_ptr().cast::<c_char>());
    check(unsafe { sys::fido_dev_get_assert(dev.ptr.as_ptr(), assert.as_ptr(), pin_ptr) }).map_err(|e| {
        if not_touched(&e) {
            anyhow::Error::new(NotTouched)
        } else {
            fido_error(e)
        }
    })?;
    extract_hmac_secret(&assert)
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" {
        fn fido_cred_rp_id(cred: *const sys::fido_cred_t) -> *const c_char;
        fn fido_cred_type(cred: *const sys::fido_cred_t) -> c_int;
        fn fido_cred_set_id(cred: *mut sys::fido_cred_t, ptr: *const u8, len: usize) -> c_int;
        fn fido_assert_rp_id(assert: *const sys::fido_assert_t) -> *const c_char;
        fn fido_assert_set_count(assert: *mut sys::fido_assert_t, n: usize) -> c_int;
        fn fido_assert_set_hmac_secret(
            assert: *mut sys::fido_assert_t,
            idx: usize,
            ptr: *const u8,
            len: usize,
        ) -> c_int;
    }

    #[test]
    fn links_system_libfido2_error_strings() {
        let ok = FidoError::Code(sys::FIDO_OK).to_string();
        assert!(!ok.is_empty());
        let no_cred = FidoError::Code(sys::FIDO_ERR_NO_CREDENTIALS).to_string();
        assert!(!no_cred.is_empty());
    }

    #[test]
    fn maps_pin_and_touch_errors() {
        assert!(needs_pin(&FidoError::Code(sys::FIDO_ERR_PIN_REQUIRED)));
        assert!(needs_pin(&FidoError::Code(sys::FIDO_ERR_UV_INVALID)));
        assert!(!needs_pin(&FidoError::Code(sys::FIDO_ERR_PIN_INVALID)));
        assert!(not_touched(&FidoError::Code(sys::FIDO_ERR_ACTION_TIMEOUT)));
        assert!(not_touched(&FidoError::Code(sys::FIDO_ERR_USER_ACTION_TIMEOUT)));
        assert!(not_touched(&FidoError::Code(sys::FIDO_ERR_OPERATION_DENIED)));
        assert!(not_touched(&FidoError::Code(sys::FIDO_ERR_KEEPALIVE_CANCEL)));
        assert!(!not_touched(&FidoError::Code(sys::FIDO_ERR_NO_CREDENTIALS)));
    }

    #[test]
    fn rejects_interior_nul_in_pin() {
        assert_eq!(pin_cstr("1234").unwrap().as_slice(), b"1234\0");
        assert_eq!(pin_cstr("12\x0034").unwrap_err(), FidoError::InvalidInput);
    }

    #[test]
    fn builds_credential_request_and_reads_id() {
        let cred = build_credential(&[1; 32], &[2; 16]).unwrap();
        unsafe {
            assert_eq!(CStr::from_ptr(fido_cred_rp_id(cred.as_ptr())).to_str().unwrap(), RP_ID);
            assert_eq!(fido_cred_type(cred.as_ptr()), sys::COSE_ES256);
            assert!(check(fido_cred_set_id(cred.as_ptr(), b"cred-id".as_ptr(), 7)).is_ok());
            assert_eq!(
                bytes_from_ptr(sys::fido_cred_id_ptr(cred.as_ptr()), sys::fido_cred_id_len(cred.as_ptr())),
                b"cred-id"
            );
        }
    }

    #[test]
    fn builds_probe_request_and_handles_single_id_fallback() {
        let ids: [&[u8]; 1] = [b"only-cred"];
        let assert = build_probe_assert(&[3; 32], &ids).unwrap();
        unsafe {
            assert_eq!(CStr::from_ptr(fido_assert_rp_id(assert.as_ptr())).to_str().unwrap(), RP_ID);
            assert!(check(fido_assert_set_count(assert.as_ptr(), 1)).is_ok());
        }
        assert_eq!(extract_probe_id(&assert, &ids), b"only-cred");

        let two_ids: [&[u8]; 2] = [b"cred-a", b"cred-b"];
        let multi = build_probe_assert(&[3; 32], &two_ids).unwrap();
        assert!(extract_probe_id(&multi, &two_ids).is_empty());
    }

    #[test]
    fn builds_hmac_request_and_validates_secret_length() {
        let assert = build_hmac_assert(&[4; 32], b"cred-id", &[5; 32]).unwrap();
        assert!(extract_hmac_secret(&assert).is_err());

        unsafe {
            assert!(check(fido_assert_set_count(assert.as_ptr(), 1)).is_ok());
        }
        // Empty hmac-secret (0 bytes) is rejected.
        assert!(extract_hmac_secret(&assert).is_err());

        // Two-salt hmac-secret (64 bytes) is rejected; helper expects 32 bytes.
        unsafe {
            assert!(check(fido_assert_set_hmac_secret(assert.as_ptr(), 0, [9; 64].as_ptr(), 64)).is_ok());
        }
        assert!(extract_hmac_secret(&assert).is_err());

        let valid = [7u8; 32];
        unsafe {
            assert!(check(fido_assert_set_hmac_secret(assert.as_ptr(), 0, valid.as_ptr(), valid.len())).is_ok());
        }
        assert_eq!(extract_hmac_secret(&assert).unwrap().as_slice(), &valid);

        let uv_assert = build_hmac_assert_with_uv(&[4; 32], b"cred-id", &[5; 32], true).unwrap();
        unsafe {
            assert!(check(fido_assert_set_count(uv_assert.as_ptr(), 1)).is_ok());
            assert!(check(fido_assert_set_hmac_secret(uv_assert.as_ptr(), 0, valid.as_ptr(), valid.len())).is_ok());
        }
        assert_eq!(extract_hmac_secret(&uv_assert).unwrap().as_slice(), &valid);
    }
}
