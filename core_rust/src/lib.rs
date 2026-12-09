//! C17 FFI entry points for `t1_touchid_core` (`core_rust/src/lib.rs`).
//!
//! ABI & Safety Contract:
//! - Every exported symbol uses `extern "C"` and `#[no_mangle]`.
//! - All raw pointers are checked for NULL before dereferencing; all slice lengths
//!   are validated against `isize::MAX` before `slice::from_raw_parts(_mut)`.
//! - Zero panics and zero `.unwrap()` calls across all FFI functions (compatible
//!   with `panic = "abort"` in `release` profile for clean Ghidra disassembly).

#![deny(unsafe_op_in_unsafe_fn)]

pub mod crypto;
pub mod protocol;

pub use protocol::*;

use core::slice;
use zeroize::Zeroize;

/// Semantic ABI version (`1.0.0` -> `0x0001_0000`) exported to C17 callers.
pub const T1_CORE_ABI_VERSION: u32 = 0x0001_0000;

// ------------------------------------------------------------------------------
// Internal Raw-Pointer Validation Helpers
// ------------------------------------------------------------------------------

#[inline]
unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], u32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(T1_STATUS_NULL_POINTER);
    }
    if len > (isize::MAX as usize) {
        return Err(T1_STATUS_INVALID_FRAME);
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` readable bytes for `'a`.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

#[inline]
unsafe fn slice_from_raw_mut<'a>(ptr: *mut u8, len: usize) -> Result<&'a mut [u8], u32> {
    if len == 0 {
        return Ok(&mut []);
    }
    if ptr.is_null() {
        return Err(T1_STATUS_NULL_POINTER);
    }
    if len > (isize::MAX as usize) {
        return Err(T1_STATUS_INVALID_FRAME);
    }
    // SAFETY: Caller guarantees `ptr` is valid and uniquely writable for `len` bytes for `'a`.
    Ok(unsafe { slice::from_raw_parts_mut(ptr, len) })
}

// ------------------------------------------------------------------------------
// Exported C17 FFI Functions
// ------------------------------------------------------------------------------

/// Returns the `t1_touchid_core` ABI version (`0x00010000` for v1.0.0).
#[no_mangle]
pub extern "C" fn t1_core_abi_version() -> u32 {
    T1_CORE_ABI_VERSION
}

/// Parses and validates the framing fields of a 24-byte T1BI header buffer.
///
/// # Safety
/// - `header_ptr` must point to at least `header_len` readable bytes.
/// - `out_header` must be a valid, aligned, non-null pointer to `T1PacketHeader`.
#[no_mangle]
pub unsafe extern "C" fn t1_parse_header_prefix(
    header_ptr: *const u8,
    header_len: usize,
    out_header: *mut T1PacketHeader,
) -> u32 {
    if out_header.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let bytes = match unsafe { slice_from_raw(header_ptr, header_len) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::parse_header_prefix(bytes) {
        Ok(parsed) => {
            // SAFETY: `out_header` was verified non-null and points to `T1PacketHeader`.
            unsafe {
                out_header.write(parsed);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Validates a complete T1BI wire frame (`header` + `payload` + IEEE 802.3 CRC-32) in place.
///
/// On success, writes the parsed header into `*out_header` and writes the zero-copy
/// payload byte offset (`T1_HEADER_SIZE`) and byte length into `*out_payload_offset`
/// and `*out_payload_len`.
///
/// # Safety
/// - `frame_ptr` must point to `frame_len` readable bytes.
/// - `out_header`, `out_payload_offset`, and `out_payload_len` must be valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn t1_validate_frame(
    frame_ptr: *const u8,
    frame_len: usize,
    out_header: *mut T1PacketHeader,
    out_payload_offset: *mut usize,
    out_payload_len: *mut usize,
) -> u32 {
    if out_header.is_null() || out_payload_offset.is_null() || out_payload_len.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let frame = match unsafe { slice_from_raw(frame_ptr, frame_len) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::validate_and_split_frame(frame) {
        Ok((hdr, payload)) => {
            // SAFETY: All three output pointers were verified non-null above.
            unsafe {
                out_header.write(hdr);
                out_payload_offset.write(T1_HEADER_SIZE);
                out_payload_len.write(payload.len());
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Encodes a zero-payload T1BI command frame (such as `T1_CMD_GET_DEVICE_INFO` or `T1_CMD_CANCEL`).
///
/// # Safety
/// - `out_buf` must point to at least `out_cap` writable bytes.
/// - `out_written` must be a valid non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn t1_encode_simple_command(
    msg_type: u16,
    seq_id: u32,
    out_buf: *mut u8,
    out_cap: usize,
    out_written: *mut usize,
) -> u32 {
    if out_written.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let dst = match unsafe { slice_from_raw_mut(out_buf, out_cap) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::encode_frame_into(msg_type, seq_id, T1_STATUS_SUCCESS, &[], dst) {
        Ok(written) => {
            // SAFETY: `out_written` was verified non-null above.
            unsafe {
                out_written.write(written);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Encodes a 32-byte `T1_CMD_PING` wire frame into `out_buf`.
///
/// # Safety
/// - `out_buf` must point to at least `out_cap` writable bytes.
/// - `out_written` must be a valid non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn t1_encode_ping_request(
    seq_id: u32,
    client_timestamp_ms: u64,
    out_buf: *mut u8,
    out_cap: usize,
    out_written: *mut usize,
) -> u32 {
    if out_written.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let dst = match unsafe { slice_from_raw_mut(out_buf, out_cap) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::encode_ping_request(seq_id, client_timestamp_ms, dst) {
        Ok(written) => {
            // SAFETY: `out_written` was verified non-null above.
            unsafe {
                out_written.write(written);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Encodes a 28-byte `T1_CMD_CAPTURE_SAMPLE` wire frame into `out_buf`.
///
/// # Safety
/// - `out_buf` must point to at least `out_cap` writable bytes.
/// - `out_written` must be a valid non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn t1_encode_capture_request(
    seq_id: u32,
    sim_mode: u32,
    out_buf: *mut u8,
    out_cap: usize,
    out_written: *mut usize,
) -> u32 {
    if out_written.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let dst = match unsafe { slice_from_raw_mut(out_buf, out_cap) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::encode_capture_request(seq_id, sim_mode, dst) {
        Ok(written) => {
            // SAFETY: `out_written` was verified non-null above.
            unsafe {
                out_written.write(written);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Encodes a 92-byte `T1_CMD_VERIFY_TOKEN` wire frame into `out_buf`.
///
/// # Safety
/// - `req_ptr` must be a valid non-null pointer to `T1VerifyRequest`.
/// - `out_buf` must point to at least `out_cap` writable bytes.
/// - `out_written` must be a valid non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn t1_encode_verify_request(
    seq_id: u32,
    req_ptr: *const T1VerifyRequest,
    out_buf: *mut u8,
    out_cap: usize,
    out_written: *mut usize,
) -> u32 {
    if req_ptr.is_null() || out_written.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let dst = match unsafe { slice_from_raw_mut(out_buf, out_cap) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    // SAFETY: `req_ptr` was verified non-null and points to `T1VerifyRequest`.
    let req_ref = unsafe { &*req_ptr };
    match protocol::encode_verify_request(seq_id, req_ref, dst) {
        Ok(written) => {
            // SAFETY: `out_written` was verified non-null above.
            unsafe {
                out_written.write(written);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Decodes a 16-byte `T1_RSP_PONG` payload into `*out_pong`.
///
/// # Safety
/// - `payload_ptr` must point to `payload_len` readable bytes.
/// - `out_pong` must be a valid non-null pointer to `T1PongResponse`.
#[no_mangle]
pub unsafe extern "C" fn t1_decode_pong_response(
    payload_ptr: *const u8,
    payload_len: usize,
    out_pong: *mut T1PongResponse,
) -> u32 {
    if out_pong.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let payload = match unsafe { slice_from_raw(payload_ptr, payload_len) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::decode_pong_payload(payload) {
        Ok(pong) => {
            // SAFETY: `out_pong` was verified non-null above.
            unsafe {
                out_pong.write(pong);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Decodes a 32-byte `T1_RSP_DEVICE_INFO` payload into `*out_info`.
///
/// # Safety
/// - `payload_ptr` must point to `payload_len` readable bytes.
/// - `out_info` must be a valid non-null pointer to `T1DeviceInfo`.
#[no_mangle]
pub unsafe extern "C" fn t1_decode_device_info_response(
    payload_ptr: *const u8,
    payload_len: usize,
    out_info: *mut T1DeviceInfo,
) -> u32 {
    if out_info.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let payload = match unsafe { slice_from_raw(payload_ptr, payload_len) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::decode_device_info_payload(payload) {
        Ok(info) => {
            // SAFETY: `out_info` was verified non-null above.
            unsafe {
                out_info.write(info);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Decodes an 80-byte `T1_RSP_CAPTURE_RESULT` payload into `*out_capture`.
///
/// # Safety
/// - `payload_ptr` must point to `payload_len` readable bytes.
/// - `out_capture` must be a valid non-null pointer to `T1CaptureResponse`.
#[no_mangle]
pub unsafe extern "C" fn t1_decode_capture_response(
    payload_ptr: *const u8,
    payload_len: usize,
    out_capture: *mut T1CaptureResponse,
) -> u32 {
    if out_capture.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let payload = match unsafe { slice_from_raw(payload_ptr, payload_len) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::decode_capture_payload(payload) {
        Ok(capture) => {
            // SAFETY: `out_capture` was verified non-null above.
            unsafe {
                out_capture.write(capture);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Decodes an 8-byte `T1_RSP_VERIFY_RESULT` payload into `*out_verify`.
///
/// # Safety
/// - `payload_ptr` must point to `payload_len` readable bytes.
/// - `out_verify` must be a valid non-null pointer to `T1VerifyResponse`.
#[no_mangle]
pub unsafe extern "C" fn t1_decode_verify_response(
    payload_ptr: *const u8,
    payload_len: usize,
    out_verify: *mut T1VerifyResponse,
) -> u32 {
    if out_verify.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let payload = match unsafe { slice_from_raw(payload_ptr, payload_len) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::decode_verify_payload(payload) {
        Ok(verify) => {
            // SAFETY: `out_verify` was verified non-null above.
            unsafe {
                out_verify.write(verify);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Decodes an 8-byte `T1_RSP_ACK` payload into `*out_ack`.
///
/// # Safety
/// - `payload_ptr` must point to `payload_len` readable bytes.
/// - `out_ack` must be a valid non-null pointer to `T1AckResponse`.
#[no_mangle]
pub unsafe extern "C" fn t1_decode_ack_response(
    payload_ptr: *const u8,
    payload_len: usize,
    out_ack: *mut T1AckResponse,
) -> u32 {
    if out_ack.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let payload = match unsafe { slice_from_raw(payload_ptr, payload_len) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::decode_ack_payload(payload) {
        Ok(ack) => {
            // SAFETY: `out_ack` was verified non-null above.
            unsafe {
                out_ack.write(ack);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Decodes an 8-byte `T1_RSP_ERROR` payload into `*out_err`.
///
/// # Safety
/// - `payload_ptr` must point to `payload_len` readable bytes.
/// - `out_err` must be a valid non-null pointer to `T1ErrorResponse`.
#[no_mangle]
pub unsafe extern "C" fn t1_decode_error_response(
    payload_ptr: *const u8,
    payload_len: usize,
    out_err: *mut T1ErrorResponse,
) -> u32 {
    if out_err.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    let payload = match unsafe { slice_from_raw(payload_ptr, payload_len) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    match protocol::decode_error_payload(payload) {
        Ok(err) => {
            // SAFETY: `out_err` was verified non-null above.
            unsafe {
                out_err.write(err);
            }
            T1_STATUS_SUCCESS
        }
        Err(code) => code,
    }
}

/// Verifies a decoded `T1CaptureResponse` in constant time:
/// - Checks `finger_id != 0` and `T1_FLAG_ENCLAVE_SIGNED`.
/// - When `check_enrolled_finger1` is `true`, compares `template_digest` against the
///   enrolled Finger #1 reference digest in constant time.
/// - Verifies `assertion_token` via constant-time HMAC-SHA256.
///
/// # Safety
/// - `capture_ptr` must be a valid non-null pointer to `T1CaptureResponse`.
#[no_mangle]
pub unsafe extern "C" fn t1_verify_capture_assertion(
    seq_id: u32,
    capture_ptr: *const T1CaptureResponse,
    check_enrolled_finger1: bool,
) -> u32 {
    if capture_ptr.is_null() {
        return T1_STATUS_NULL_POINTER;
    }

    // SAFETY: `capture_ptr` was verified non-null above.
    let capture_ref = unsafe { &*capture_ptr };

    if check_enrolled_finger1 {
        let ref_digest = crypto::enrolled_finger_1_digest();
        match crypto::verify_capture_response(seq_id, capture_ref, Some(&ref_digest)) {
            Ok(()) => T1_STATUS_SUCCESS,
            Err(code) => code,
        }
    } else {
        match crypto::verify_capture_response(seq_id, capture_ref, None) {
            Ok(()) => T1_STATUS_SUCCESS,
            Err(code) => code,
        }
    }
}

/// Computes a 32-byte HMAC-SHA256 assertion token for `(seq_id, finger_id, digest)`.
///
/// # Safety
/// - `digest_ptr` must point to `T1_CRYPTO_BYTES` (`32`) readable bytes.
/// - `out_token_ptr` must point to at least `out_token_cap` (`>= 32`) writable bytes.
#[no_mangle]
pub unsafe extern "C" fn t1_compute_assertion_token(
    seq_id: u32,
    finger_id: u32,
    digest_ptr: *const u8,
    digest_len: usize,
    out_token_ptr: *mut u8,
    out_token_cap: usize,
) -> u32 {
    if digest_ptr.is_null() || out_token_ptr.is_null() {
        return T1_STATUS_NULL_POINTER;
    }
    if digest_len != T1_CRYPTO_BYTES {
        return T1_STATUS_INVALID_FRAME;
    }
    if out_token_cap < T1_CRYPTO_BYTES {
        return T1_STATUS_BUFFER_TOO_SMALL;
    }

    let digest_slice = match unsafe { slice_from_raw(digest_ptr, digest_len) } {
        Ok(b) => b,
        Err(code) => return code,
    };
    let out_slice = match unsafe { slice_from_raw_mut(out_token_ptr, out_token_cap) } {
        Ok(b) => b,
        Err(code) => return code,
    };

    let digest_arr: [u8; T1_CRYPTO_BYTES] = match digest_slice.try_into() {
        Ok(arr) => arr,
        Err(_) => return T1_STATUS_INVALID_FRAME,
    };

    match crypto::compute_assertion_token(seq_id, finger_id, &digest_arr) {
        Ok(token) => {
            if let Some(dst) = out_slice.get_mut(..T1_CRYPTO_BYTES) {
                dst.copy_from_slice(&*token);
                T1_STATUS_SUCCESS
            } else {
                T1_STATUS_BUFFER_TOO_SMALL
            }
        }
        Err(code) => code,
    }
}

/// Securely overwrites a C17 buffer of `buf_len` bytes with zeros using volatile writes (`zeroize`).
///
/// Prevents MSVC `/O2` dead-store elimination from skipping stack/heap secret erasure.
///
/// # Safety
/// - `buf_ptr` must point to `buf_len` writable bytes (or `buf_len == 0`).
#[no_mangle]
pub unsafe extern "C" fn t1_scrub_buffer(buf_ptr: *mut u8, buf_len: usize) -> u32 {
    let dst = match unsafe { slice_from_raw_mut(buf_ptr, buf_len) } {
        Ok(b) => b,
        Err(code) => return code,
    };
    crypto::scrub_sensitive_slice(dst);
    T1_STATUS_SUCCESS
}

/// Securely scrubs a `T1CaptureResponse` structure in C17 memory using `zeroize`.
///
/// # Safety
/// - `capture_ptr` must be a valid non-null mutable pointer to `T1CaptureResponse`.
#[no_mangle]
pub unsafe extern "C" fn t1_scrub_capture_response(capture_ptr: *mut T1CaptureResponse) -> u32 {
    if capture_ptr.is_null() {
        return T1_STATUS_NULL_POINTER;
    }
    // SAFETY: `capture_ptr` was verified non-null above.
    unsafe {
        (*capture_ptr).zeroize();
    }
    T1_STATUS_SUCCESS
}

/// Securely scrubs a `T1VerifyRequest` structure in C17 memory using `zeroize`.
///
/// # Safety
/// - `req_ptr` must be a valid non-null mutable pointer to `T1VerifyRequest`.
#[no_mangle]
pub unsafe extern "C" fn t1_scrub_verify_request(req_ptr: *mut T1VerifyRequest) -> u32 {
    if req_ptr.is_null() {
        return T1_STATUS_NULL_POINTER;
    }
    // SAFETY: `req_ptr` was verified non-null above.
    unsafe {
        (*req_ptr).zeroize();
    }
    T1_STATUS_SUCCESS
}

// ------------------------------------------------------------------------------
// FFI Boundary Tests (Null Pointers, Roundtrip & Volatile Scrubbing)
// ------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr;

    #[test]
    fn test_ffi_null_pointer_guards() {
        assert_eq!(t1_core_abi_version(), T1_CORE_ABI_VERSION);

        unsafe {
            assert_eq!(
                t1_parse_header_prefix(ptr::null(), 24, ptr::null_mut()),
                T1_STATUS_NULL_POINTER
            );
            assert_eq!(
                t1_validate_frame(
                    ptr::null(),
                    24,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut()
                ),
                T1_STATUS_NULL_POINTER
            );
            assert_eq!(
                t1_encode_ping_request(1, 0, ptr::null_mut(), 64, ptr::null_mut()),
                T1_STATUS_NULL_POINTER
            );
            assert_eq!(
                t1_verify_capture_assertion(1, ptr::null(), true),
                T1_STATUS_NULL_POINTER
            );
            assert_eq!(t1_scrub_buffer(ptr::null_mut(), 32), T1_STATUS_NULL_POINTER);
            assert_eq!(
                t1_scrub_capture_response(ptr::null_mut()),
                T1_STATUS_NULL_POINTER
            );
            assert_eq!(
                t1_scrub_verify_request(ptr::null_mut()),
                T1_STATUS_NULL_POINTER
            );
        }
    }

    #[test]
    fn test_ffi_ping_roundtrip_and_zeroize() {
        let mut wire = [0u8; 64];
        let mut written: usize = 0;

        unsafe {
            let rc =
                t1_encode_ping_request(9, 987_654_321, wire.as_mut_ptr(), wire.len(), &mut written);
            assert_eq!(rc, T1_STATUS_SUCCESS);
            assert_eq!(written, 32);

            let mut hdr = T1PacketHeader::default();
            let mut payload_off: usize = 0;
            let mut payload_len: usize = 0;

            let vrc = t1_validate_frame(
                wire.as_ptr(),
                written,
                &mut hdr,
                &mut payload_off,
                &mut payload_len,
            );
            assert_eq!(vrc, T1_STATUS_SUCCESS);
            assert_eq!(hdr.seq_id, 9);
            assert_eq!(payload_off, T1_HEADER_SIZE);
            assert_eq!(payload_len, 8);

            assert_eq!(
                t1_scrub_buffer(wire.as_mut_ptr(), written),
                T1_STATUS_SUCCESS
            );
            assert_eq!(&wire[..written], &[0u8; 32]);
        }
    }
}
