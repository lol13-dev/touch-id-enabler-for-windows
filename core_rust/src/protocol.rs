//! Zero-copy, panic-free T1BI v1.0 binary protocol codec and ABI definitions (`core_rust/src/protocol.rs`).
//!
//! Wire Protocol Invariants (Little-Endian):
//! - Header size: 24 bytes (naturally aligned, zero implicit padding)
//! - CRC-32: IEEE 802.3 over `header[0x00..0x14]` concatenated with `payload[0..payload_len]`
//! - Maximum payload length: 1024 bytes (`T1_MAX_PAYLOAD_LEN`)
//! - Zero panics: All slice indexing uses checked `.get()` bounds checks.

use core::mem::size_of;
use zeroize::Zeroize;

// ------------------------------------------------------------------------------
// Wire Framing & Protocol Constants (Exported to C17 via cbindgen)
// ------------------------------------------------------------------------------

/// Little-endian ASCII `"T1BI"` (`0x54, 0x31, 0x42, 0x49`).
pub const T1_PROTOCOL_MAGIC: u32 = 0x4942_3154;

/// Supported T1BI wire protocol version (`1`).
pub const T1_PROTOCOL_VERSION: u16 = 0x0001;

/// Fixed byte length of the T1BI v1.0 frame header (`24` bytes).
pub const T1_HEADER_SIZE: usize = 24;

/// Number of header bytes covered by the trailing IEEE 802.3 CRC-32 (`0x00..0x14`).
pub const T1_CRC_COVERED_HEADER_BYTES: usize = 20;

/// Maximum permitted payload byte length per frame (`1024` bytes).
pub const T1_MAX_PAYLOAD_LEN: usize = 1024;

/// Maximum total wire frame size (`T1_HEADER_SIZE + T1_MAX_PAYLOAD_LEN = 1048` bytes).
pub const T1_MAX_FRAME_SIZE: usize = T1_HEADER_SIZE + T1_MAX_PAYLOAD_LEN;

/// Fixed byte length of SHA-256 template digests and HMAC-SHA256 assertion tokens.
pub const T1_CRYPTO_BYTES: usize = 32;

/// Fixed byte length of the hardware identifier tag in `T1DeviceInfo`.
pub const T1_DEVICE_TAG_LEN: usize = 16;

// ------------------------------------------------------------------------------
// Command & Response Opcodes (Exported to C17 via cbindgen)
// ------------------------------------------------------------------------------

/// Client -> Server: Liveness heartbeat carrying an 8-byte client timestamp.
pub const T1_CMD_PING: u16 = 0x0001;
/// Client -> Server: Query simulated Apple T1 iBridge sensor metadata.
pub const T1_CMD_GET_DEVICE_INFO: u16 = 0x0002;
/// Client -> Server: Request a simulated Touch ID fingerprint capture.
pub const T1_CMD_CAPTURE_SAMPLE: u16 = 0x0003;
/// Client -> Server: Verify a 32-byte digest and 32-byte HMAC-SHA256 assertion token.
pub const T1_CMD_VERIFY_TOKEN: u16 = 0x0004;
/// Client -> Server: Cancel an in-flight biometric capture operation.
pub const T1_CMD_CANCEL: u16 = 0x0005;

/// Server -> Client: Response to `T1_CMD_PING`.
pub const T1_RSP_PONG: u16 = 0x8001;
/// Server -> Client: Response to `T1_CMD_GET_DEVICE_INFO`.
pub const T1_RSP_DEVICE_INFO: u16 = 0x8002;
/// Server -> Client: Response to `T1_CMD_CAPTURE_SAMPLE`.
pub const T1_RSP_CAPTURE_RESULT: u16 = 0x8003;
/// Server -> Client: Response to `T1_CMD_VERIFY_TOKEN`.
pub const T1_RSP_VERIFY_RESULT: u16 = 0x8004;
/// Server -> Client: Acknowledgment response (e.g., `T1_CMD_CANCEL`).
pub const T1_RSP_ACK: u16 = 0x8005;
/// Server -> Client: Protocol or sensor error response.
pub const T1_RSP_ERROR: u16 = 0x80FF;

// ------------------------------------------------------------------------------
// Protocol, Sensor & FFI Status Codes (Exported to C17 via cbindgen)
// ------------------------------------------------------------------------------

pub const T1_STATUS_SUCCESS: u32 = 0x0000_0000;
pub const T1_STATUS_BAD_MATCH: u32 = 0x0000_0001;
pub const T1_STATUS_POOR_QUALITY: u32 = 0x0000_0002;
pub const T1_STATUS_TIMEOUT: u32 = 0x0000_0003;
pub const T1_STATUS_CANCELED: u32 = 0x0000_0004;

pub const T1_STATUS_INVALID_FRAME: u32 = 0xC000_0001;
pub const T1_STATUS_CRC_MISMATCH: u32 = 0xC000_0002;
pub const T1_STATUS_UNSUPPORTED_CMD: u32 = 0xC000_0003;
pub const T1_STATUS_AUTH_FAILED: u32 = 0xC000_0004;
pub const T1_STATUS_NULL_POINTER: u32 = 0xC000_0005;
pub const T1_STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0006;

// ------------------------------------------------------------------------------
// Simulated Capture Modes & Hardware Constants
// ------------------------------------------------------------------------------

pub const T1_SIM_MODE_DEFAULT: u32 = 0x00;
pub const T1_SIM_MODE_MATCH: u32 = 0x01;
pub const T1_SIM_MODE_NO_MATCH: u32 = 0x02;
pub const T1_SIM_MODE_POOR_QUALITY: u32 = 0x03;
pub const T1_SIM_MODE_TIMEOUT: u32 = 0x04;

pub const T1_APPLE_VID: u16 = 0x05AC;
pub const T1_IBRIDGE_PID: u16 = 0x8600;
pub const T1_FLAG_ENCLAVE_SIGNED: u32 = 0x0000_0001;

// ------------------------------------------------------------------------------
// Payload Byte Size Constants
// ------------------------------------------------------------------------------

pub const T1_PING_REQ_SIZE: usize = 8;
pub const T1_PONG_RSP_SIZE: usize = 16;
pub const T1_DEVINFO_RSP_SIZE: usize = 36;
pub const T1_CAPTURE_REQ_SIZE: usize = 4;
pub const T1_CAPTURE_RSP_SIZE: usize = 80;
pub const T1_VERIFY_REQ_SIZE: usize = 68;
pub const T1_VERIFY_RSP_SIZE: usize = 8;
pub const T1_ACK_RSP_SIZE: usize = 8;
pub const T1_ERROR_RSP_SIZE: usize = 8;

// ------------------------------------------------------------------------------
// C17-Compatible ABI Structures (`#[repr(C)]`, Zero Implicit Padding)
// ------------------------------------------------------------------------------

/// Decoded 24-byte T1BI v1.0 wire header (`#[repr(C)]`, 24 bytes, 4-byte aligned).
///
/// Layout:
/// - `0x00` (4B): `magic` (`0x49423154` = `"T1BI"`)
/// - `0x04` (2B): `version` (`0x0001`)
/// - `0x06` (2B): `msg_type` (`T1_CMD_*` or `T1_RSP_*`)
/// - `0x08` (4B): `seq_id`
/// - `0x0C` (4B): `status` (`T1_STATUS_*`)
/// - `0x10` (4B): `payload_len` (`0..=1024`)
/// - `0x14` (4B): `crc32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct T1PacketHeader {
    pub magic: u32,
    pub version: u16,
    pub msg_type: u16,
    pub seq_id: u32,
    pub status: u32,
    pub payload_len: u32,
    pub crc32: u32,
}

/// Decoded `T1_RSP_PONG` payload (`#[repr(C)]`, 16 bytes, 8-byte aligned).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct T1PongResponse {
    pub client_timestamp_ms: u64,
    pub server_uptime_ms: u64,
}

/// Decoded `T1_RSP_DEVICE_INFO` payload (`#[repr(C)]`, 36 bytes, 4-byte aligned).
///
/// Layout:
/// - `0x00` (2B): `vid` (`0x05AC`)
/// - `0x02` (2B): `pid` (`0x8600`)
/// - `0x04` (4B): `fw_major`
/// - `0x08` (4B): `fw_minor`
/// - `0x0C` (4B): `sensor_width`
/// - `0x10` (4B): `sensor_height`
/// - `0x14` (16B): `device_tag` (NUL-padded ASCII `"APPLE-T1-MESA"`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct T1DeviceInfo {
    pub vid: u16,
    pub pid: u16,
    pub fw_major: u32,
    pub fw_minor: u32,
    pub sensor_width: u32,
    pub sensor_height: u32,
    pub device_tag: [u8; T1_DEVICE_TAG_LEN],
}

/// Decoded `T1_RSP_CAPTURE_RESULT` payload (`#[repr(C)]`, 80 bytes, 4-byte aligned).
///
/// Automatically scrubs `template_digest` and `assertion_token` on `Drop`.
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct T1CaptureResponse {
    pub finger_id: u32,
    pub image_quality: u32,
    pub reject_detail: u32,
    pub flags: u32,
    pub template_digest: [u8; T1_CRYPTO_BYTES],
    pub assertion_token: [u8; T1_CRYPTO_BYTES],
}

impl Default for T1CaptureResponse {
    fn default() -> Self {
        Self {
            finger_id: 0,
            image_quality: 0,
            reject_detail: 0,
            flags: 0,
            template_digest: [0u8; T1_CRYPTO_BYTES],
            assertion_token: [0u8; T1_CRYPTO_BYTES],
        }
    }
}

impl Zeroize for T1CaptureResponse {
    fn zeroize(&mut self) {
        self.finger_id.zeroize();
        self.image_quality.zeroize();
        self.reject_detail.zeroize();
        self.flags.zeroize();
        self.template_digest.zeroize();
        self.assertion_token.zeroize();
    }
}

impl Drop for T1CaptureResponse {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Decoded `T1_CMD_VERIFY_TOKEN` payload (`#[repr(C)]`, 68 bytes, 4-byte aligned).
///
/// Automatically scrubs `template_digest` and `assertion_token` on `Drop`.
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct T1VerifyRequest {
    pub finger_id: u32,
    pub template_digest: [u8; T1_CRYPTO_BYTES],
    pub assertion_token: [u8; T1_CRYPTO_BYTES],
}

impl Default for T1VerifyRequest {
    fn default() -> Self {
        Self {
            finger_id: 0,
            template_digest: [0u8; T1_CRYPTO_BYTES],
            assertion_token: [0u8; T1_CRYPTO_BYTES],
        }
    }
}

impl Zeroize for T1VerifyRequest {
    fn zeroize(&mut self) {
        self.finger_id.zeroize();
        self.template_digest.zeroize();
        self.assertion_token.zeroize();
    }
}

impl Drop for T1VerifyRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Decoded `T1_RSP_VERIFY_RESULT` payload (`#[repr(C)]`, 8 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct T1VerifyResponse {
    pub verified: u32,
    pub reserved: u32,
}

/// Decoded `T1_RSP_ACK` payload (`#[repr(C)]`, 8 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct T1AckResponse {
    pub target_seq_id: u32,
    pub reserved: u32,
}

/// Decoded `T1_RSP_ERROR` payload (`#[repr(C)]`, 8 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct T1ErrorResponse {
    pub offending_opcode: u32,
    pub detail_code: u32,
}

// Compile-time ABI size assertions matching Python `struct` and C17 definitions
const _: () = assert!(size_of::<T1PacketHeader>() == T1_HEADER_SIZE);
const _: () = assert!(size_of::<T1PongResponse>() == T1_PONG_RSP_SIZE);
const _: () = assert!(size_of::<T1DeviceInfo>() == T1_DEVINFO_RSP_SIZE);
const _: () = assert!(size_of::<T1CaptureResponse>() == T1_CAPTURE_RSP_SIZE);
const _: () = assert!(size_of::<T1VerifyRequest>() == T1_VERIFY_REQ_SIZE);
const _: () = assert!(size_of::<T1VerifyResponse>() == T1_VERIFY_RSP_SIZE);
const _: () = assert!(size_of::<T1AckResponse>() == T1_ACK_RSP_SIZE);
const _: () = assert!(size_of::<T1ErrorResponse>() == T1_ERROR_RSP_SIZE);

// ------------------------------------------------------------------------------
// Checked Little-Endian Primitive Readers & Writers (Zero Panics)
// ------------------------------------------------------------------------------

#[inline]
fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes: [u8; 2] = buf.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[inline]
fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[inline]
fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[inline]
fn read_array<const N: usize>(buf: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    buf.get(offset..end)?.try_into().ok()
}

#[inline]
fn write_u16_le(buf: &mut [u8], offset: usize, val: u16) -> Option<()> {
    let end = offset.checked_add(2)?;
    let dst = buf.get_mut(offset..end)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Some(())
}

#[inline]
fn write_u32_le(buf: &mut [u8], offset: usize, val: u32) -> Option<()> {
    let end = offset.checked_add(4)?;
    let dst = buf.get_mut(offset..end)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Some(())
}

#[inline]
fn write_u64_le(buf: &mut [u8], offset: usize, val: u64) -> Option<()> {
    let end = offset.checked_add(8)?;
    let dst = buf.get_mut(offset..end)?;
    dst.copy_from_slice(&val.to_le_bytes());
    Some(())
}

// ------------------------------------------------------------------------------
// CRC-32 Computation & Frame Serialization / Validation
// ------------------------------------------------------------------------------

/// Computes IEEE 802.3 CRC-32 over `header_prefix_20b` concatenated with `payload`.
#[inline]
pub fn compute_frame_crc32(header_prefix_20b: &[u8], payload: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(header_prefix_20b);
    hasher.update(payload);
    hasher.finalize()
}

/// Parses and validates the framing fields of a 24-byte T1BI header without inspecting payload CRC.
///
/// Used by C17 Named Pipe readers immediately after reading `T1_HEADER_SIZE` bytes so the
/// caller knows the exact `payload_len` to read next from the byte-stream pipe.
pub fn parse_header_prefix(header_bytes: &[u8]) -> Result<T1PacketHeader, u32> {
    if header_bytes.len() < T1_HEADER_SIZE {
        return Err(T1_STATUS_INVALID_FRAME);
    }

    let magic = read_u32_le(header_bytes, 0x00).ok_or(T1_STATUS_INVALID_FRAME)?;
    let version = read_u16_le(header_bytes, 0x04).ok_or(T1_STATUS_INVALID_FRAME)?;
    let msg_type = read_u16_le(header_bytes, 0x06).ok_or(T1_STATUS_INVALID_FRAME)?;
    let seq_id = read_u32_le(header_bytes, 0x08).ok_or(T1_STATUS_INVALID_FRAME)?;
    let status = read_u32_le(header_bytes, 0x0C).ok_or(T1_STATUS_INVALID_FRAME)?;
    let payload_len = read_u32_le(header_bytes, 0x10).ok_or(T1_STATUS_INVALID_FRAME)?;
    let crc32 = read_u32_le(header_bytes, 0x14).ok_or(T1_STATUS_INVALID_FRAME)?;

    if magic != T1_PROTOCOL_MAGIC || version != T1_PROTOCOL_VERSION {
        return Err(T1_STATUS_INVALID_FRAME);
    }

    if (payload_len as usize) > T1_MAX_PAYLOAD_LEN {
        return Err(T1_STATUS_INVALID_FRAME);
    }

    Ok(T1PacketHeader {
        magic,
        version,
        msg_type,
        seq_id,
        status,
        payload_len,
        crc32,
    })
}

/// Zero-copy validation of a complete T1BI wire frame (`header` + `payload`).
///
/// Returns `(T1PacketHeader, &[u8])` borrowing directly from `frame_bytes` on success,
/// or a `T1_STATUS_*` error code on any bounds, magic, version, length, or CRC-32 mismatch.
pub fn validate_and_split_frame(frame_bytes: &[u8]) -> Result<(T1PacketHeader, &[u8]), u32> {
    let header_slice = frame_bytes
        .get(..T1_HEADER_SIZE)
        .ok_or(T1_STATUS_INVALID_FRAME)?;
    let header = parse_header_prefix(header_slice)?;

    let payload_len = header.payload_len as usize;
    let total_expected_len = T1_HEADER_SIZE
        .checked_add(payload_len)
        .ok_or(T1_STATUS_INVALID_FRAME)?;

    if frame_bytes.len() != total_expected_len {
        return Err(T1_STATUS_INVALID_FRAME);
    }

    let payload_slice = frame_bytes
        .get(T1_HEADER_SIZE..total_expected_len)
        .ok_or(T1_STATUS_INVALID_FRAME)?;
    let crc_prefix = header_slice
        .get(..T1_CRC_COVERED_HEADER_BYTES)
        .ok_or(T1_STATUS_INVALID_FRAME)?;

    let expected_crc = compute_frame_crc32(crc_prefix, payload_slice);
    if header.crc32 != expected_crc {
        return Err(T1_STATUS_CRC_MISMATCH);
    }

    Ok((header, payload_slice))
}

/// Serializes a T1BI v1.0 wire packet directly into `out_buf` and returns the total byte count written.
pub fn encode_frame_into(
    msg_type: u16,
    seq_id: u32,
    status: u32,
    payload: &[u8],
    out_buf: &mut [u8],
) -> Result<usize, u32> {
    let payload_len = payload.len();
    if payload_len > T1_MAX_PAYLOAD_LEN {
        return Err(T1_STATUS_INVALID_FRAME);
    }

    let total_len = T1_HEADER_SIZE
        .checked_add(payload_len)
        .ok_or(T1_STATUS_INVALID_FRAME)?;
    if out_buf.len() < total_len {
        return Err(T1_STATUS_BUFFER_TOO_SMALL);
    }

    write_u32_le(out_buf, 0x00, T1_PROTOCOL_MAGIC).ok_or(T1_STATUS_BUFFER_TOO_SMALL)?;
    write_u16_le(out_buf, 0x04, T1_PROTOCOL_VERSION).ok_or(T1_STATUS_BUFFER_TOO_SMALL)?;
    write_u16_le(out_buf, 0x06, msg_type).ok_or(T1_STATUS_BUFFER_TOO_SMALL)?;
    write_u32_le(out_buf, 0x08, seq_id).ok_or(T1_STATUS_BUFFER_TOO_SMALL)?;
    write_u32_le(out_buf, 0x0C, status).ok_or(T1_STATUS_BUFFER_TOO_SMALL)?;
    write_u32_le(out_buf, 0x10, payload_len as u32).ok_or(T1_STATUS_BUFFER_TOO_SMALL)?;

    let crc = {
        let prefix = out_buf
            .get(..T1_CRC_COVERED_HEADER_BYTES)
            .ok_or(T1_STATUS_BUFFER_TOO_SMALL)?;
        compute_frame_crc32(prefix, payload)
    };
    write_u32_le(out_buf, 0x14, crc).ok_or(T1_STATUS_BUFFER_TOO_SMALL)?;

    if payload_len > 0 {
        let dst_payload = out_buf
            .get_mut(T1_HEADER_SIZE..total_len)
            .ok_or(T1_STATUS_BUFFER_TOO_SMALL)?;
        dst_payload.copy_from_slice(payload);
    }

    Ok(total_len)
}

// ------------------------------------------------------------------------------
// Typed Payload Encoders & Decoders (Zero Panics)
// ------------------------------------------------------------------------------

/// Encodes a `T1_CMD_PING` request frame (`24 + 8 = 32` bytes).
pub fn encode_ping_request(
    seq_id: u32,
    client_timestamp_ms: u64,
    out_buf: &mut [u8],
) -> Result<usize, u32> {
    let mut payload = [0u8; T1_PING_REQ_SIZE];
    write_u64_le(&mut payload, 0x00, client_timestamp_ms).ok_or(T1_STATUS_INVALID_FRAME)?;
    encode_frame_into(T1_CMD_PING, seq_id, T1_STATUS_SUCCESS, &payload, out_buf)
}

/// Decodes a `T1_RSP_PONG` 16-byte payload.
pub fn decode_pong_payload(payload: &[u8]) -> Result<T1PongResponse, u32> {
    if payload.len() != T1_PONG_RSP_SIZE {
        return Err(T1_STATUS_INVALID_FRAME);
    }
    Ok(T1PongResponse {
        client_timestamp_ms: read_u64_le(payload, 0x00).ok_or(T1_STATUS_INVALID_FRAME)?,
        server_uptime_ms: read_u64_le(payload, 0x08).ok_or(T1_STATUS_INVALID_FRAME)?,
    })
}

/// Decodes a `T1_RSP_DEVICE_INFO` 36-byte payload.
pub fn decode_device_info_payload(payload: &[u8]) -> Result<T1DeviceInfo, u32> {
    if payload.len() != T1_DEVINFO_RSP_SIZE {
        return Err(T1_STATUS_INVALID_FRAME);
    }
    Ok(T1DeviceInfo {
        vid: read_u16_le(payload, 0x00).ok_or(T1_STATUS_INVALID_FRAME)?,
        pid: read_u16_le(payload, 0x02).ok_or(T1_STATUS_INVALID_FRAME)?,
        fw_major: read_u32_le(payload, 0x04).ok_or(T1_STATUS_INVALID_FRAME)?,
        fw_minor: read_u32_le(payload, 0x08).ok_or(T1_STATUS_INVALID_FRAME)?,
        sensor_width: read_u32_le(payload, 0x0C).ok_or(T1_STATUS_INVALID_FRAME)?,
        sensor_height: read_u32_le(payload, 0x10).ok_or(T1_STATUS_INVALID_FRAME)?,
        device_tag: read_array::<T1_DEVICE_TAG_LEN>(payload, 0x14)
            .ok_or(T1_STATUS_INVALID_FRAME)?,
    })
}

/// Encodes a `T1_CMD_CAPTURE_SAMPLE` request frame (`24 + 4 = 28` bytes).
pub fn encode_capture_request(
    seq_id: u32,
    sim_mode: u32,
    out_buf: &mut [u8],
) -> Result<usize, u32> {
    let mut payload = [0u8; T1_CAPTURE_REQ_SIZE];
    write_u32_le(&mut payload, 0x00, sim_mode).ok_or(T1_STATUS_INVALID_FRAME)?;
    encode_frame_into(
        T1_CMD_CAPTURE_SAMPLE,
        seq_id,
        T1_STATUS_SUCCESS,
        &payload,
        out_buf,
    )
}

/// Decodes a `T1_RSP_CAPTURE_RESULT` 80-byte payload.
pub fn decode_capture_payload(payload: &[u8]) -> Result<T1CaptureResponse, u32> {
    if payload.len() != T1_CAPTURE_RSP_SIZE {
        return Err(T1_STATUS_INVALID_FRAME);
    }
    Ok(T1CaptureResponse {
        finger_id: read_u32_le(payload, 0x00).ok_or(T1_STATUS_INVALID_FRAME)?,
        image_quality: read_u32_le(payload, 0x04).ok_or(T1_STATUS_INVALID_FRAME)?,
        reject_detail: read_u32_le(payload, 0x08).ok_or(T1_STATUS_INVALID_FRAME)?,
        flags: read_u32_le(payload, 0x0C).ok_or(T1_STATUS_INVALID_FRAME)?,
        template_digest: read_array::<T1_CRYPTO_BYTES>(payload, 0x10)
            .ok_or(T1_STATUS_INVALID_FRAME)?,
        assertion_token: read_array::<T1_CRYPTO_BYTES>(payload, 0x30)
            .ok_or(T1_STATUS_INVALID_FRAME)?,
    })
}

/// Encodes a `T1_CMD_VERIFY_TOKEN` request frame (`24 + 68 = 92` bytes) and scrubs staging stack memory.
pub fn encode_verify_request(
    seq_id: u32,
    req: &T1VerifyRequest,
    out_buf: &mut [u8],
) -> Result<usize, u32> {
    let mut payload = [0u8; T1_VERIFY_REQ_SIZE];
    let result = (|| {
        write_u32_le(&mut payload, 0x00, req.finger_id).ok_or(T1_STATUS_INVALID_FRAME)?;
        payload
            .get_mut(0x04..0x24)
            .ok_or(T1_STATUS_INVALID_FRAME)?
            .copy_from_slice(&req.template_digest);
        payload
            .get_mut(0x24..0x44)
            .ok_or(T1_STATUS_INVALID_FRAME)?
            .copy_from_slice(&req.assertion_token);
        encode_frame_into(
            T1_CMD_VERIFY_TOKEN,
            seq_id,
            T1_STATUS_SUCCESS,
            &payload,
            out_buf,
        )
    })();
    payload.zeroize();
    result
}

/// Decodes a `T1_RSP_VERIFY_RESULT` 8-byte payload.
pub fn decode_verify_payload(payload: &[u8]) -> Result<T1VerifyResponse, u32> {
    if payload.len() != T1_VERIFY_RSP_SIZE {
        return Err(T1_STATUS_INVALID_FRAME);
    }
    Ok(T1VerifyResponse {
        verified: read_u32_le(payload, 0x00).ok_or(T1_STATUS_INVALID_FRAME)?,
        reserved: read_u32_le(payload, 0x04).ok_or(T1_STATUS_INVALID_FRAME)?,
    })
}

/// Decodes a `T1_RSP_ACK` 8-byte payload.
pub fn decode_ack_payload(payload: &[u8]) -> Result<T1AckResponse, u32> {
    if payload.len() != T1_ACK_RSP_SIZE {
        return Err(T1_STATUS_INVALID_FRAME);
    }
    Ok(T1AckResponse {
        target_seq_id: read_u32_le(payload, 0x00).ok_or(T1_STATUS_INVALID_FRAME)?,
        reserved: read_u32_le(payload, 0x04).ok_or(T1_STATUS_INVALID_FRAME)?,
    })
}

/// Decodes a `T1_RSP_ERROR` 8-byte payload.
pub fn decode_error_payload(payload: &[u8]) -> Result<T1ErrorResponse, u32> {
    if payload.len() != T1_ERROR_RSP_SIZE {
        return Err(T1_STATUS_INVALID_FRAME);
    }
    Ok(T1ErrorResponse {
        offending_opcode: read_u32_le(payload, 0x00).ok_or(T1_STATUS_INVALID_FRAME)?,
        detail_code: read_u32_le(payload, 0x04).ok_or(T1_STATUS_INVALID_FRAME)?,
    })
}

// ------------------------------------------------------------------------------
// Unit Tests (Wire Framing Parity & Zero-Copy Bounds Safety)
// ------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ping_encode_and_validate_matches_python_wire_bytes() {
        // Matches the exact 32-byte wire frame sent in Phase 1 test:
        // seq_id=1, status=0, client_timestamp_ms=123456789 (0x075BCD15)
        let mut buf = [0u8; 64];
        let written = encode_ping_request(1, 123_456_789, &mut buf).expect("encode ping");
        assert_eq!(written, 32);

        let expected_hex = "5431424901000100010000000000000008000000c0ee352715cd5b0700000000";
        let actual_hex: String = buf[..written]
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        assert_eq!(actual_hex, expected_hex);

        let (hdr, payload) = validate_and_split_frame(&buf[..written]).expect("validate frame");
        assert_eq!(hdr.magic, T1_PROTOCOL_MAGIC);
        assert_eq!(hdr.version, T1_PROTOCOL_VERSION);
        assert_eq!(hdr.msg_type, T1_CMD_PING);
        assert_eq!(hdr.seq_id, 1);
        assert_eq!(hdr.payload_len, 8);
        assert_eq!(payload.len(), 8);
    }

    #[test]
    fn test_rejects_corrupt_crc_and_truncated_frames() {
        let mut buf = [0u8; 64];
        let written =
            encode_capture_request(7, T1_SIM_MODE_MATCH, &mut buf).expect("encode capture");
        assert_eq!(written, 28);

        // Truncated header
        assert_eq!(
            validate_and_split_frame(&buf[..T1_HEADER_SIZE - 1]),
            Err(T1_STATUS_INVALID_FRAME)
        );

        // Flip 1 bit in payload without updating CRC-32
        buf[T1_HEADER_SIZE] ^= 0x01;
        assert_eq!(
            validate_and_split_frame(&buf[..written]),
            Err(T1_STATUS_CRC_MISMATCH)
        );
    }

    #[test]
    fn test_capture_response_roundtrip_and_zeroize() {
        let mut raw_payload = [0u8; T1_CAPTURE_RSP_SIZE];
        raw_payload[0..4].copy_from_slice(&1u32.to_le_bytes());
        raw_payload[4..8].copy_from_slice(&96u32.to_le_bytes());
        raw_payload[8..12].copy_from_slice(&0u32.to_le_bytes());
        raw_payload[12..16].copy_from_slice(&T1_FLAG_ENCLAVE_SIGNED.to_le_bytes());
        raw_payload[16..48].fill(0xAA);
        raw_payload[48..80].fill(0x55);

        let mut frame_buf = [0u8; T1_MAX_FRAME_SIZE];
        let total = encode_frame_into(
            T1_RSP_CAPTURE_RESULT,
            42,
            T1_STATUS_SUCCESS,
            &raw_payload,
            &mut frame_buf,
        )
        .expect("encode capture response");

        let (hdr, payload) = validate_and_split_frame(&frame_buf[..total]).expect("validate");
        assert_eq!(hdr.seq_id, 42);

        let mut decoded = decode_capture_payload(payload).expect("decode capture payload");
        assert_eq!(decoded.finger_id, 1);
        assert_eq!(decoded.image_quality, 96);
        assert_eq!(decoded.flags, T1_FLAG_ENCLAVE_SIGNED);
        assert_eq!(decoded.template_digest, [0xAA; 32]);
        assert_eq!(decoded.assertion_token, [0x55; 32]);

        decoded.zeroize();
        assert_eq!(decoded.template_digest, [0u8; 32]);
        assert_eq!(decoded.assertion_token, [0u8; 32]);
    }
}
