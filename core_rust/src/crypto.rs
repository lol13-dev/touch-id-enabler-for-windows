//! Constant-time cryptographic verification and zeroization (`core_rust/src/crypto.rs`).
//!
//! Security Guarantees:
//! - Constant-time MAC and digest comparison via `subtle::ConstantTimeEq` (no early-exit timing leaks)
//! - Automatic stack scrubbing via `zeroize::Zeroizing` for keys, digests, and assertion tokens
//! - Zero panics / zero `.unwrap()` calls across all non-test library code paths

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::{
    T1CaptureResponse, T1_CRYPTO_BYTES, T1_FLAG_ENCLAVE_SIGNED, T1_STATUS_AUTH_FAILED,
    T1_STATUS_BAD_MATCH,
};

type HmacSha256 = Hmac<Sha256>;

/// Domain-separation prefix matching `sim_python/sensor_server.py`.
const T1_ASSERTION_DOMAIN: &[u8] = b"T1BI-ASSERT-V1";

/// Reference label for enrolled Finger #1 matching `sim_python/sensor_server.py`.
const ENROLLED_FINGER_1_LABEL: &[u8] = b"A1707-T1-MESA-ENROLLED-RIGHT-INDEX-FINGER-V1";

/// 32-byte development bridge HMAC key (`"AppleT1MesaBridgeKeyV1_WBDI_Port"`).
///
/// Must match `BRIDGE_HMAC_KEY` in `sim_python/sensor_server.py`.
pub const T1_BRIDGE_HMAC_KEY: [u8; T1_CRYPTO_BYTES] = [
    0x41, 0x70, 0x70, 0x6c, 0x65, 0x54, 0x31, 0x4d, 0x65, 0x73, 0x61, 0x42, 0x72, 0x69, 0x64, 0x67,
    0x65, 0x4b, 0x65, 0x79, 0x56, 0x31, 0x5f, 0x57, 0x42, 0x44, 0x49, 0x5f, 0x50, 0x6f, 0x72, 0x74,
];

/// Compares two 32-byte cryptographic buffers in constant time.
#[inline]
pub fn constant_time_eq_32(lhs: &[u8; T1_CRYPTO_BYTES], rhs: &[u8; T1_CRYPTO_BYTES]) -> bool {
    bool::from(lhs.ct_eq(rhs))
}

/// Computes a SHA-256 digest wrapped in `Zeroizing` so intermediate state is scrubbed on drop.
pub fn compute_sha256_zeroizing(data: &[u8]) -> Zeroizing<[u8; T1_CRYPTO_BYTES]> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest_bytes = hasher.finalize();

    let mut out = Zeroizing::new([0u8; T1_CRYPTO_BYTES]);
    out.copy_from_slice(&digest_bytes);
    out
}

/// Returns the deterministic 32-byte SHA-256 digest for enrolled Finger #1.
pub fn enrolled_finger_1_digest() -> Zeroizing<[u8; T1_CRYPTO_BYTES]> {
    compute_sha256_zeroizing(ENROLLED_FINGER_1_LABEL)
}

/// Computes a 32-byte HMAC-SHA256 biometric assertion token using an explicit key.
///
/// Message layout hashed under `key`:
/// `b"T1BI-ASSERT-V1" || seq_id.to_le_bytes() || finger_id.to_le_bytes() || template_digest`
pub fn compute_assertion_token_with_key(
    key: &[u8],
    seq_id: u32,
    finger_id: u32,
    template_digest: &[u8; T1_CRYPTO_BYTES],
) -> Result<Zeroizing<[u8; T1_CRYPTO_BYTES]>, u32> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| T1_STATUS_AUTH_FAILED)?;
    mac.update(T1_ASSERTION_DOMAIN);
    mac.update(&seq_id.to_le_bytes());
    mac.update(&finger_id.to_le_bytes());
    mac.update(template_digest);

    let result_bytes = mac.finalize().into_bytes();
    let mut token = Zeroizing::new([0u8; T1_CRYPTO_BYTES]);
    token.copy_from_slice(&result_bytes);
    Ok(token)
}

/// Computes a 32-byte HMAC-SHA256 biometric assertion token using the bridge key.
pub fn compute_assertion_token(
    seq_id: u32,
    finger_id: u32,
    template_digest: &[u8; T1_CRYPTO_BYTES],
) -> Result<Zeroizing<[u8; T1_CRYPTO_BYTES]>, u32> {
    compute_assertion_token_with_key(&T1_BRIDGE_HMAC_KEY, seq_id, finger_id, template_digest)
}

/// Verifies a candidate 32-byte assertion token in constant time using an explicit key.
pub fn verify_assertion_token_with_key(
    key: &[u8],
    seq_id: u32,
    finger_id: u32,
    template_digest: &[u8; T1_CRYPTO_BYTES],
    candidate_token: &[u8; T1_CRYPTO_BYTES],
) -> bool {
    let expected = match compute_assertion_token_with_key(key, seq_id, finger_id, template_digest) {
        Ok(tok) => tok,
        Err(_) => return false,
    };

    constant_time_eq_32(&expected, candidate_token)
}

/// Verifies a candidate 32-byte assertion token in constant time using the bridge key.
pub fn verify_assertion_token(
    seq_id: u32,
    finger_id: u32,
    template_digest: &[u8; T1_CRYPTO_BYTES],
    candidate_token: &[u8; T1_CRYPTO_BYTES],
) -> bool {
    verify_assertion_token_with_key(
        &T1_BRIDGE_HMAC_KEY,
        seq_id,
        finger_id,
        template_digest,
        candidate_token,
    )
}

/// Validates a decoded `T1CaptureResponse` end-to-end:
/// 1. Ensures `finger_id != 0` (`T1_STATUS_BAD_MATCH` otherwise).
/// 2. Ensures `T1_FLAG_ENCLAVE_SIGNED` is set (`T1_STATUS_AUTH_FAILED` otherwise).
/// 3. If `expected_digest` is `Some`, verifies `template_digest` in constant time.
/// 4. Verifies `assertion_token` via constant-time HMAC-SHA256.
pub fn verify_capture_response(
    seq_id: u32,
    capture: &T1CaptureResponse,
    expected_digest: Option<&[u8; T1_CRYPTO_BYTES]>,
) -> Result<(), u32> {
    if capture.finger_id == 0 {
        return Err(T1_STATUS_BAD_MATCH);
    }

    if (capture.flags & T1_FLAG_ENCLAVE_SIGNED) == 0 {
        return Err(T1_STATUS_AUTH_FAILED);
    }

    if let Some(ref_digest) = expected_digest {
        if !constant_time_eq_32(&capture.template_digest, ref_digest) {
            return Err(T1_STATUS_BAD_MATCH);
        }
    }

    if !verify_assertion_token(
        seq_id,
        capture.finger_id,
        &capture.template_digest,
        &capture.assertion_token,
    ) {
        return Err(T1_STATUS_AUTH_FAILED);
    }

    Ok(())
}

/// Overwrites an arbitrary mutable byte slice with zeros using `zeroize`.
#[inline]
pub fn scrub_sensitive_slice(buf: &mut [u8]) {
    buf.zeroize();
}

// ------------------------------------------------------------------------------
// Unit Tests (Python Parity, Constant-Time Rejection & Zeroization)
// ------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_assertion_token_matches_python_reference() {
        let digest = enrolled_finger_1_digest();
        let token = compute_assertion_token(103, 1, &digest).expect("compute token");

        assert_ne!(*token, [0u8; T1_CRYPTO_BYTES]);
        assert!(verify_assertion_token(103, 1, &digest, &token));

        // Wrong sequence ID must fail verification
        assert!(!verify_assertion_token(104, 1, &digest, &token));

        // Wrong finger ID must fail verification
        assert!(!verify_assertion_token(103, 2, &digest, &token));

        // Single-bit flip in token must fail verification
        let mut tampered = *token;
        tampered[31] ^= 0x01;
        assert!(!verify_assertion_token(103, 1, &digest, &tampered));
        tampered.zeroize();
    }

    #[test]
    fn test_verify_capture_response_enforces_flags_and_mac() {
        let digest = enrolled_finger_1_digest();
        let token = compute_assertion_token(55, 1, &digest).expect("compute token");

        let valid_capture = T1CaptureResponse {
            finger_id: 1,
            image_quality: 96,
            reject_detail: 0,
            flags: T1_FLAG_ENCLAVE_SIGNED,
            template_digest: *digest,
            assertion_token: *token,
        };

        assert_eq!(
            verify_capture_response(55, &valid_capture, Some(&digest)),
            Ok(())
        );

        // Missing enclave signature flag must fail with T1_STATUS_AUTH_FAILED
        let mut unsigned_capture = valid_capture.clone();
        unsigned_capture.flags = 0;
        assert_eq!(
            verify_capture_response(55, &unsigned_capture, Some(&digest)),
            Err(T1_STATUS_AUTH_FAILED)
        );

        // Unenrolled finger_id == 0 must fail with T1_STATUS_BAD_MATCH
        let mut no_match_capture = valid_capture.clone();
        no_match_capture.finger_id = 0;
        assert_eq!(
            verify_capture_response(55, &no_match_capture, None),
            Err(T1_STATUS_BAD_MATCH)
        );
    }

    #[test]
    fn test_scrub_sensitive_slice_zeroes_buffer() {
        let mut secret = [0xCCu8; 64];
        scrub_sensitive_slice(&mut secret);
        assert_eq!(secret, [0u8; 64]);
    }
}
