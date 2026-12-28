use std::fmt;

use crate::error::SecurityError;

/// Wraps sensitive runtime credentials (such as per-session VNC passwords or
/// WebSocket bearer tokens) so they are never accidentally logged or formatted.
#[derive(Clone, Eq)]
pub struct SecretString(String);

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Generates a cryptographically secure random hex token of `byte_len` bytes.
    pub fn random_hex(byte_len: usize) -> Result<Self, SecurityError> {
        if byte_len == 0 || byte_len > 256 {
            return Err(SecurityError::EntropyFailure(
                "byte_len must be between 1 and 256".to_string(),
            ));
        }
        let mut buf = vec![0u8; byte_len];
        getrandom::getrandom(&mut buf).map_err(|e| SecurityError::EntropyFailure(e.to_string()))?;
        Ok(Self(hex::encode(buf)))
    }

    /// Generates an 8-character alphanumeric VNC session password suitable for
    /// classic RFB VNCAuth (which enforces an 8-byte DES key limit) using unbiased
    /// rejection sampling.
    pub fn random_vnc_password() -> Result<Self, SecurityError> {
        const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        let limit = (256 / ALPHABET.len()) * ALPHABET.len();
        let mut password = String::with_capacity(8);
        let mut buf = [0u8; 16];
        while password.len() < 8 {
            getrandom::getrandom(&mut buf)
                .map_err(|e| SecurityError::EntropyFailure(e.to_string()))?;
            for &b in &buf {
                if (b as usize) < limit {
                    password.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
                    if password.len() == 8 {
                        break;
                    }
                }
            }
        }
        Ok(Self(password))
    }

    /// Exposes the secret explicitly at the narrow boundary where it must be sent.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // Best-effort zeroization of backing buffer bytes before deallocation.
        // SAFETY: Writing zeros into valid UTF-8 byte buffer leaves valid UTF-8 (NULs).
        #[allow(unsafe_code)]
        unsafe {
            let bytes = self.0.as_bytes_mut();
            for b in bytes.iter_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
    }
}

/// Constant-time equality comparison for authentication tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn secret_never_prints_plaintext() {
        let secret = SecretString::new("super-secret-value");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(secret.expose(), "super-secret-value");
    }

    #[test]
    fn random_tokens_have_expected_length_and_uniqueness() {
        let t1 = SecretString::random_hex(32).unwrap();
        let t2 = SecretString::random_hex(32).unwrap();
        assert_eq!(t1.expose().len(), 64);
        assert_ne!(t1.expose(), t2.expose());

        let vnc = SecretString::random_vnc_password().unwrap();
        assert_eq!(vnc.expose().len(), 8);
    }

    #[test]
    fn constant_time_compare_works() {
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
