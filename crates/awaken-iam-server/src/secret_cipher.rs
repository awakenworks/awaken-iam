//! Authenticated AEAD envelope encryption for tenant IdP secrets (ADR-0032).
//!
//! Uses AES-256-GCM (`ring::aead`) with a fresh 96-bit OS CSPRNG nonce per seal
//! and binds every ciphertext to the row's `(org_id, connection_id, provider_key)`
//! associated data so encrypted secrets cannot be transplanted across tenants.

use awaken_iam_core::SecretEnvelopeCipher;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

const FORMAT_VERSION_V1: u8 = 1;

/// AES-256-GCM implementation of [`SecretEnvelopeCipher`].
pub struct Aes256GcmEnvelopeCipher {
    key: LessSafeKey,
}

impl Aes256GcmEnvelopeCipher {
    /// Construct from a 32-byte raw AES-256 key.
    pub fn from_key_bytes(key_bytes: [u8; 32]) -> Result<Self, String> {
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| "invalid AES-256-GCM key bytes".to_owned())?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
        })
    }

    /// Decode a base64url (no padding) 32-byte key from deployment configuration.
    pub fn from_base64_key(encoded: &str) -> Result<Self, String> {
        let decoded = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|err| format!("envelope key is not valid base64url: {err}"))?;
        let key_bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| "envelope key must decode to exactly 32 bytes".to_owned())?;
        Self::from_key_bytes(key_bytes)
    }
}

impl SecretEnvelopeCipher for Aes256GcmEnvelopeCipher {
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|_| "CSPRNG unavailable".to_owned())?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| "AEAD seal failed".to_owned())?;

        let mut output = Vec::with_capacity(1 + NONCE_LEN + in_out.len());
        output.push(FORMAT_VERSION_V1);
        output.extend_from_slice(&nonce_bytes);
        output.extend_from_slice(&in_out);
        Ok(output)
    }

    fn open(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        if ciphertext.len() < 1 + NONCE_LEN + AES_256_GCM.tag_len() {
            return Err("ciphertext is truncated".into());
        }
        if ciphertext[0] != FORMAT_VERSION_V1 {
            return Err(format!("unsupported envelope version {}", ciphertext[0]));
        }
        let nonce_bytes: [u8; NONCE_LEN] = ciphertext[1..1 + NONCE_LEN]
            .try_into()
            .map_err(|_| "malformed nonce".to_owned())?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = ciphertext[1 + NONCE_LEN..].to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| "AEAD authentication failed".to_owned())?;
        Ok(plain.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_opens_and_rejects_tampering_or_wrong_aad() {
        let cipher = Aes256GcmEnvelopeCipher::from_key_bytes([7u8; 32]).unwrap();
        let aad = b"awaken-iam:tenant-idp:acme:feishu:org-abc-feishu";
        let secret = b"cli_secret_value_123";

        let sealed_a = cipher.seal(secret, aad).unwrap();
        let sealed_b = cipher.seal(secret, aad).unwrap();
        assert_ne!(sealed_a, sealed_b, "fresh nonce per seal");
        assert_eq!(cipher.open(&sealed_a, aad).unwrap(), secret);
        assert!(cipher.open(&sealed_a, b"different-tenant-aad").is_err());

        let mut tampered = sealed_a;
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(cipher.open(&tampered, aad).is_err());
    }
}
