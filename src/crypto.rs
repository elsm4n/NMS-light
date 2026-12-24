use std::sync::Arc;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const ENVELOPE_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

struct ZeroizingKey([u8; 32]);

impl ZeroizingKey {
    fn new(mut key: [u8; 32]) -> Self {
        let wrapped = Self(key);
        key.zeroize();
        wrapped
    }

    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone)]
pub struct SecretCipher {
    active_key: Arc<ZeroizingKey>,
    legacy_keys: Arc<Vec<ZeroizingKey>>,
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("secure random generation failed")]
    Random,
    #[error("unsupported ciphertext envelope")]
    InvalidEnvelope,
    #[error("authenticated encryption failed")]
    Authentication,
    #[error("decrypted value is not valid UTF-8")]
    InvalidUtf8,
}

impl SecretCipher {
    pub fn new(key: [u8; 32]) -> Self {
        Self::with_legacy_keys(key, Vec::new())
    }

    pub fn with_legacy_keys(active_key: [u8; 32], legacy_keys: Vec<[u8; 32]>) -> Self {
        let wrapped_legacy = legacy_keys.into_iter().map(ZeroizingKey::new).collect();
        Self {
            active_key: Arc::new(ZeroizingKey::new(active_key)),
            legacy_keys: Arc::new(wrapped_legacy),
        }
    }

    pub fn encrypt(
        &self,
        associated_data: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut nonce_bytes = [0_u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|_| CryptoError::Random)?;
        let cipher = Aes256Gcm::new_from_slice(self.active_key.as_bytes())
            .map_err(|_| CryptoError::InvalidEnvelope)?;
        let nonce =
            Nonce::try_from(nonce_bytes.as_slice()).map_err(|_| CryptoError::InvalidEnvelope)?;
        let encrypted = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: associated_data,
                },
            )
            .map_err(|_| CryptoError::Authentication)?;

        let mut envelope = Vec::with_capacity(1 + NONCE_LEN + encrypted.len());
        envelope.push(ENVELOPE_VERSION);
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&encrypted);
        Ok(envelope)
    }

    pub fn decrypt(
        &self,
        associated_data: &[u8],
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if envelope.len() < 1 + NONCE_LEN + TAG_LEN || envelope.first() != Some(&ENVELOPE_VERSION) {
            return Err(CryptoError::InvalidEnvelope);
        }

        let nonce = Nonce::try_from(&envelope[1..1 + NONCE_LEN])
            .map_err(|_| CryptoError::InvalidEnvelope)?;
        let ciphertext = &envelope[1 + NONCE_LEN..];

        if let Ok(plaintext) =
            decrypt_with_key(&self.active_key, &nonce, associated_data, ciphertext)
        {
            return Ok(Zeroizing::new(plaintext));
        }

        for legacy_key in self.legacy_keys.iter() {
            if let Ok(plaintext) = decrypt_with_key(legacy_key, &nonce, associated_data, ciphertext)
            {
                return Ok(Zeroizing::new(plaintext));
            }
        }

        Err(CryptoError::Authentication)
    }

    pub fn decrypt_string(
        &self,
        associated_data: &[u8],
        envelope: &[u8],
    ) -> Result<String, CryptoError> {
        let mut plaintext = self.decrypt(associated_data, envelope)?;
        let bytes = std::mem::take(&mut *plaintext);
        match String::from_utf8(bytes) {
            Ok(text) => Ok(text),
            Err(error) => {
                let mut invalid = error.into_bytes();
                invalid.zeroize();
                Err(CryptoError::InvalidUtf8)
            }
        }
    }
}

fn decrypt_with_key(
    key: &ZeroizingKey,
    nonce: &Nonce<aes_gcm::aes::cipher::consts::U12>,
    associated_data: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::InvalidEnvelope)?;
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::Authentication)
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroize;

    use super::{CryptoError, SecretCipher, ZeroizingKey};

    #[test]
    fn authenticated_encryption_round_trips() -> Result<(), CryptoError> {
        let cipher = SecretCipher::new([7_u8; 32]);
        let encrypted = cipher.encrypt(b"device:42:community", b"sensitive-value")?;
        let decrypted = cipher.decrypt_string(b"device:42:community", &encrypted)?;
        assert_eq!(decrypted, "sensitive-value");
        assert_ne!(encrypted, b"sensitive-value");
        Ok(())
    }

    #[test]
    fn ciphertext_is_bound_to_its_associated_data() -> Result<(), CryptoError> {
        let cipher = SecretCipher::new([9_u8; 32]);
        let encrypted = cipher.encrypt(b"device:42:community", b"sensitive-value")?;
        assert!(matches!(
            cipher.decrypt(b"device:43:community", &encrypted),
            Err(CryptoError::Authentication)
        ));
        Ok(())
    }

    #[test]
    fn rotates_keys_while_decrypting_legacy_envelopes() -> Result<(), CryptoError> {
        let key_v1 = [0x11_u8; 32];
        let key_v2 = [0x22_u8; 32];
        let key_v3 = [0x33_u8; 32];

        let cipher_v1 = SecretCipher::new(key_v1);
        let old_envelope = cipher_v1.encrypt(b"device:7:snmp_v2c", b"legacy-community")?;

        // Active key v2 with v1 in legacy keyring decrypts v1 ciphertexts and encrypts under v2.
        let rotated_v2 = SecretCipher::with_legacy_keys(key_v2, vec![key_v1]);
        assert_eq!(
            rotated_v2.decrypt_string(b"device:7:snmp_v2c", &old_envelope)?,
            "legacy-community"
        );
        let new_envelope = rotated_v2.encrypt(b"device:7:snmp_v2c", b"rotated-community")?;
        assert!(matches!(
            cipher_v1.decrypt(b"device:7:snmp_v2c", &new_envelope),
            Err(CryptoError::Authentication)
        ));
        assert_eq!(
            rotated_v2.decrypt_string(b"device:7:snmp_v2c", &new_envelope)?,
            "rotated-community"
        );

        // Wrong AAD must still fail even with legacy keys configured.
        assert!(matches!(
            rotated_v2.decrypt(b"device:8:snmp_v2c", &old_envelope),
            Err(CryptoError::Authentication)
        ));

        // Active key v3 without v1 in keyring must reject v1 envelopes.
        let rotated_v3_only_v2 = SecretCipher::with_legacy_keys(key_v3, vec![key_v2]);
        assert!(matches!(
            rotated_v3_only_v2.decrypt(b"device:7:snmp_v2c", &old_envelope),
            Err(CryptoError::Authentication)
        ));
        assert_eq!(
            rotated_v3_only_v2.decrypt_string(b"device:7:snmp_v2c", &new_envelope)?,
            "rotated-community"
        );
        Ok(())
    }

    #[test]
    fn zeroizing_key_wipes_key_bytes() {
        let mut key = ZeroizingKey::new([0xAA_u8; 32]);
        assert_eq!(key.as_bytes(), &[0xAA_u8; 32]);
        key.0.zeroize();
        assert_eq!(key.as_bytes(), &[0_u8; 32]);
    }
}
