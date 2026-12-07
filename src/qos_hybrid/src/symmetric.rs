//! The AES-256-GCM symmetric secret a key set derives beside its sealing and
//! signing keys.

use aes_gcm::{
	Aes256Gcm, Nonce,
	aead::{Aead, KeyInit, Payload},
};
use borsh::{BorshDeserialize, BorshSerialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{HybridError, bytes_os_rng};

/// Length of the AES-256-GCM key.
pub const AES256_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const AES_GCM_256_SYMMETRIC_AAD: &[u8] = b"qos_hybrid_aes_gcm_256_symmetric";

/// Envelope for holding a symmetrically encrypted message and the nonce
/// needed to decrypt it.
#[derive(Debug, BorshSerialize, BorshDeserialize)]
pub struct SymmetricEnvelope {
	/// Nonce used by the cipher.
	pub nonce: [u8; NONCE_LEN],
	/// The ciphertext.
	pub encrypted_message: Vec<u8>,
}

/// Secret for performing encryption and decryption using a AES GCM 256 Cipher.
#[cfg_attr(any(feature = "mock", test), derive(Clone, PartialEq, Eq))]
pub struct AesGcm256Secret {
	secret: Zeroizing<[u8; AES256_KEY_LEN]>,
}

impl Zeroize for AesGcm256Secret {
	fn zeroize(&mut self) {
		self.secret.zeroize();
	}
}

impl AesGcm256Secret {
	/// Generate a secret.
	#[must_use]
	pub fn generate() -> Self {
		Self { secret: bytes_os_rng::<AES256_KEY_LEN>() }
	}

	/// The secret as bytes.
	#[must_use]
	pub fn to_bytes(&self) -> &Zeroizing<[u8; AES256_KEY_LEN]> {
		&self.secret
	}

	/// Create [`Self`] from bytes.
	#[must_use]
	pub fn from_bytes(bytes: &Zeroizing<[u8; AES256_KEY_LEN]>) -> Self {
		Self { secret: bytes.clone() }
	}

	/// Encrypt the given `msg`, returning a serialized [`SymmetricEnvelope`].
	///
	/// # Errors
	///
	/// Returns [`HybridError`] if encryption or envelope serialization fails.
	pub fn encrypt(&self, msg: &[u8]) -> Result<Vec<u8>, HybridError> {
		let nonce = *bytes_os_rng::<NONCE_LEN>();
		let payload = Payload { aad: AES_GCM_256_SYMMETRIC_AAD, msg };

		let encrypted_message = Aes256Gcm::new_from_slice(&self.secret[..])
			.map_err(|_| HybridError::FailedToCreateAes256GcmCipher)?
			.encrypt(Nonce::from_slice(&nonce), payload)
			.map_err(|_| HybridError::AesGcm256EncryptError)?;

		borsh::to_vec(&SymmetricEnvelope { nonce, encrypted_message })
			.map_err(|_| HybridError::FailedToSerializeEnvelope)
	}

	/// Decrypt the given serialized [`SymmetricEnvelope`], returning the
	/// plaintext.
	///
	/// # Errors
	///
	/// Returns [`HybridError`] if the envelope cannot be deserialized or
	/// decryption fails.
	pub fn decrypt(
		&self,
		serialized_envelope: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, HybridError> {
		let SymmetricEnvelope { nonce, encrypted_message } =
			SymmetricEnvelope::try_from_slice(serialized_envelope)
				.map_err(|_| HybridError::FailedToDeserializeEnvelope)?;

		let payload =
			Payload { aad: AES_GCM_256_SYMMETRIC_AAD, msg: &encrypted_message };

		Aes256Gcm::new_from_slice(&self.secret[..])
			.map_err(|_| HybridError::FailedToCreateAes256GcmCipher)?
			.decrypt(Nonce::from_slice(&nonce), payload)
			.map(Zeroizing::new)
			.map_err(|_| HybridError::AesGcm256DecryptError)
	}
}

#[cfg(test)]
mod test_symmetric {
	use super::*;

	#[test]
	fn encrypt_decrypt_round_trip() {
		let key = AesGcm256Secret::generate();

		let envelope = key.encrypt(b"rust test message").unwrap();

		assert_eq!(&key.decrypt(&envelope).unwrap()[..], b"rust test message");
	}

	#[test]
	fn tampered_payload_errors() {
		let key = AesGcm256Secret::generate();
		let envelope_bytes = key.encrypt(b"rust test message").unwrap();

		let mut envelope =
			SymmetricEnvelope::try_from_slice(&envelope_bytes).unwrap();
		envelope.encrypted_message[0] ^= 1;
		let serialized_envelope = borsh::to_vec(&envelope).unwrap();

		assert_eq!(
			key.decrypt(&serialized_envelope).unwrap_err(),
			HybridError::AesGcm256DecryptError
		);
	}

	#[test]
	fn different_key_cannot_decrypt() {
		let envelope =
			AesGcm256Secret::generate().encrypt(b"rust test message").unwrap();

		assert_eq!(
			AesGcm256Secret::generate().decrypt(&envelope).unwrap_err(),
			HybridError::AesGcm256DecryptError
		);
	}
}
