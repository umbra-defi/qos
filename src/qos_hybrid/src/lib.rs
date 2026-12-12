#![doc = include_str!("../README.md")]

use std::{fmt, path::Path};

pub use qos_hybrid_crypto::signing::{Pair, Scheme, Triplet};
use qos_hybrid_crypto::{
	Domain,
	hash::{keccak512_fields, kmac256},
	sealing::{
		self, ENCAPSULATION_RANDOMNESS_BYTES, HQC_CIPHERTEXT_BYTES,
		ML_KEM_CIPHERTEXT_BYTES, P521_POINT_BYTES, RECIPIENT_PUBLIC_KEY_BYTES,
		RECIPIENT_SEED_BYTES, RecipientKeypair, RecipientPublicKey, Sealed,
		TAG_BYTES,
	},
	signing::{Member, Signature, SigningKey, VerifyingKey},
};
use rand_core::{OsRng, TryRngCore};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::symmetric::{AES256_KEY_LEN, AesGcm256Secret};

pub mod symmetric;

/// KMAC256 customization the sealing key's seed is derived under.
pub const SEALING_SEED_CUSTOMIZATION: &str = "qos_hybrid/v2/sealing-seed";
/// KMAC256 customization prefix the signing key's seed is derived under; the
/// scheme's name follows it, so one master seed gives unrelated keys under
/// the two schemes.
pub const SIGNING_SEED_CUSTOMIZATION: &str = "qos_hybrid/v2/signing-seed/";
/// KMAC256 customization the AES-256-GCM secret is derived under.
pub const AES_GCM_256_CUSTOMIZATION: &str = "qos_hybrid/v2/aes-gcm-256";
/// The domain a caller's own message is signed under: [`SigningPurpose::Message`].
pub const SIGNING_DOMAIN: &str = "qos_hybrid/v2/signature";
/// The domain of [`SigningPurpose::ManifestApproval`].
pub const MANIFEST_APPROVAL_DOMAIN: &str =
	"qos_hybrid/v2/signature/manifest-approval";
/// The domain of [`SigningPurpose::ShareSetApproval`].
pub const SHARE_SET_APPROVAL_DOMAIN: &str =
	"qos_hybrid/v2/signature/share-set-approval";
/// The domain of [`SigningPurpose::AppKeyMintOrder`].
pub const APP_KEY_MINT_ORDER_DOMAIN: &str =
	"qos_hybrid/v2/signature/app-key-mint-order";
/// The domain of [`SigningPurpose::QuorumKeyForward`].
pub const QUORUM_KEY_FORWARD_DOMAIN: &str =
	"qos_hybrid/v2/signature/quorum-key-forward";
/// The domain every QOS public key encryption is sealed under.
pub const SEALING_DOMAIN: &str = "qos_hybrid/v2/encryption";
/// First field of [`TripletPublic::attestation_binding`].
pub const ATTESTATION_BINDING_DOMAIN: &str =
	"qos_hybrid/v2/attestation-binding";
/// Length of the master seed.
pub const MASTER_SEED_LEN: usize = 32;
/// Length of the sealing half of a [`TripletPublic`]: ML-KEM-1024, HQC-5 and
/// P-521.
pub const ENCRYPT_PUBLIC_LEN: usize = RECIPIENT_PUBLIC_KEY_BYTES;
/// Length of an encrypted message's fixed overhead: the ML-KEM-1024 and HQC-5
/// ciphertexts, the P-521 ephemeral point and the AES-256-GCM tag.
pub const ENCRYPTION_OVERHEAD_LEN: usize = ML_KEM_CIPHERTEXT_BYTES
	+ HQC_CIPHERTEXT_BYTES
	+ P521_POINT_BYTES
	+ TAG_BYTES;
/// Length of [`TripletPublic::attestation_binding`].
pub const ATTESTATION_BINDING_LEN: usize = 64;

/// Length of a serialized scheme `S` [`TripletPublic`].
#[must_use]
pub const fn public_key_len<S: Scheme>() -> usize {
	ENCRYPT_PUBLIC_LEN + S::VERIFYING_KEY_BYTES
}

/// Length of a scheme `S` signature.
#[must_use]
pub const fn signature_len<S: Scheme>() -> usize {
	S::SIGNATURE_BYTES
}

/// What a signature is for. Each purpose signs under its own domain, which
/// every member of the scheme binds, so a signature made for one purpose is
/// refused for every other whatever bytes it covers.
///
/// The QOS protocol's own statements each have a purpose. Anything else a key
/// signs, an operator's payload or an application's message, is a
/// [`Self::Message`], so no message handed to a key to sign can come back as a
/// manifest approval, a holder's approval, a mint order or a forwarded key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningPurpose {
	/// A message of the caller's own, under [`SIGNING_DOMAIN`].
	Message,
	/// A manifest set member's approval of a manifest, over its hash.
	ManifestApproval,
	/// A share set holder's approval of the boot it posts its shard to.
	ShareSetApproval,
	/// The app key minter's order to one boot to mint the app key.
	AppKeyMintOrder,
	/// The quorum key's signature over itself sealed to a new node.
	QuorumKeyForward,
}

impl SigningPurpose {
	/// Every purpose.
	pub const ALL: [Self; 5] = [
		Self::Message,
		Self::ManifestApproval,
		Self::ShareSetApproval,
		Self::AppKeyMintOrder,
		Self::QuorumKeyForward,
	];

	/// The domain signatures for this purpose are made under.
	#[must_use]
	pub const fn domain(self) -> &'static str {
		match self {
			Self::Message => SIGNING_DOMAIN,
			Self::ManifestApproval => MANIFEST_APPROVAL_DOMAIN,
			Self::ShareSetApproval => SHARE_SET_APPROVAL_DOMAIN,
			Self::AppKeyMintOrder => APP_KEY_MINT_ORDER_DOMAIN,
			Self::QuorumKeyForward => QUORUM_KEY_FORWARD_DOMAIN,
		}
	}
}

/// Errors for qos hybrid keys.
#[derive(
	Debug,
	Clone,
	PartialEq,
	Eq,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
pub enum HybridError {
	/// Hex encoding error.
	QosHex(String),
	/// IO error
	IOError(String),
	/// The encryption envelope could not be serialized. This is likely a bug
	/// with the code.
	FailedToSerializeEnvelope,
	/// The encryption envelope could not be deserialized.
	FailedToDeserializeEnvelope,
	/// An error while decrypting the ciphertext with the `AesGcm256` cipher.
	AesGcm256DecryptError,
	/// An error while encrypting the plaintext with the `AesGcm256` cipher.
	AesGcm256EncryptError,
	/// Failed to create the `AesGcm256` cipher.
	FailedToCreateAes256GcmCipher,
	/// A message encrypted to this key could not be opened: a wrong key, a
	/// tampered part, or a body sealed for another purpose. The suite does not
	/// say which.
	SealedBodyRefused,
	/// The message is too long to encrypt.
	MessageTooLong,
	/// Signature could not be de-serialized.
	FailedToDeserializeSignature,
	/// The signature could not be verified against the given message and
	/// public key.
	FailedSignatureVerification,
	/// Signing failed.
	SigningFailed,
	/// The raw bytes could not be interpreted as a public key.
	FailedToReadPublicKey,
	/// The public key is too long to be valid.
	EncodedPublicKeyTooLong,
	/// The public key is too short to be valid.
	EncodedPublicKeyTooShort,
	/// Master seed was not stored as valid utf8 encoding.
	MasterSeedInvalidUtf8,
	/// Master seed was not the correct length.
	MasterSeedInvalidLength,
	/// Master seed file contents were invalid.
	InvalidMasterSeed,
}

impl From<qos_hex::HexError> for HybridError {
	fn from(err: qos_hex::HexError) -> Self {
		match err {
			qos_hex::HexError::InvalidUtf8(_) => {
				HybridError::MasterSeedInvalidUtf8
			}
			err => Self::QosHex(format!("{err:?}")),
		}
	}
}

/// Fills `out` with `KMAC256(key = master_seed, data = "", 8 · out.len(),
/// customization)`.
pub fn derive_secret(
	master_seed: &Zeroizing<[u8; MASTER_SEED_LEN]>,
	customization: &str,
	out: &mut [u8],
) {
	kmac256(&master_seed[..], &[], customization, out);
}

fn domain(name: &str) -> Domain {
	Domain::new(name)
		.expect("the QOS domains are printable ASCII without spaces")
}

fn write_owner_only(path: &Path, buf: &[u8]) -> std::io::Result<()> {
	use std::{
		io::Write as _,
		os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
	};

	let mut file = std::fs::OpenOptions::new()
		.write(true)
		.create(true)
		.truncate(true)
		.mode(0o600)
		.open(path)?;
	file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
	file.write_all(buf)
}

/// Generate an `N` length byte buffer from the OS randomness source.
///
/// # Panics
///
/// Panics if the OS randomness source fails, since no key or nonce may be
/// produced without it.
#[must_use]
pub fn bytes_os_rng<const N: usize>() -> Zeroizing<[u8; N]> {
	let mut buf = Zeroizing::new([0u8; N]);
	OsRng.try_fill_bytes(&mut *buf).expect(
		"the OS randomness source must be available to make keys and nonces",
	);

	buf
}

/// Hybrid private key set for sealing and signing under scheme `S`, every
/// part derived from one master seed.
///
/// `S` is the key's role: [`Pair`] for a key that signs on every request (the
/// ephemeral and app keys), [`Triplet`] for everything an operator, member or
/// quorum key signs.
#[derive(ZeroizeOnDrop)]
pub struct HybridPair<S: Scheme> {
	#[zeroize(skip)]
	sealing: RecipientKeypair,
	#[zeroize(skip)]
	signing: SigningKey<S>,
	master_seed: Zeroizing<[u8; MASTER_SEED_LEN]>,
	aes_gcm_256_secret: AesGcm256Secret,
}

#[cfg(any(feature = "mock", test))]
impl<S: Scheme> Clone for HybridPair<S> {
	fn clone(&self) -> Self {
		Self::from_master_seed(&self.master_seed)
			.expect("a seed that built a pair builds it again")
	}
}

#[cfg(any(feature = "mock", test))]
impl<S: Scheme> PartialEq for HybridPair<S> {
	fn eq(&self, other: &Self) -> bool {
		self.master_seed == other.master_seed
	}
}

#[cfg(any(feature = "mock", test))]
impl<S: Scheme> Eq for HybridPair<S> {}

impl<S: Scheme> HybridPair<S> {
	/// Generate a new pair from a fresh master seed.
	///
	/// # Errors
	///
	/// Returns [`HybridError`] if key derivation fails.
	pub fn generate() -> Result<Self, HybridError> {
		Self::from_master_seed(&bytes_os_rng::<MASTER_SEED_LEN>())
	}

	/// Create `Self` from a master seed.
	///
	/// # Errors
	///
	/// Returns [`HybridError::SigningFailed`] if the signing key cannot be
	/// derived, which a seed of the right length never causes.
	pub fn from_master_seed(
		master_seed: &Zeroizing<[u8; MASTER_SEED_LEN]>,
	) -> Result<Self, HybridError> {
		let mut sealing_seed = Zeroizing::new([0u8; RECIPIENT_SEED_BYTES]);
		derive_secret(
			master_seed,
			SEALING_SEED_CUSTOMIZATION,
			&mut *sealing_seed,
		);

		let mut signing_seed = Zeroizing::new(vec![0u8; S::SEED_BYTES]);
		derive_secret(
			master_seed,
			&format!("{SIGNING_SEED_CUSTOMIZATION}{}", S::NAME),
			&mut signing_seed,
		);

		let mut aes_gcm_256 = Zeroizing::new([0u8; AES256_KEY_LEN]);
		derive_secret(
			master_seed,
			AES_GCM_256_CUSTOMIZATION,
			&mut *aes_gcm_256,
		);

		Ok(Self {
			sealing: RecipientKeypair::derive(&sealing_seed),
			signing: SigningKey::derive(&signing_seed)
				.map_err(|_| HybridError::SigningFailed)?,
			master_seed: master_seed.clone(),
			aes_gcm_256_secret: AesGcm256Secret::from_bytes(&aes_gcm_256),
		})
	}

	/// Encrypt the given `msg` with the symmetric encryption secret.
	///
	/// # Errors
	///
	/// Returns [`HybridError`] if encryption fails.
	pub fn aes_gcm_256_encrypt(
		&self,
		msg: &[u8],
	) -> Result<Vec<u8>, HybridError> {
		self.aes_gcm_256_secret.encrypt(msg)
	}

	/// Decrypt a message with the symmetric encryption secret.
	///
	/// # Errors
	///
	/// Returns [`HybridError`] if decryption or envelope deserialization fails.
	pub fn aes_gcm_256_decrypt(
		&self,
		serialized_envelope: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, HybridError> {
		self.aes_gcm_256_secret.decrypt(serialized_envelope)
	}

	/// Decrypt a message encrypted to this pair's public key.
	///
	/// # Errors
	///
	/// Returns [`HybridError::FailedToDeserializeEnvelope`] if the bytes are
	/// not a sealed body, and [`HybridError::SealedBodyRefused`] if it does not
	/// open.
	pub fn decrypt(
		&self,
		serialized_envelope: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, HybridError> {
		let sealed = Sealed::from_bytes(serialized_envelope)
			.map_err(|_| HybridError::FailedToDeserializeEnvelope)?;
		let (plaintext, _session) =
			sealing::open(&self.sealing, &domain(SEALING_DOMAIN), &[], &sealed)
				.map_err(|_| HybridError::SealedBodyRefused)?;
		Ok(Zeroizing::new(plaintext.expose().to_vec()))
	}

	/// Sign `message` as a [`SigningPurpose::Message`] with every member of
	/// `S`.
	///
	/// # Errors
	///
	/// Returns [`HybridError::SigningFailed`] if signing fails.
	pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, HybridError> {
		self.sign_for(SigningPurpose::Message, message)
	}

	/// Sign `message` for `purpose`, under its domain, with every member of
	/// `S`.
	///
	/// # Errors
	///
	/// Returns [`HybridError::SigningFailed`] if signing fails.
	pub fn sign_for(
		&self,
		purpose: SigningPurpose,
		message: &[u8],
	) -> Result<Vec<u8>, HybridError> {
		self.signing
			.sign(&domain(purpose.domain()), message)
			.map(|signature| signature.as_bytes().to_vec())
			.map_err(|_| HybridError::SigningFailed)
	}

	/// Get the public key.
	#[must_use]
	pub fn public_key(&self) -> HybridPublic<S> {
		HybridPublic {
			sealing: self.sealing.public_key().clone(),
			signing: self.signing.verifying_key().clone(),
		}
	}

	/// Get the raw master seed used to create this pair.
	/// CAUTION: this is secret material and should be used with care.
	#[must_use]
	pub fn to_master_seed(&self) -> &Zeroizing<[u8; MASTER_SEED_LEN]> {
		&self.master_seed
	}

	/// Convert the master seed to hex bytes.
	/// CAUTION: this is secret material and should be used with care.
	#[must_use]
	pub fn to_master_seed_hex(&self) -> Zeroizing<Vec<u8>> {
		Zeroizing::new(qos_hex::encode_to_vec(&self.master_seed[..]))
	}

	/// Write the raw master seed to file as hex encoded, owner-only.
	///
	/// # Errors
	///
	/// Returns [`HybridError::IOError`] if the file cannot be written.
	pub fn to_hex_file<P: AsRef<Path>>(
		&self,
		path: P,
	) -> Result<(), HybridError> {
		let hex_string = Zeroizing::new(qos_hex::encode(&self.master_seed[..]));
		write_owner_only(path.as_ref(), hex_string.as_bytes()).map_err(|e| {
			HybridError::IOError(format!(
				"failed to write master secret to {}: {e}",
				path.as_ref().display()
			))
		})
	}

	/// Read the raw, hex encoded master seed from a file.
	///
	/// # Errors
	///
	/// Returns [`HybridError`] if the file cannot be read, the hex is invalid,
	/// or the seed length is wrong.
	pub fn from_hex_file<P: AsRef<Path>>(path: P) -> Result<Self, HybridError> {
		let hex_bytes = Zeroizing::new(std::fs::read(&path).map_err(|e| {
			HybridError::IOError(format!(
				"failed to read master seed from {}: {e}",
				path.as_ref().display()
			))
		})?);

		let hex_str = std::str::from_utf8(&hex_bytes)
			.map_err(|_| HybridError::InvalidMasterSeed)?;
		let mut master_seed = Zeroizing::new([0u8; MASTER_SEED_LEN]);
		qos_hex::decode_to_buf(hex_str.trim(), &mut *master_seed)
			.map_err(|_| HybridError::InvalidMasterSeed)?;
		Self::from_master_seed(&master_seed)
	}

	/// Get a reference to the underlying AES-GCM-256 secret.
	///
	/// CAUTION: this is secret material and should be used with care.
	#[must_use]
	pub fn aes_gcm_256_secret(&self) -> &Zeroizing<[u8; AES256_KEY_LEN]> {
		self.aes_gcm_256_secret.to_bytes()
	}
}

/// Hybrid public key: an ML-KEM-1024 + HQC-5 + P-521 sealing key and a
/// scheme `S` verifying key.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPublic<S: Scheme> {
	sealing: RecipientPublicKey,
	signing: VerifyingKey<S>,
}

impl<S: Scheme> fmt::Debug for HybridPublic<S> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("HybridPublic")
			.field("scheme", &S::NAME)
			.field("binding", &qos_hex::encode(&self.attestation_binding()))
			.finish()
	}
}

impl<S: Scheme> HybridPublic<S> {
	/// Encrypt a message to this public key under [`SEALING_DOMAIN`].
	///
	/// # Errors
	///
	/// Returns [`HybridError::MessageTooLong`] if the message is longer than
	/// AES-256-GCM seals.
	pub fn encrypt(&self, message: &[u8]) -> Result<Vec<u8>, HybridError> {
		let randomness = bytes_os_rng::<ENCAPSULATION_RANDOMNESS_BYTES>();
		let (sealed, _session) = sealing::seal(
			&self.sealing,
			&domain(SEALING_DOMAIN),
			&[],
			message,
			&randomness,
		)
		.map_err(|_| HybridError::MessageTooLong)?;
		Ok(sealed.to_bytes())
	}

	/// Verify a scheme `S` `signature` over `message`, a
	/// [`SigningPurpose::Message`], against this key: every member must
	/// verify.
	///
	/// # Errors
	///
	/// As [`Self::verify_for`].
	pub fn verify(
		&self,
		message: &[u8],
		signature: &[u8],
	) -> Result<(), HybridError> {
		self.verify_for(SigningPurpose::Message, message, signature)
	}

	/// Verify a scheme `S` `signature` made for `purpose` over `message`
	/// against this key: every member must verify.
	///
	/// # Errors
	///
	/// Returns [`HybridError::FailedToDeserializeSignature`] if the signature
	/// is not `S`'s length, and [`HybridError::FailedSignatureVerification`]
	/// if it does not verify, as a signature made for another purpose does
	/// not.
	pub fn verify_for(
		&self,
		purpose: SigningPurpose,
		message: &[u8],
		signature: &[u8],
	) -> Result<(), HybridError> {
		let signature = Signature::<S>::from_bytes(signature)
			.map_err(|_| HybridError::FailedToDeserializeSignature)?;
		self.signing
			.verify(&domain(purpose.domain()), message, &signature)
			.map_err(|_| HybridError::FailedSignatureVerification)
	}

	/// Serialize as `sealing_public || verifying_key`.
	#[must_use]
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(public_key_len::<S>());
		bytes.extend_from_slice(&self.sealing.to_bytes());
		bytes.extend_from_slice(self.signing.as_bytes());
		bytes
	}

	/// Serialize the sealing half, `ml_kem || hqc || p521`.
	#[must_use]
	pub fn encryption_public_key_bytes(&self) -> Box<[u8]> {
		self.sealing.to_bytes().into_boxed_slice()
	}

	/// Each component public key, in serialization order: ML-KEM-1024, HQC-5
	/// and P-521 for sealing, then each member of `S`.
	///
	/// # Panics
	///
	/// Only if a verifying key lacks one of its scheme's members, which the
	/// suite never builds.
	#[must_use]
	pub fn component_public_keys(&self) -> Vec<Vec<u8>> {
		let mut components = vec![
			self.sealing.ml_kem().to_vec(),
			self.sealing.hqc().to_vec(),
			self.sealing.p521().to_vec(),
		];
		components.extend(S::MEMBERS.iter().map(|member: &Member| {
			self.signing
				.member(*member)
				.expect("a scheme's verifying key holds each of its members")
				.to_vec()
		}));
		components
	}

	/// Serialize the signing half, the verifying key of `S`.
	#[must_use]
	pub fn signing_public_key_bytes(&self) -> Box<[u8]> {
		self.signing.as_bytes().to_vec().into_boxed_slice()
	}

	/// The 64-byte digest that stands for this key where the full key does
	/// not fit: a Nitro attestation document's `public_key` field and the
	/// manifest PCR commitments. It is the Keccak-512 of the fields
	/// [`ATTESTATION_BINDING_DOMAIN`], the scheme's name and
	/// [`Self::to_bytes`], each framed by its length.
	#[must_use]
	pub fn attestation_binding(&self) -> [u8; ATTESTATION_BINDING_LEN] {
		keccak512_fields(&[
			ATTESTATION_BINDING_DOMAIN.as_bytes(),
			S::NAME.as_bytes(),
			&self.to_bytes(),
		])
	}

	/// Deserialize from `sealing_public || verifying_key`.
	///
	/// # Errors
	///
	/// Returns [`HybridError`] if the bytes are not `S`'s key length or a
	/// part is not a valid key.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridError> {
		if bytes.len() > public_key_len::<S>() {
			return Err(HybridError::EncodedPublicKeyTooLong);
		}
		if bytes.len() < public_key_len::<S>() {
			return Err(HybridError::EncodedPublicKeyTooShort);
		}

		let (sealing, signing) = bytes.split_at(ENCRYPT_PUBLIC_LEN);

		Ok(Self {
			sealing: RecipientPublicKey::from_bytes(sealing)
				.map_err(|_| HybridError::FailedToReadPublicKey)?,
			signing: VerifyingKey::from_bytes(signing)
				.map_err(|_| HybridError::FailedToReadPublicKey)?,
		})
	}

	/// Convert to hex bytes.
	#[must_use]
	pub fn to_hex_bytes(&self) -> Vec<u8> {
		qos_hex::encode_to_vec(&self.to_bytes())
	}

	/// Write the public key to a file encoded as a hex string.
	///
	/// # Errors
	///
	/// Returns [`HybridError::IOError`] if the file cannot be written.
	pub fn to_hex_file<P: AsRef<Path>>(
		&self,
		path: P,
	) -> Result<(), HybridError> {
		let hex_string = qos_hex::encode(&self.to_bytes());
		std::fs::write(&path, hex_string.as_bytes()).map_err(|e| {
			HybridError::IOError(format!(
				"failed to write public key bytes to {}: {e}",
				path.as_ref().display()
			))
		})
	}

	/// Read the hex encoded public key from a file.
	///
	/// # Errors
	///
	/// Returns [`HybridError`] if the file cannot be read, the hex is invalid,
	/// or the bytes are not a valid public key.
	pub fn from_hex_file<P: AsRef<Path>>(path: P) -> Result<Self, HybridError> {
		let hex_bytes = std::fs::read(&path).map_err(|e| {
			HybridError::IOError(format!(
				"failed to read public key bytes from {}: {e}",
				path.as_ref().display()
			))
		})?;

		let public_key_bytes =
			qos_hex::decode_from_vec(hex_bytes).map_err(HybridError::from)?;

		Self::from_bytes(&public_key_bytes)
	}
}

/// Every QOS key that signs once per request: the ephemeral and app keys.
pub type PairKey = HybridPair<Pair>;
/// Every QOS key an operator, member or quorum signs with.
pub type TripletKey = HybridPair<Triplet>;
/// The public half of a [`PairKey`].
pub type PairPublic = HybridPublic<Pair>;
/// The public half of a [`TripletKey`].
pub type TripletPublic = HybridPublic<Triplet>;

#[cfg(test)]
mod test {
	use qos_test_primitives::PathWrapper;

	use super::*;

	fn sign_and_verify<S: Scheme>() {
		let message = b"a message to authenticate";
		let pair = HybridPair::<S>::generate().unwrap();
		let signature = pair.sign(message).unwrap();

		assert_eq!(signature.len(), signature_len::<S>());
		assert!(pair.public_key().verify(message, &signature).is_ok());
		assert_eq!(
			pair.public_key().verify(b"not signed", &signature).unwrap_err(),
			HybridError::FailedSignatureVerification
		);
		let other = HybridPair::<S>::generate().unwrap().public_key();
		assert_eq!(
			other.verify(message, &signature).unwrap_err(),
			HybridError::FailedSignatureVerification
		);
	}

	#[test]
	fn pair_signs_and_verifies() {
		sign_and_verify::<Pair>();
	}

	#[test]
	fn triplet_signs_and_verifies() {
		sign_and_verify::<Triplet>();
	}

	#[test]
	fn a_signature_verifies_only_for_the_purpose_it_was_made_for() {
		let message = b"the same bytes under every purpose";
		let pair = PairKey::generate().unwrap();
		let public = pair.public_key();
		for made_for in SigningPurpose::ALL {
			let signature = pair.sign_for(made_for, message).unwrap();
			for checked_as in SigningPurpose::ALL {
				assert_eq!(
					public.verify_for(checked_as, message, &signature).is_ok(),
					made_for == checked_as,
					"made for {made_for:?}, checked as {checked_as:?}"
				);
			}
		}
	}

	#[test]
	fn sign_and_verify_use_the_message_purpose() {
		let pair = PairKey::generate().unwrap();
		let public = pair.public_key();
		let signature = pair.sign(b"message").unwrap();
		assert!(
			public
				.verify_for(SigningPurpose::Message, b"message", &signature)
				.is_ok()
		);
		let approval = pair
			.sign_for(SigningPurpose::ManifestApproval, b"message")
			.unwrap();
		assert_eq!(
			public.verify(b"message", &approval).unwrap_err(),
			HybridError::FailedSignatureVerification
		);
	}

	#[test]
	fn every_purpose_has_its_own_domain() {
		let domains: std::collections::BTreeSet<&str> = SigningPurpose::ALL
			.iter()
			.map(|purpose| purpose.domain())
			.collect();
		assert_eq!(domains.len(), SigningPurpose::ALL.len());
		assert_eq!(SigningPurpose::Message.domain(), SIGNING_DOMAIN);
	}

	#[test]
	fn a_pair_signature_never_verifies_as_a_triplet() {
		let seed = bytes_os_rng::<MASTER_SEED_LEN>();
		let pair = PairKey::from_master_seed(&seed).unwrap();
		let triplet = TripletKey::from_master_seed(&seed).unwrap();
		let signature = pair.sign(b"message").unwrap();

		assert_eq!(
			triplet.public_key().verify(b"message", &signature).unwrap_err(),
			HybridError::FailedToDeserializeSignature
		);
		assert!(
			TripletPublic::from_bytes(&pair.public_key().to_bytes()).is_err(),
			"a Pair public key must not parse as a Triplet one"
		);
	}

	#[test]
	fn one_seed_gives_unrelated_signing_keys_per_scheme() {
		let seed = bytes_os_rng::<MASTER_SEED_LEN>();
		let pair = PairKey::from_master_seed(&seed).unwrap().public_key();
		let triplet = TripletKey::from_master_seed(&seed).unwrap().public_key();

		assert_ne!(
			pair.component_public_keys()[3],
			triplet.component_public_keys()[3],
			"the ML-DSA-87 member must differ between schemes"
		);
		assert_eq!(
			pair.encryption_public_key_bytes(),
			triplet.encryption_public_key_bytes(),
			"the sealing key depends on the seed alone"
		);
	}

	#[test]
	fn public_key_component_bytes_match_combined_encoding() {
		let public_key = TripletKey::generate().unwrap().public_key();
		assert_eq!(
			public_key.component_public_keys().concat(),
			public_key.to_bytes()
		);
		assert_eq!(public_key.to_bytes().len(), public_key_len::<Triplet>());
	}

	#[test]
	fn encrypt_decrypt_round_trip_and_wrong_receiver() {
		let alice = PairKey::generate().unwrap();
		let plaintext = b"rust test message";

		let envelope = alice.public_key().encrypt(plaintext).unwrap();
		assert_eq!(envelope.len(), ENCRYPTION_OVERHEAD_LEN + plaintext.len());
		assert_eq!(&alice.decrypt(&envelope).unwrap()[..], plaintext);

		let bob = PairKey::generate().unwrap();
		assert_eq!(
			bob.decrypt(&envelope).unwrap_err(),
			HybridError::SealedBodyRefused
		);
	}

	#[test]
	fn tampered_envelope_is_refused() {
		let alice = TripletKey::generate().unwrap();
		let mut envelope = alice.public_key().encrypt(b"message").unwrap();
		let last = envelope.len() - 1;
		envelope[last] ^= 1;

		assert_eq!(
			alice.decrypt(&envelope).unwrap_err(),
			HybridError::SealedBodyRefused
		);
		assert_eq!(
			alice.decrypt(&envelope[..10]).unwrap_err(),
			HybridError::FailedToDeserializeEnvelope
		);
	}

	#[test]
	fn public_key_bytes_roundtrip() {
		let alice = TripletKey::generate().unwrap();
		let public =
			TripletPublic::from_bytes(&alice.public_key().to_bytes()).unwrap();
		assert_eq!(public, alice.public_key());

		let envelope = public.encrypt(b"rust test message").unwrap();
		assert_eq!(
			&alice.decrypt(&envelope).unwrap()[..],
			b"rust test message"
		);
		let signature = alice.sign(b"authenticate").unwrap();
		assert!(public.verify(b"authenticate", &signature).is_ok());
	}

	#[test]
	fn public_key_length_is_checked() {
		let bytes = PairKey::generate().unwrap().public_key().to_bytes();

		assert_eq!(
			PairPublic::from_bytes(&bytes[1..]).unwrap_err(),
			HybridError::EncodedPublicKeyTooShort
		);
		let mut too_long = bytes.clone();
		too_long.push(0);
		assert_eq!(
			PairPublic::from_bytes(&too_long).unwrap_err(),
			HybridError::EncodedPublicKeyTooLong
		);
	}

	#[test]
	fn public_key_to_file_roundtrip() {
		let path =
			PathWrapper::from("/tmp/hybrid_public_key_to_file_roundtrip.pub");
		let alice = TripletKey::generate().unwrap();
		alice.public_key().to_hex_file(&*path).unwrap();

		assert_eq!(
			TripletPublic::from_hex_file(&*path).unwrap(),
			alice.public_key()
		);
	}

	#[test]
	fn master_seed_derives_the_same_pair() {
		let alice = PairKey::generate().unwrap();
		let again = PairKey::from_master_seed(alice.to_master_seed()).unwrap();
		assert_eq!(again.public_key(), alice.public_key());
	}

	#[test]
	fn attestation_binding_commits_to_the_key_and_scheme() {
		let seed = bytes_os_rng::<MASTER_SEED_LEN>();
		let pair = PairKey::from_master_seed(&seed).unwrap().public_key();
		let triplet = TripletKey::from_master_seed(&seed).unwrap().public_key();
		let other = PairKey::generate().unwrap().public_key();

		assert_eq!(pair.attestation_binding(), pair.attestation_binding());
		assert_ne!(pair.attestation_binding(), other.attestation_binding());
		assert_ne!(pair.attestation_binding(), triplet.attestation_binding());
	}

	#[test]
	fn master_seed_to_file_is_owner_only() {
		use std::os::unix::fs::PermissionsExt as _;

		let path = PathWrapper::from(
			std::env::temp_dir().join("qos_hybrid_seed_mode.secret"),
		);
		std::fs::write(&*path, b"stale").unwrap();
		std::fs::set_permissions(
			&*path,
			std::fs::Permissions::from_mode(0o644),
		)
		.unwrap();

		let pair = PairKey::generate().unwrap();
		pair.to_hex_file(&*path).unwrap();

		let mode =
			std::fs::metadata(&*path).unwrap().permissions().mode() & 0o777;
		assert_eq!(mode, 0o600);

		let pair2 = PairKey::from_hex_file(&*path).unwrap();
		assert_eq!(pair.to_master_seed(), pair2.to_master_seed());
	}

	#[test]
	fn from_hex_file_returns_opaque_error_for_invalid_master_seed() {
		let path = PathWrapper::from(
			"/tmp/qos_hybrid_from_hex_file_invalid_master_seed.secret",
		);
		std::fs::write(&*path, b"not a valid seed").unwrap();

		assert!(matches!(
			PairKey::from_hex_file(&*path),
			Err(HybridError::InvalidMasterSeed)
		));
	}

	#[test]
	fn aes_gcm_256_round_trip_and_key_separation() {
		let plaintext = b"rust test message";
		let key = PairKey::generate().unwrap();
		let other_key = PairKey::generate().unwrap();

		let envelope = key.aes_gcm_256_encrypt(plaintext).unwrap();
		assert_eq!(&key.aes_gcm_256_decrypt(&envelope).unwrap()[..], plaintext);
		assert_eq!(
			other_key.aes_gcm_256_decrypt(&envelope).unwrap_err(),
			HybridError::AesGcm256DecryptError
		);
	}
}
