use std::{
	collections::BTreeMap,
	fs::{self, File},
	io::{self, BufRead, Write},
	mem,
	net::IpAddr,
	path::{Path, PathBuf},
};

use aws_nitro_enclaves_nsm_api::api::AttestationDoc;
use borsh::BorshDeserialize;
use qos_core::protocol::{
	QosHash,
	msg::{JsonBytes, ProtocolMsg, ProtocolMsgEncoding},
	services::{
		app_key::{EncryptedAppKey, app_key_mint_order_message},
		boot::{
			Approval, BridgeConfig, DnsConfig, KeyDigests,
			Manifest as ManifestV1, ManifestBuilder, ManifestBuilderError,
			ManifestEnvelope as ManifestEnvelopeV1, ManifestEnvelopeV0,
			ManifestEnvelopeV2, ManifestSet, ManifestSetV2, ManifestVersion,
			MemberPubKey, Namespace, NitroConfig, PatchSet, QuorumMember,
			RestartPolicy, ShareGroup, ShareHolderNode, ShareNode, ShareSet,
			ShareSetV2, VersionedManifest, VersionedManifestEnvelope,
		},
		envelope::{QuorumKeyEnvelope, encode_shard, seal_quorum_key},
		genesis::{GenesisOutput, GenesisSet},
		key::EncryptedQuorumKey,
		reshare::{ReshareOutput, reshare_digest},
	},
};
use qos_crypto::{sha_256, sha_384, sha_512};
use qos_hybrid::{HybridError, PairKey, PairPublic, TripletKey, TripletPublic};
use qos_nsm::{
	nitro::{
		AWS_ROOT_CERT_PEM, ManifestAttestationInput, attestation_doc_from_der,
		cert_from_pem, unsafe_attestation_doc_from_der,
		verify_attestation_doc_against_manifest_setup,
		verify_attestation_doc_against_user_input,
	},
	types::NsmResponse,
};
use zeroize::Zeroizing;

use super::DisplayType;
use crate::request;

const PUB_EXT: &str = "pub";
const GENESIS_ATTESTATION_DOC_FILE: &str = "genesis_attestation_doc";
const GENESIS_OUTPUT_FILE: &str = "genesis_output";
const QUORUM_KEY_ENVELOPE_FILE: &str = "quorum_key.envelope";
const RESHARE_OUTPUT_FILE: &str = "reshare_output";
const RESHARE_ATTESTATION_DOC_FILE: &str = "reshare_attestation_doc";
const MANIFEST_ENVELOPE: &str = "manifest_envelope";
const APPROVAL_EXT: &str = "approval";
const QUORUM_THRESHOLD_FILE: &str = "quorum_threshold";
const DR_WRAPPED_QUORUM_KEY: &str = "dr_wrapped_quorum_key";
const PCRS_PATH: &str = "aws-x86_64.pcrs";
const GENESIS_DR_ARTIFACTS: &str = "genesis_dr_artifacts";

const DANGEROUS_DEV_BOOT_MEMBER: &str = "DANGEROUS_DEV_BOOT_MEMBER";
const DANGEROUS_DEV_BOOT_NAMESPACE: &str =
	"DANGEROUS_DEV_BOOT_MEMBER_NAMESPACE";

/// Client errors.
#[derive(Debug)]
pub enum Error {
	/// Error deriving a member key from a `YubiKey` OTP challenge-response.
	Otp(crate::otp::OtpError),
	/// `--yubikey` was given without `--yubikey-salt-path`.
	YubiKeyNeedsSaltPath,
	/// Neither `--yubikey` nor `--secret-path` was given.
	NeedYubiKeyOrSecretPath,
	/// Both `--yubikey` and `--secret-path` were given.
	YubiKeyAndSecretPath,
	/// The `YubiKey` member passphrase could not be read.
	FailedToReadPassphrase(String),
	/// The two passphrase entries for a new member key differ.
	PassphraseMismatch,
	/// Error from qos hybrid keys.
	Hybrid(qos_hybrid::HybridError),
	/// Failed to read share
	ReadShare(String),
	/// Error while try to read the quorum public key.
	FailedToReadQuorumPublicKey(qos_hybrid::HybridError),
	/// Error trying to the read a file that is supposed to have a manifest.
	FailedToReadManifestFile(std::io::Error),
	/// Error deserializing manifest.
	FileDidNotHaveValidManifest,
	/// Error trying to read a file that is supposed to have a manifest
	/// envelope.
	FailedToReadManifestEnvelopeFile(std::io::Error),
	/// Error deserializing manifest envelope.
	FileDidNotHaveValidManifestEnvelope,
	/// The ephemeral key is not the one whose attestation binding is in the
	/// attestation document.
	EphemeralKeyNotAttested,
	/// Error trying to read a file that is supposed to contain attestation
	/// doc.
	FailedToReadAttestationDoc(std::io::Error),
	/// Error trying to the read a file that is supposed to contain attestation
	/// approval.
	FailedToReadAttestationApproval(std::io::Error),
	/// Error deserializing manifest envelope.
	FileDidNotHaveValidAttestationApproval,
	/// Failed to read file that was supposed to contain Ephemeral Key wrapped
	/// share.
	FailedToReadEphWrappedShare(std::io::Error),
	FailedToRead {
		path: String,
		error: String,
	},
	/// Failed to write file.
	FailedToWrite {
		path: String,
		error: String,
	},
	/// Failed to decode some hex
	CouldNotDecodeHex(qos_hex::HexError),
	/// Failed to deserialize something from borsh or json
	Deserialize(String),
	FailedToReadDrKey(qos_hybrid::HybridError),
	QosAttest(String),
	/// Pivot file
	FailedToReadPivot(std::io::Error),
	/// Unexpected response from a request to the enclave - likely an error.
	UnexpectedProtocolMsgResponse(String),
	/// Could not read the file that should contain the encrypted quorum key.
	FailedToReadEncryptedQuorumKey,
	/// The contents of the file are not a valid encrypted quorum key struct.
	InvalidEncryptedQuorumKey,
	/// Signature could not be verified.
	InvalidSignature,
	/// Decryption did not result in the expected palintext.
	BadDecryption,
	/// The seed was read two different ways and the results did not match -
	/// most likely a bug with the code.
	#[allow(clippy::enum_variant_names)]
	ErrorReadingSeed,
	/// Given quorum key seed does not match the hash of the expected quorum
	/// key seed.
	SecretDoesNotMatch,
	/// The genesis output does not match the boot genesis request it is
	/// supposed to be based on.
	GenesisOutputDoesNotMatchRequest,
	/// v2 manifests cannot be represented in borsh.
	ManifestV2NotConvertibleToBorsh,
	/// v2 manifests do not support patch sets.
	ManifestV2DoesNotSupportPatchSet,
	/// v1/v0 manifests require patch sets.
	ManifestV1RequiresPatchSet,
	/// v1/v0 manifests do not support DNS resolver configuration.
	ManifestV1DoesNotSupportDnsConfig,
	/// v1/v0 manifests cannot name an app key minter.
	ManifestV1DoesNotSupportAppKeyMinter,
	/// v1/v0 manifests cannot boot without a quorum key.
	ManifestV1DoesNotSupportNoQuorumKey,
	/// A manifest that boots without a quorum key was given a quorum key or a
	/// share set.
	NoQuorumKeyTakesNoQuorumKeyOrShareSet,
	/// A manifest with a quorum key needs both its quorum key and its share
	/// set.
	MissingQuorumKeyOrShareSet,
	/// The quorum key envelope beside the quorum key could not be read or decoded.
	FailedToReadQuorumKeyEnvelope(String),
	/// The quorum key envelope was dealt over another holder tree than the share
	/// set directory's.
	QuorumKeyEnvelopeNotForShareSet,
	/// A v1/v0 manifest's share set is flat: it cannot hold groups.
	ManifestV1DoesNotSupportShareGroups,
	/// The share set is not a valid holder tree, or a key in it is not a hybrid
	/// key.
	InvalidShareSet(qos_core::protocol::ProtocolError),
	/// The reshare output seals another quorum key than the one expected.
	ReshareOutputNotForQuorumKey,
	/// The reshare output deals over another holder tree than the one approved.
	ReshareOutputNotForShareSet,
	/// The reshare output holds no shard for this member's key and alias.
	NotAReshareHolder,
	/// The member's decrypted shard is not the one the reshare output names.
	ReshareShardDoesNotMatch,
	/// The manifest names no app key minter, so it has no app key to mint.
	ManifestNamesNoAppKeyMinter,
	/// The master seed is not the manifest's app key minter.
	NotTheAppKeyMinter,
	/// Failed to construct a manifest from the supplied configuration.
	ManifestBuilder(ManifestBuilderError),
	/// The manifest schema is not supported by this client operation.
	UnsupportedManifestVersion,
	/// The PCR3 derived from the local PCR3 preimage file does not match the
	/// PCR3 committed to in the manifest.
	Pcr3PreimageDoesNotMatchManifest {
		/// Hex encoded PCR3 committed to in the manifest.
		manifest_pcr3: String,
		/// Hex encoded PCR3 derived from the local preimage file.
		file_pcr3: String,
	},
}

impl From<serde_json::Error> for Error {
	fn from(err: serde_json::Error) -> Self {
		Self::Deserialize(err.to_string())
	}
}

impl From<borsh::io::Error> for Error {
	fn from(err: borsh::io::Error) -> Self {
		Self::Deserialize(err.to_string())
	}
}

impl From<ManifestBuilderError> for Error {
	fn from(err: ManifestBuilderError) -> Self {
		Self::ManifestBuilder(err)
	}
}

impl From<qos_core::protocol::ProtocolError> for Error {
	fn from(err: qos_core::protocol::ProtocolError) -> Self {
		Self::InvalidShareSet(err)
	}
}

impl From<crate::otp::OtpError> for Error {
	fn from(err: crate::otp::OtpError) -> Self {
		Error::Otp(err)
	}
}

impl From<HybridError> for Error {
	fn from(err: HybridError) -> Self {
		Error::Hybrid(err)
	}
}

impl From<qos_hex::HexError> for Error {
	fn from(err: qos_hex::HexError) -> Error {
		Error::CouldNotDecodeHex(err)
	}
}

impl From<qos_nsm::nitro::AttestError> for Error {
	fn from(err: qos_nsm::nitro::AttestError) -> Error {
		let msg = format!("{err:?}");
		Error::QosAttest(msg)
	}
}

/// What derives a `YubiKey` member key besides the device: the salt file, the
/// command that asks the device, and where the passphrase comes from.
#[derive(Default)]
pub struct YubiKeyInputs {
	/// Path to the member's hex salt file.
	pub salt_path: Option<String>,
	/// Challenge command; defaults to
	/// [`crate::otp::DEFAULT_CHALLENGE_COMMAND`].
	pub challenge_command: Option<String>,
	/// File holding the passphrase; without one, the passphrase is prompted
	/// for on the terminal.
	pub passphrase_path: Option<String>,
}

/// Read the `YubiKey` member passphrase from `path`, without its trailing
/// newline, or prompt for it on the terminal without echo. `confirm` prompts
/// twice and refuses two different entries, for a new member key.
fn read_passphrase(
	path: Option<&str>,
	confirm: bool,
) -> Result<zeroize::Zeroizing<String>, Error> {
	if let Some(path) = path {
		crate::ram_volume::admit_file(Path::new(path))
			.map_err(Error::FailedToReadPassphrase)?;
		let text =
			zeroize::Zeroizing::new(fs::read_to_string(path).map_err(|e| {
				Error::FailedToReadPassphrase(format!("{path}: {e}"))
			})?);
		return Ok(zeroize::Zeroizing::new(
			text.trim_end_matches(['\r', '\n']).to_owned(),
		));
	}

	let prompt = |message: &str| {
		rpassword::prompt_password(message)
			.map(zeroize::Zeroizing::new)
			.map_err(|e| Error::FailedToReadPassphrase(e.to_string()))
	};
	let passphrase = prompt("YubiKey member passphrase: ")?;
	if confirm && *prompt("Repeat the passphrase: ")? != *passphrase {
		return Err(Error::PassphraseMismatch);
	}
	Ok(passphrase)
}

/// A member key: from a master seed file, or derived from a `YubiKey` OTP
/// challenge-response slot (see [`crate::otp`]).
pub enum PairOrYubi {
	/// Hybrid pair derived from a `YubiKey` OTP slot and a salt file.
	Yubi(TripletKey),
	/// Hybrid pair from a master seed file.
	Pair(TripletKey),
}

impl PairOrYubi {
	/// Create the member key from the given inputs.
	///
	/// # Errors
	///
	/// Returns [`Error`] if the salt or secret file is invalid, or the
	/// challenge-response command is refused or fails.
	///
	/// # Panics
	///
	/// Panics unless exactly one of `yubikey_flag` and `secret_path` is given,
	/// or if `yubikey_flag` is given without `yubikey_salt_path`.
	pub fn from_inputs(
		yubikey_flag: bool,
		secret_path: Option<String>,
		yubikey: YubiKeyInputs,
	) -> Result<Self, Error> {
		let result = match (yubikey_flag, secret_path) {
			(true, None) => {
				let salt = crate::otp::read_salt(
					yubikey.salt_path.ok_or(Error::YubiKeyNeedsSaltPath)?,
				)?;
				let command = yubikey.challenge_command.unwrap_or_else(|| {
					crate::otp::DEFAULT_CHALLENGE_COMMAND.to_string()
				});
				let passphrase =
					read_passphrase(yubikey.passphrase_path.as_deref(), false)?;
				PairOrYubi::Yubi(crate::otp::derive_member_pair(
					&command,
					&salt,
					passphrase.as_bytes(),
				)?)
			}
			(false, Some(path)) => {
				let pair = TripletKey::from_hex_file(path)?;
				PairOrYubi::Pair(pair)
			}
			(false, None) => return Err(Error::NeedYubiKeyOrSecretPath),
			(true, Some(_)) => return Err(Error::YubiKeyAndSecretPath),
		};

		Ok(result)
	}

	fn pair(&self) -> &TripletKey {
		match self {
			Self::Yubi(pair) | Self::Pair(pair) => pair,
		}
	}

	/// Sign the payload.
	///
	/// # Errors
	///
	/// Returns [`Error`] if signing fails.
	pub fn sign(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
		self.pair().sign(data).map_err(Into::into)
	}

	/// Decrypt the payload.
	///
	/// # Errors
	///
	/// Returns [`Error`] if decryption fails.
	pub fn decrypt(
		&mut self,
		payload: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		self.pair().decrypt(payload).map_err(Into::into)
	}

	/// Get the public key in bytes.
	///
	/// # Errors
	///
	/// Infallible: both variants hold the pair in memory. The `Result` keeps
	/// the call sites uniform with [`Self::sign`] and [`Self::decrypt`].
	pub fn public_key_bytes(&mut self) -> Result<Vec<u8>, Error> {
		Ok(self.pair().public_key().to_bytes())
	}
}

/// Generate a Setup Key for use in the Genesis ceremony.
#[allow(clippy::missing_panics_doc)]
pub fn generate_file_key<P: AsRef<Path>>(
	master_secret_path: P,
	pub_key_path: P,
) {
	let share_key_pair =
		TripletKey::generate().expect("unable to generate hybrid keypair");

	// Write the personal key secret
	write_key_file_with_msg(
		master_secret_path.as_ref(),
		&share_key_pair.to_master_seed_hex(),
		"Master Seed",
	);

	// Write the setup key public key
	write_with_msg(
		pub_key_path.as_ref(),
		&share_key_pair.public_key().to_hex_bytes(),
		"File Key Public",
	);
}

/// Mint a `YubiKey` member key: write a fresh salt to `salt_path`, derive the
/// hybrid pair from the device's OTP challenge-response and the member's
/// passphrase, and write its public key to `pub_path`. The device must answer
/// the challenge and answer it the same way twice, or nothing is written.
pub(crate) fn provision_yubikey<P: AsRef<Path>>(
	pub_path: P,
	salt_path: P,
	challenge_command: &str,
	passphrase_path: Option<&str>,
) -> Result<(), Error> {
	let passphrase = read_passphrase(passphrase_path, true)?;
	let salt = crate::otp::fresh_salt();
	let pair = crate::otp::derive_member_pair_probed(
		challenge_command,
		&salt,
		passphrase.as_bytes(),
	)?;

	crate::otp::write_new_salt(salt_path.as_ref(), &salt)?;
	write_with_msg(
		pub_path.as_ref(),
		&pair.public_key().to_hex_bytes(),
		"YubiKey hybrid member public key",
	);
	println!(
		"Back up {} next to the public key: without it this YubiKey cannot \
		 derive the member key again. The passphrase is part of the key too: \
		 forget it and the key is gone. Never reprogram OTP slot 2.",
		salt_path.as_ref().display()
	);

	Ok(())
}

pub(crate) struct BootGenesisArgs<'a, P: AsRef<Path>> {
	pub uri: &'a str,
	pub namespace_dir: P,
	pub share_set_dir: P,
	pub qos_release_dir_path: P,
	pub pcr3_preimage_path: P,
	pub unsafe_skip_attestation: bool,
	pub dr_key_path: Option<P>,
}

/// Checks a genesis output deals one shard per member of the whole tree, in its
/// order, and an envelope dealt over that tree.
fn check_genesis_output(
	genesis_set: &GenesisSet,
	genesis_output: &GenesisOutput,
) -> Result<(), Error> {
	let leaves = genesis_set.leaves();
	assert!(
		leaves.len() == genesis_output.member_outputs.len()
			&& leaves
				.iter()
				.zip(&genesis_output.member_outputs)
				.all(|(member, member_out)| **member
					== member_out.share_set_member),
		"Output of genesis ceremony does not have same members as Genesis Set"
	);
	let envelope = QuorumKeyEnvelope::decode(&genesis_output.envelope)
		.map_err(|e| Error::FailedToReadQuorumKeyEnvelope(format!("{e}")))?;
	if genesis_set.holder_set()?.tree()?.digest().0 != envelope.tree_digest {
		return Err(Error::QuorumKeyEnvelopeNotForShareSet);
	}
	Ok(())
}

pub(crate) fn boot_genesis<P: AsRef<Path>>(
	BootGenesisArgs {
		uri,
		namespace_dir,
		share_set_dir,
		qos_release_dir_path,
		pcr3_preimage_path,
		unsafe_skip_attestation,
		dr_key_path,
	}: BootGenesisArgs<P>,
) -> Result<(), Error> {
	let genesis_set = get_genesis_set(&share_set_dir);
	let dr_key = if let Some(p) = dr_key_path {
		let public = TripletPublic::from_hex_file(p)
			.map_err(Error::FailedToReadDrKey)?;
		Some(public.to_bytes())
	} else {
		None
	};

	let req = ProtocolMsg::BootGenesisRequest {
		set: genesis_set.clone(),
		dr_key: dr_key.clone(),
	};
	// Genesis is only supported on the canonical JSON wire encoding; there is
	// intentionally no legacy Borsh fallback here.
	let (cose_sign1, genesis_output) =
		match request::post_json(uri, &req).unwrap() {
			ProtocolMsg::BootGenesisResponse {
				nsm_response: NsmResponse::Attestation { document },
				genesis_output,
			} => (document, genesis_output),
			r => panic!("Unexpected response: {r:?}"),
		};
	if genesis_output.set != genesis_set || genesis_output.dr_key != dr_key {
		return Err(Error::GenesisOutputDoesNotMatchRequest);
	}
	let quorum_key =
		TripletPublic::from_bytes(&genesis_output.quorum_key).unwrap();
	let attestation_doc =
		extract_attestation_doc(&cose_sign1, unsafe_skip_attestation, None);

	let qos_pcrs = extract_qos_pcrs(qos_release_dir_path);

	check_genesis_output(&genesis_set, &genesis_output)?;

	// Check the attestation document
	if unsafe_skip_attestation {
		println!("**WARNING:** Skipping attestation document verification.");
	} else {
		let user_data = &genesis_output.qos_hash();
		verify_attestation_doc_against_user_input(
			&attestation_doc,
			user_data,
			&qos_pcrs.pcr0,
			&qos_pcrs.pcr1,
			&qos_pcrs.pcr2,
			&extract_pcr3(pcr3_preimage_path),
		)?;
	}

	let dr_artifacts = [
		("quorum_key_hash", &genesis_output.quorum_key_hash[..]),
		("test_message_ciphertext", &genesis_output.test_message_ciphertext),
		("test_message_signature", &genesis_output.test_message_signature),
		("test_message", &genesis_output.test_message),
	]
	.map(|(k, v)| format!("{k} {}", qos_hex::encode(v)))
	.join("\n");

	// Write the dr artifacts.
	let dr_artifacts_path = namespace_dir.as_ref().join(GENESIS_DR_ARTIFACTS);
	write_with_msg(
		&dr_artifacts_path,
		dr_artifacts.as_bytes(),
		"Genesis DR Artifacts",
	);

	// Write the attestation doc
	let attestation_doc_path =
		namespace_dir.as_ref().join(GENESIS_ATTESTATION_DOC_FILE);
	write_with_msg(
		&attestation_doc_path,
		&cose_sign1,
		"COSE Sign1 Attestation Doc",
	);

	// Write the genesis output
	let genesis_output_path = namespace_dir.as_ref().join(GENESIS_OUTPUT_FILE);
	write_with_msg(
		&genesis_output_path,
		&borsh::to_vec(&*genesis_output).unwrap(),
		"`GenesisOutput`",
	);

	// Write the quorum public key
	let quorum_key_path = namespace_dir.as_ref().join("quorum_key.pub");
	write_with_msg(
		&quorum_key_path,
		&quorum_key.to_hex_bytes(),
		"quorum_key.pub",
	);

	// Write the quorum key envelope beside it, where generate-manifest and
	// approve-manifest read it
	write_with_msg(
		&namespace_dir.as_ref().join(QUORUM_KEY_ENVELOPE_FILE),
		&genesis_output.envelope,
		QUORUM_KEY_ENVELOPE_FILE,
	);

	if let Some(dr_wrapped_quorum_key) =
		genesis_output.dr_key_wrapped_quorum_key
	{
		let dr_wrapped_quorum_key_path =
			namespace_dir.as_ref().join(DR_WRAPPED_QUORUM_KEY);
		write_with_msg(
			&dr_wrapped_quorum_key_path,
			&dr_wrapped_quorum_key,
			"DR Wrapped Quorum Key",
		);
	}

	Ok(())
}

pub(crate) fn verify_genesis<P: AsRef<Path>>(
	namespace_dir: P,
	master_seed_path: P,
) -> Result<(), Error> {
	let genesis_output_path = namespace_dir.as_ref().join(GENESIS_OUTPUT_FILE);
	let genesis_output = GenesisOutput::try_from_slice(
		&fs::read(&genesis_output_path).unwrap_or_else(|e| {
			panic!("verify_genesis: Could not read genesis output from {}: {e}", genesis_output_path.display())
		}),
	)
	.expect(
		"verify_genesis: Could not deserialize genesis output - check that qos_client and qos_core version line up",
	);

	let master_seed_path = master_seed_path.as_ref();
	let master_seed_hex = Zeroizing::new(
		fs::read_to_string(master_seed_path).unwrap_or_else(|e| {
			panic!(
				"verify_genesis: Could not read master seed from {}: {e}",
				master_seed_path.display()
			)
		}),
	);
	let pair =
		TripletKey::from_hex_file(master_seed_path).unwrap_or_else(|e| {
			panic!(
				"verify_genesis: Could not parse master seed from {}: {e:?}",
				master_seed_path.display()
			)
		});

	// sanity check our logic to read in master seed
	if pair.to_master_seed_hex().as_slice() != master_seed_hex.as_bytes() {
		return Err(Error::ErrorReadingSeed);
	}

	// check quorum_key_hash
	if sha_512(master_seed_hex.as_bytes()) != genesis_output.quorum_key_hash {
		return Err(Error::SecretDoesNotMatch);
	}
	println!("Quorum key hash is correct");

	// check test_message_signature
	if let Err(_e) = pair.public_key().verify(
		&genesis_output.test_message,
		&genesis_output.test_message_signature,
	) {
		return Err(Error::InvalidSignature);
	}
	println!("Quorum key signature over test message successfully verifies");

	// check test_message_ciphertext
	let plaintext = pair.decrypt(&genesis_output.test_message_ciphertext)?;
	if plaintext[..] != genesis_output.test_message {
		return Err(Error::BadDecryption);
	}
	println!("Successfully decrypted test message ciphertext");

	println!("verify-genesis successful");

	Ok(())
}

pub(crate) struct AfterGenesisArgs<P: AsRef<Path>> {
	pub pair: PairOrYubi,
	pub share_path: P,
	pub alias: String,
	pub namespace_dir: P,
	pub qos_release_dir_path: P,
	pub pcr3_preimage_path: P,
	pub unsafe_skip_attestation: bool,
	pub validation_time_override: Option<u64>,
}

pub(crate) fn after_genesis<P: AsRef<Path>>(
	AfterGenesisArgs {
		mut pair,
		share_path,
		alias,
		namespace_dir,
		qos_release_dir_path,
		pcr3_preimage_path,
		unsafe_skip_attestation,
		validation_time_override,
	}: AfterGenesisArgs<P>,
) -> Result<(), Error> {
	let attestation_doc_path =
		namespace_dir.as_ref().join(GENESIS_ATTESTATION_DOC_FILE);
	let genesis_set_path = namespace_dir.as_ref().join(GENESIS_OUTPUT_FILE);

	// Get the PCRs for QOS so we can verify
	let qos_pcrs = extract_qos_pcrs(&qos_release_dir_path);

	// Read in the attestation doc from the genesis directory
	let cose_sign1 = fs::read(&attestation_doc_path).unwrap_or_else(|e| {
		panic!(
			"after_genesis: Could not read attestation doc from {}: {e}",
			attestation_doc_path.display()
		)
	});
	let attestation_doc = extract_attestation_doc(
		&cose_sign1,
		unsafe_skip_attestation,
		validation_time_override,
	);

	// Read in the genesis output from the genesis directory
	let genesis_output = GenesisOutput::try_from_slice(
		&fs::read(&genesis_set_path).unwrap_or_else(|e| {
			panic!(
				"after_genesis: Could not read genesis output from {}: {e}",
				genesis_set_path.display()
			)
		}),
	)
	.expect("after_genesis: Could not deserialize the genesis output");

	// Check the attestation document
	if unsafe_skip_attestation {
		println!("**WARNING:** Skipping attestation document verification.");
	} else {
		let user_data = &genesis_output.qos_hash();
		verify_attestation_doc_against_user_input(
			&attestation_doc,
			user_data,
			&qos_pcrs.pcr0,
			&qos_pcrs.pcr1,
			&qos_pcrs.pcr2,
			&extract_pcr3(pcr3_preimage_path),
		)?;
	}

	// Get the members specific output based on alias & setup key
	let share_key_public = pair.public_key_bytes()?;
	let member_output = genesis_output
		.member_outputs
		.iter()
		.find(|m| {
			m.share_set_member.pub_key == share_key_public
				&& m.share_set_member.alias == alias
		})
		.expect("Could not find a member output associated with the setup key");

	// Make sure we can decrypt the shard with the Personal Key, and that it
	// belongs to the envelope this genesis dealt
	let plaintext_shard = pair.decrypt(&member_output.encrypted_shard)?;
	assert_eq!(
		sha_512(&plaintext_shard),
		member_output.shard_hash,
		"Expected shard hash do not match the actual shard hash"
	);
	let envelope = QuorumKeyEnvelope::decode(&genesis_output.envelope)
		.expect("after_genesis: the genesis output's envelope does not decode");
	assert_eq!(
		&plaintext_shard[..envelope.deal_id.0.len()],
		&envelope.deal_id.0[..],
		"The shard belongs to another deal than the genesis output's envelope"
	);
	drop(plaintext_shard);

	// Store the encrypted shard, and the holder's own copy of the envelope
	// beside it
	write_with_msg(
		share_path.as_ref(),
		&member_output.encrypted_shard,
		"Encrypted envelope key shard",
	);
	write_with_msg(
		&envelope_copy_path(share_path.as_ref()),
		&genesis_output.envelope,
		"Quorum key envelope",
	);

	Ok(())
}

/// Where a holder keeps its copy of the quorum key envelope: beside its shard,
/// as `<shard>.envelope`.
fn envelope_copy_path(share_path: &Path) -> PathBuf {
	let mut path = share_path.as_os_str().to_owned();
	path.push(".envelope");
	PathBuf::from(path)
}

pub(crate) struct GenerateManifestArgs<P: AsRef<Path>> {
	pub nonce: u32,
	pub namespace: String,
	pub restart_policy: RestartPolicy,
	pub pivot_hash_path: P,
	pub qos_release_dir_path: P,
	pub pcr3_preimage_path: P,
	pub share_set_dir: Option<P>,
	pub manifest_set_dir: P,
	pub patch_set_dir: Option<P>,
	pub quorum_key_path: Option<P>,
	pub manifest_path: P,
	pub pivot_args: Vec<String>,
	pub bridge_config: Vec<BridgeConfig>,
	pub dns_resolvers: Option<Vec<IpAddr>>,
	pub debug_mode: bool,
	pub app_key_minter_path: Option<P>,
	pub no_quorum_key: bool,
}

/// The quorum key envelope genesis writes beside `quorum_key.pub`, as
/// [`QUORUM_KEY_ENVELOPE_FILE`].
fn read_quorum_key_envelope(
	quorum_key_path: &Path,
) -> Result<QuorumKeyEnvelope, Error> {
	let path = quorum_key_path
		.parent()
		.unwrap_or_else(|| Path::new("."))
		.join(QUORUM_KEY_ENVELOPE_FILE);
	let bytes = fs::read(&path).map_err(|e| {
		Error::FailedToReadQuorumKeyEnvelope(format!("{}: {e}", path.display()))
	})?;
	QuorumKeyEnvelope::decode(&bytes).map_err(|e| {
		Error::FailedToReadQuorumKeyEnvelope(format!("{}: {e}", path.display()))
	})
}

/// The namespace quorum key and the holder tree a v2 manifest names: the key
/// from its file, the tree from the share set directory's keys, and the
/// envelope digest from the envelope beside the key, which must have been dealt
/// over that tree. A manifest that boots without a quorum key names none and an
/// empty set.
fn quorum_key_and_share_set<P: AsRef<Path>>(
	no_quorum_key: bool,
	quorum_key_path: Option<P>,
	share_set_dir: Option<P>,
) -> Result<(Vec<u8>, ShareSetV2), Error> {
	match (no_quorum_key, quorum_key_path, share_set_dir) {
		(true, None, None) => Ok((Vec::new(), ShareSetV2::default())),
		(true, _, _) => Err(Error::NoQuorumKeyTakesNoQuorumKeyOrShareSet),
		(false, Some(quorum_key_path), Some(share_set_dir)) => {
			let quorum_key = TripletPublic::from_hex_file(&quorum_key_path)
				.map_err(Error::FailedToReadQuorumPublicKey)?;
			let envelope = read_quorum_key_envelope(quorum_key_path.as_ref())?;
			let mut holders = get_genesis_set(share_set_dir).holder_set()?;
			if holders.tree()?.digest().0 != envelope.tree_digest {
				return Err(Error::QuorumKeyEnvelopeNotForShareSet);
			}
			holders.envelope_digest = Some(envelope.digest().to_vec());
			Ok((quorum_key.to_bytes(), holders))
		}
		(false, _, _) => Err(Error::MissingQuorumKeyOrShareSet),
	}
}

/// The quorum key and the flat share set a v1 manifest names.
fn quorum_key_and_flat_share_set<P: AsRef<Path>>(
	quorum_key_path: Option<P>,
	share_set_dir: Option<P>,
) -> Result<(Vec<u8>, ShareSet), Error> {
	let (Some(quorum_key_path), Some(share_set_dir)) =
		(quorum_key_path, share_set_dir)
	else {
		return Err(Error::MissingQuorumKeyOrShareSet);
	};
	let quorum_key = TripletPublic::from_hex_file(&quorum_key_path)
		.map_err(Error::FailedToReadQuorumPublicKey)?;
	let set = get_genesis_set(share_set_dir);
	if !set.groups.is_empty() {
		return Err(Error::ManifestV1DoesNotSupportShareGroups);
	}
	Ok((
		quorum_key.to_bytes(),
		ShareSet { threshold: set.threshold, members: set.members },
	))
}

/// The share set a manifest must name for an approver: a v2 manifest's holder
/// tree, or a v1 or v0 manifest's flat set.
pub(crate) enum ExpectedShareSet {
	Holders(ShareSetV2),
	Flat(ShareSet),
}

pub(crate) fn generate_manifest<P: AsRef<Path>>(
	args: GenerateManifestArgs<P>,
) -> Result<(), Error> {
	let GenerateManifestArgs {
		nonce,
		namespace,
		pivot_hash_path,
		restart_policy,
		qos_release_dir_path,
		pcr3_preimage_path,
		manifest_set_dir,
		share_set_dir,
		patch_set_dir,
		quorum_key_path,
		manifest_path,
		pivot_args,
		bridge_config,
		dns_resolvers,
		debug_mode,
		app_key_minter_path,
		no_quorum_key,
	} = args;

	if app_key_minter_path.is_some() {
		return Err(Error::ManifestV1DoesNotSupportAppKeyMinter);
	}
	if no_quorum_key {
		return Err(Error::ManifestV1DoesNotSupportNoQuorumKey);
	}
	if dns_resolvers.is_some() {
		return Err(Error::ManifestV1DoesNotSupportDnsConfig);
	}

	let nitro_config =
		extract_nitro_config(qos_release_dir_path, pcr3_preimage_path);
	let pivot_hash = extract_pivot_hash(pivot_hash_path);

	// Get manifest set keys & threshold
	let manifest_set = get_manifest_set(manifest_set_dir);
	let Some(patch_set_dir) = patch_set_dir else {
		return Err(Error::ManifestV1RequiresPatchSet);
	};
	let patch_set = get_patch_set(patch_set_dir);
	let (quorum_key, share_set) =
		quorum_key_and_flat_share_set(quorum_key_path, share_set_dir)?;

	let manifest = ManifestBuilder::new()
		.with_version(ManifestVersion::V1)
		.namespace(Namespace { name: namespace, nonce, quorum_key })
		.pivot_hash(pivot_hash.try_into().expect("pivot hash was not 256 bits"))
		.restart_policy(restart_policy)
		.pivot_args(pivot_args)
		.bridge_config(bridge_config)
		.debug_mode(debug_mode)
		.manifest_set(manifest_set)
		.share_set(share_set)
		.patch_set(patch_set)
		.enclave(nitro_config)
		.build()?;
	write_with_msg(
		manifest_path.as_ref(),
		&manifest.to_storage_vec().expect("failed to serialize manifest"),
		"Manifest",
	);

	Ok(())
}

pub(crate) fn generate_manifest_v2<P: AsRef<Path>>(
	args: GenerateManifestArgs<P>,
) -> Result<(), Error> {
	let GenerateManifestArgs {
		nonce,
		namespace,
		pivot_hash_path,
		restart_policy,
		qos_release_dir_path,
		pcr3_preimage_path,
		manifest_set_dir,
		share_set_dir,
		patch_set_dir,
		quorum_key_path,
		manifest_path,
		pivot_args,
		bridge_config,
		dns_resolvers,
		debug_mode,
		app_key_minter_path,
		no_quorum_key,
	} = args;

	if patch_set_dir.is_some() {
		return Err(Error::ManifestV2DoesNotSupportPatchSet);
	}

	let nitro_config =
		extract_nitro_config(qos_release_dir_path, pcr3_preimage_path);
	let pivot_hash = extract_pivot_hash(pivot_hash_path);
	let manifest_holders = get_manifest_holders(manifest_set_dir);
	let (quorum_key, share_set) = quorum_key_and_share_set(
		no_quorum_key,
		quorum_key_path,
		share_set_dir,
	)?;

	let manifest = ManifestBuilder::new()
		.with_version(ManifestVersion::V2)
		.namespace(Namespace { name: namespace, nonce, quorum_key })
		.pivot_hash(pivot_hash.try_into().expect("pivot hash was not 256 bits"))
		.restart_policy(restart_policy)
		.pivot_args(pivot_args)
		.bridge_config(bridge_config)
		.debug_mode(debug_mode)
		.manifest_holders(manifest_holders)
		.share_holders(share_set)
		.enclave(nitro_config);
	let manifest = match dns_resolvers {
		Some(resolvers) => manifest.dns(DnsConfig { resolvers }),
		None => manifest,
	};
	let manifest = match app_key_minter_path {
		Some(path) => manifest.app_key_minter(
			TripletPublic::from_hex_file(path.as_ref())?.to_bytes(),
		),
		None => manifest,
	};
	let manifest =
		if no_quorum_key { manifest.no_quorum_key() } else { manifest }
			.build()?;

	write_with_msg(
		manifest_path.as_ref(),
		&qos_json::to_vec(&manifest).expect("failed to serialize manifest"),
		"Manifest",
	);

	Ok(())
}

fn extract_nitro_config<P: AsRef<Path>>(
	qos_release_dir_path: P,
	pcr3_preimage_path: P,
) -> NitroConfig {
	let pcr3 = extract_pcr3(pcr3_preimage_path);
	let QosPcrs { pcr0, pcr1, pcr2 } = extract_qos_pcrs(&qos_release_dir_path);

	NitroConfig {
		pcr0,
		pcr1,
		pcr2,
		pcr3,
		qos_commit: String::new(),
		aws_root_certificate: cert_from_pem(AWS_ROOT_CERT_PEM).unwrap(),
	}
}

pub(crate) struct ApproveManifestArgs<P: AsRef<Path>> {
	pub pair: PairOrYubi,
	pub manifest_path: P,
	pub manifest_approvals_dir: P,
	pub qos_release_dir_path: P,
	pub pcr3_preimage_path: P,
	pub pivot_hash_path: P,
	pub quorum_key_path: Option<P>,
	pub manifest_set_dir: P,
	pub share_set_dir: Option<P>,
	pub patch_set_dir: Option<P>,
	pub app_key_minter_path: Option<P>,
	pub no_quorum_key: bool,
	pub alias: String,
	pub unsafe_auto_confirm: bool,
}

pub(crate) fn approve_manifest<P: AsRef<Path>>(
	args: ApproveManifestArgs<P>,
) -> Result<(), Error> {
	let ApproveManifestArgs {
		mut pair,
		manifest_path,
		manifest_approvals_dir,
		qos_release_dir_path,
		pcr3_preimage_path,
		pivot_hash_path,
		quorum_key_path,
		manifest_set_dir,
		share_set_dir,
		patch_set_dir,
		app_key_minter_path,
		no_quorum_key,
		alias,
		unsafe_auto_confirm,
	} = args;

	let manifest = read_manifest_compat(&manifest_path)?;
	// An approver vouches for the app key minter as for every other key: the
	// manifest must name exactly the one they hold, or none when they hold none.
	let expected_minter = app_key_minter_path
		.map(|path| {
			TripletPublic::from_hex_file(path).map(|key| key.to_bytes())
		})
		.transpose()?;
	let expected_minter =
		expected_minter.map(|key| KeyDigests::of(&key)).transpose()?;
	if manifest.app_key_minter() != expected_minter.as_ref() {
		eprintln!("App key minter does not match");
		eprintln!("Exiting early without approving manifest");
		std::process::exit(1);
	}
	// Booting without a quorum key is vouched for like the minter: only when
	// the approver asked for exactly that.
	if manifest.no_quorum_key() != no_quorum_key {
		eprintln!("Quorum key mode does not match");
		eprintln!("Exiting early without approving manifest");
		std::process::exit(1);
	}
	let (quorum_key, share_set) = if let VersionedManifest::V2(_) = &manifest {
		let (quorum_key, holders) = quorum_key_and_share_set(
			no_quorum_key,
			quorum_key_path,
			share_set_dir,
		)?;
		(quorum_key, ExpectedShareSet::Holders(holders))
	} else {
		let (quorum_key, flat) =
			quorum_key_and_flat_share_set(quorum_key_path, share_set_dir)?;
		(quorum_key, ExpectedShareSet::Flat(flat))
	};
	let patch_set = match (&manifest, patch_set_dir) {
		(VersionedManifest::V2(_), Some(_)) => {
			return Err(Error::ManifestV2DoesNotSupportPatchSet);
		}
		(VersionedManifest::V2(_), None) => None,
		(_, Some(patch_set_dir)) => Some(get_patch_set(patch_set_dir)),
		(_, None) => return Err(Error::ManifestV1RequiresPatchSet),
	};

	if !approve_manifest_programmatic_verifications(
		&manifest,
		&get_manifest_holders(manifest_set_dir),
		&share_set,
		patch_set.as_ref(),
		&extract_nitro_config(qos_release_dir_path, pcr3_preimage_path),
		&extract_pivot_hash(pivot_hash_path),
		&quorum_key,
	) {
		eprintln!("Exiting early without approving manifest");
		std::process::exit(1);
	}

	if !unsafe_auto_confirm {
		let stdin = io::stdin();
		let stdin_locked = stdin.lock();
		let mut prompter =
			Prompter { reader: stdin_locked, writer: io::stdout() };
		if !approve_manifest_human_verifications(&manifest, &mut prompter) {
			eprintln!("Exiting early without approving manifest");
			std::process::exit(1);
		}
		drop(prompter);
	}

	let approval = Approval {
		signature: pair.sign(&manifest.manifest_hash())?,
		member: QuorumMember {
			pub_key: pair.public_key_bytes()?,
			alias: alias.clone(),
		},
	};

	let approval_path = manifest_approvals_dir.as_ref().join(format!(
		"{}-{}-{}.{}",
		alias,
		manifest.namespace().name.replace('/', "-"),
		manifest.namespace().nonce,
		APPROVAL_EXT
	));
	write_with_msg(
		&approval_path,
		&serde_json::to_vec(&approval).expect("Failed to serialize approval"),
		"Manifest Approval",
	);

	drop(pair);

	Ok(())
}

fn approve_manifest_programmatic_verifications(
	manifest: &VersionedManifest,
	manifest_set: &ManifestSetV2,
	share_set: &ExpectedShareSet,
	patch_set: Option<&PatchSet>,
	nitro_config: &NitroConfig,
	pivot_hash: &[u8],
	quorum_key: &[u8],
) -> bool {
	// Verify manifest set composition
	if !names_manifest_set(manifest, manifest_set) {
		eprintln!("Manifest Set composition does not match");
		return false;
	}

	// Verify share set composition: a v2 manifest's holder tree and envelope
	// digest, or a v1 or v0 manifest's flat set
	let share_set_matches = match (manifest, share_set) {
		(
			VersionedManifest::V2(manifest),
			ExpectedShareSet::Holders(holders),
		) => manifest.share_set == *holders,
		(VersionedManifest::V1(manifest), ExpectedShareSet::Flat(flat)) => {
			manifest.share_set == *flat
		}
		(VersionedManifest::V0(manifest), ExpectedShareSet::Flat(flat)) => {
			manifest.share_set == *flat
		}
		_ => false,
	};
	if !share_set_matches {
		eprintln!("Share Set composition does not match");
		return false;
	}
	if let (false, ExpectedShareSet::Holders(holders)) =
		(manifest.no_quorum_key(), share_set)
		&& let Err(e) = holders.tree()
	{
		eprintln!("Share Set is not a valid holder tree: {e}");
		return false;
	}

	// Verify share set composition
	match manifest {
		VersionedManifest::V2(_) => {}
		VersionedManifest::V1(manifest) => {
			if Some(&manifest.patch_set) != patch_set {
				eprintln!("Patch Set composition does not match");
				return false;
			}
		}
		VersionedManifest::V0(manifest) => {
			if Some(&manifest.patch_set) != patch_set {
				eprintln!("Patch Set composition does not match");
				return false;
			}
		}
		_ => {
			eprintln!("Manifest version is not supported");
			return false;
		}
	}

	// Verify pcrs 0, 1, 2, 3.
	if manifest.enclave() != nitro_config {
		eprintln!("Nitro configuration does not match");
		return false;
	}

	// Verify the pivot could be built deterministically
	if manifest.pivot_hash().as_slice() != pivot_hash {
		eprintln!("Pivot hash does not match");
		return false;
	}

	// Verify the intended Quorum Key is being used
	if manifest.namespace().quorum_key != quorum_key {
		eprintln!("Quorum public key does not match");
		return false;
	}

	true
}

fn approve_manifest_human_verifications<R, W>(
	manifest: &VersionedManifest,
	prompter: &mut Prompter<R, W>,
) -> bool
where
	R: BufRead,
	W: Write,
{
	// Check the manifest schema version
	{
		let prompt = format!(
			"Is this the correct manifest schema version: {}? (y/n)",
			manifest.version_label()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check the namespace name
	{
		let prompt = format!(
			"Is this the correct namespace name: {}? (y/n)",
			manifest.namespace().name
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check the namespace nonce
	{
		let prompt = format!(
			"Is this the correct namespace nonce: {}? (y/n)",
			manifest.namespace().nonce
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check pivot restart policy
	{
		let prompt = format!(
			"Is this the correct pivot restart policy: {:?}? (y/n)",
			manifest.restart()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check pivot arguments
	{
		let prompt = format!(
			"Are these the correct pivot args:\n{:?}?\n(y/n)",
			manifest.args()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check pivot debug mode
	{
		let prompt = format!(
			"Is this the correct pivot debug mode: {}? (y/n)",
			manifest.debug_mode()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check pivot bridge configuration
	{
		let prompt = format!(
			"Is this the correct pivot bridge configuration:\n{:?}?\n(y/n)",
			manifest.bridge_config()
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check DNS resolvers for manifests that support DNS configuration
	if let VersionedManifest::V2(v2_manifest) = manifest {
		let prompt = match &v2_manifest.dns {
			None =>
				"Is this the correct DNS configuration: absent? (y/n)".to_string(),
			Some(dns) if dns.resolvers.is_empty() =>
				"Is this the correct DNS configuration: configured with no resolvers? (y/n)"
					.to_string(),
			Some(dns) => format!(
				"Are these the correct DNS resolvers:\n{:?}?\n(y/n)",
				dns.resolvers
			),
		};
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	true
}

pub(crate) fn generate_manifest_envelope<P: AsRef<Path>>(
	manifest_approvals_dir: P,
	manifest_path: P,
	maybe_manifest_envelope_path: Option<String>,
) -> Result<(), Error> {
	let manifest = read_manifest_compat(&manifest_path)?;
	let approvals = find_approvals(&manifest_approvals_dir, &manifest);

	// Create manifest envelope
	let manifest_envelope = match manifest {
		VersionedManifest::V2(manifest) => {
			VersionedManifestEnvelope::V2(ManifestEnvelopeV2 {
				manifest,
				manifest_set_approvals: approvals,
				share_set_approvals: vec![],
			})
		}
		VersionedManifest::V1(manifest) => {
			VersionedManifestEnvelope::V1(ManifestEnvelopeV1 {
				manifest,
				manifest_set_approvals: approvals,
				share_set_approvals: vec![],
			})
		}
		VersionedManifest::V0(manifest) => {
			VersionedManifestEnvelope::V0(ManifestEnvelopeV0 {
				manifest,
				manifest_set_approvals: approvals,
				share_set_approvals: vec![],
			})
		}
		_ => return Err(Error::UnsupportedManifestVersion),
	};

	if let Err(e) = manifest_envelope.check_approvals() {
		eprintln!("Error with approvals: {e:?}");
		std::process::exit(1);
	}

	let path = maybe_manifest_envelope_path.map_or_else(
		|| manifest_approvals_dir.as_ref().join(MANIFEST_ENVELOPE),
		PathBuf::from,
	);
	write_with_msg(
		&path,
		&manifest_envelope
			.to_storage_vec()
			.expect("Failed to serialize manifest envelope"),
		"Manifest Envelope",
	);

	Ok(())
}

/// Path of the full ephemeral public key saved beside an attestation document:
/// the document only carries the key's attestation binding.
pub(crate) fn ephemeral_public_key_path<P: AsRef<Path>>(
	attestation_doc_path: P,
) -> PathBuf {
	let mut path = attestation_doc_path.as_ref().as_os_str().to_owned();
	path.push(".ephemeral_public_key");
	PathBuf::from(path)
}

fn write_ephemeral_public_key<P: AsRef<Path>>(
	attestation_doc_path: P,
	ephemeral_public_key: &[u8],
) {
	write_with_msg(
		&ephemeral_public_key_path(attestation_doc_path),
		qos_hex::encode(ephemeral_public_key).as_bytes(),
		"Ephemeral Public Key",
	);
}

fn read_ephemeral_public_key<P: AsRef<Path>>(
	attestation_doc_path: P,
) -> Result<Vec<u8>, Error> {
	let path = ephemeral_public_key_path(attestation_doc_path);
	let hex = fs::read_to_string(&path).map_err(|e| Error::FailedToRead {
		path: path.display().to_string(),
		error: e.to_string(),
	})?;
	qos_hex::decode(hex.trim()).map_err(Error::CouldNotDecodeHex)
}

/// Parse `ephemeral_public_key` and check that the attestation document's
/// `public_key` field holds its attestation binding, so a share or quorum key
/// is only ever encrypted to the key the enclave attested.
fn attested_ephemeral_key(
	attestation_doc: &AttestationDoc,
	ephemeral_public_key: &[u8],
) -> Result<PairPublic, Error> {
	let ephemeral_key = PairPublic::from_bytes(ephemeral_public_key)?;
	match attestation_doc.public_key.as_ref() {
		Some(binding)
			if binding.as_slice()
				== ephemeral_key.attestation_binding().as_slice() =>
		{
			Ok(ephemeral_key)
		}
		_ => Err(Error::EphemeralKeyNotAttested),
	}
}

pub(crate) fn boot_key_fwd<P: AsRef<Path>>(
	uri: &str,
	manifest_envelope_path: P,
	pivot_path: P,
	attestation_doc_path: P,
) -> Result<(), Error> {
	let pivot =
		fs::read(pivot_path.as_ref()).map_err(Error::FailedToReadPivot)?;
	let manifest_envelope =
		read_manifest_envelope_compat(manifest_envelope_path)?;
	let encodings = manifest_envelope_protocol_encodings(&manifest_envelope);

	let req = ProtocolMsg::BootKeyForwardRequest {
		manifest_envelope: Box::new(manifest_envelope),
		pivot,
	};
	let (cose_sign1, ephemeral_public_key) =
		post_request_with_encoding_fallback(uri, &req, encodings, |resp| {
			match resp {
				ProtocolMsg::BootKeyForwardResponse {
					nsm_response: NsmResponse::Attestation { document },
					ephemeral_public_key,
				} => Ok((document, ephemeral_public_key)),
				r => Err(format!("{r:?}")),
			}
		})
		.map_err(Error::UnexpectedProtocolMsgResponse)?;

	write_with_msg(
		attestation_doc_path.as_ref(),
		&cose_sign1,
		"COSE Sign1 Attestation Doc",
	);
	write_ephemeral_public_key(&attestation_doc_path, &ephemeral_public_key);

	Ok(())
}

pub(crate) fn export_key<P: AsRef<Path>>(
	uri: &str,
	manifest_envelope_path: P,
	attestation_doc_path: P,
	encrypted_quorum_key_path: P,
) -> Result<(), Error> {
	let manifest_envelope =
		read_manifest_envelope_compat(manifest_envelope_path)?;
	let encodings = manifest_envelope_protocol_encodings(&manifest_envelope);
	let cose_sign1_attestation_doc = fs::read(attestation_doc_path.as_ref())
		.map_err(Error::FailedToReadAttestationDoc)?;
	let ephemeral_public_key =
		read_ephemeral_public_key(&attestation_doc_path)?;

	let req = ProtocolMsg::ExportKeyRequest {
		manifest_envelope: Box::new(manifest_envelope),
		cose_sign1_attestation_doc,
		ephemeral_public_key,
	};

	let encrypted_quorum_key =
		post_request_with_encoding_fallback(uri, &req, encodings, |resp| {
			match resp {
				ProtocolMsg::ExportKeyResponse {
					encrypted_quorum_key,
					signature,
					encrypted_app_key,
					app_key_attestation_doc,
				} => Ok(EncryptedQuorumKey {
					encrypted_quorum_key,
					signature,
					encrypted_app_key,
					app_key_attestation_doc,
				}),
				r => Err(format!("{r:?}")),
			}
		})
		.map_err(Error::UnexpectedProtocolMsgResponse)?;

	write_with_msg(
		encrypted_quorum_key_path.as_ref(),
		&serde_json::to_vec(&encrypted_quorum_key).expect("valid borsh. qed."),
		"Encrypted Quorum Key",
	);

	Ok(())
}

fn post_request_with_encoding_fallback<T, F>(
	uri: &str,
	req: &ProtocolMsg,
	encodings: &[ProtocolMsgEncoding],
	parse: F,
) -> Result<T, String>
where
	F: Fn(ProtocolMsg) -> Result<T, String>,
{
	let mut errors = vec![];

	for &encoding in encodings {
		match post_request_with_encoding(uri, req, encoding) {
			Ok(resp) => match parse(resp) {
				Ok(value) => return Ok(value),
				Err(err) => errors
					.push(format!("{encoding:?}: unexpected response {err}")),
			},
			Err(err) => errors.push(format!("{encoding:?}: {err}")),
		}
	}

	Err(errors.join("; "))
}

fn post_request_with_encoding(
	uri: &str,
	req: &ProtocolMsg,
	encoding: ProtocolMsgEncoding,
) -> Result<ProtocolMsg, String> {
	match encoding {
		ProtocolMsgEncoding::Borsh => request::post_borsh(uri, req),
		ProtocolMsgEncoding::Json => request::post_json(uri, req),
	}
}

fn manifest_envelope_protocol_encodings(
	manifest_envelope: &VersionedManifestEnvelope,
) -> &'static [ProtocolMsgEncoding] {
	match manifest_envelope {
		VersionedManifestEnvelope::V2(_) => &[ProtocolMsgEncoding::Json],
		VersionedManifestEnvelope::V1(_) | VersionedManifestEnvelope::V0(_) => {
			&[ProtocolMsgEncoding::Borsh, ProtocolMsgEncoding::Json]
		}
	}
}

pub(crate) fn inject_key<P: AsRef<Path>>(
	uri: &str,
	encrypted_quorum_key_path: P,
) -> Result<(), Error> {
	let encrypted_quorum_key: EncryptedQuorumKey = {
		let bytes = std::fs::read(encrypted_quorum_key_path)
			.map_err(|_| Error::FailedToReadEncryptedQuorumKey)?;
		serde_json::from_slice(&bytes)
			.map_err(|_| Error::InvalidEncryptedQuorumKey)?
	};

	let req = ProtocolMsg::InjectKeyRequest {
		encrypted_quorum_key: encrypted_quorum_key.encrypted_quorum_key,
		signature: encrypted_quorum_key.signature,
		encrypted_app_key: encrypted_quorum_key.encrypted_app_key,
		app_key_attestation_doc: encrypted_quorum_key.app_key_attestation_doc,
	};

	match request::post(uri, &req).unwrap() {
		ProtocolMsg::InjectKeyResponse { awaiting_app_key: false } => {
			println!("Successful key injection!");
		}
		ProtocolMsg::InjectKeyResponse { awaiting_app_key: true } => println!(
			"Quorum key injected; the enclave waits for its app key (mint-app-key or inject-app-key)"
		),
		r => {
			return Err(Error::UnexpectedProtocolMsgResponse(format!("{r:?}")));
		}
	}

	Ok(())
}

/// Sign, with the app key minter's master seed, an order for the boot whose
/// attestation document is at `attestation_doc_path` to mint the app key of
/// the manifest in `manifest_envelope_path`, and write it as hex.
///
/// The order names the boot's setup ephemeral key, checked against the
/// document's binding, so it mints on that boot only.
pub(crate) fn sign_app_key_mint_order<P: AsRef<Path>>(
	manifest_envelope_path: P,
	attestation_doc_path: P,
	master_seed_path: P,
	order_path: P,
) -> Result<(), Error> {
	let manifest_envelope =
		read_manifest_envelope_compat(manifest_envelope_path)?;
	let minter = manifest_envelope
		.app_key_minter()
		.ok_or(Error::ManifestNamesNoAppKeyMinter)?;
	let minter_pair = TripletKey::from_hex_file(master_seed_path)?;
	let minter_public_key = minter_pair.public_key().to_bytes();
	if !minter.names(&minter_public_key) {
		return Err(Error::NotTheAppKeyMinter);
	}

	let cose_sign1 = fs::read(attestation_doc_path.as_ref())
		.map_err(Error::FailedToReadAttestationDoc)?;
	let attestation_doc =
		qos_nsm::nitro::unsafe_attestation_doc_from_der(&cose_sign1)?;
	let ephemeral_key = attested_ephemeral_key(
		&attestation_doc,
		&read_ephemeral_public_key(&attestation_doc_path)?,
	)?;

	let order = minter_pair.sign(&app_key_mint_order_message(
		&manifest_envelope.manifest_hash(),
		&ephemeral_key.attestation_binding(),
	))?;
	write_with_msg(
		order_path.as_ref(),
		format!(
			"{}\n{}\n",
			qos_hex::encode(&order),
			qos_hex::encode(&minter_public_key)
		)
		.as_bytes(),
		"App key mint order",
	);

	Ok(())
}

/// Send the mint order at `order_path` to the waiting boot it names.
pub(crate) fn mint_app_key<P: AsRef<Path>>(
	uri: &str,
	order_path: P,
) -> Result<(), Error> {
	let order = fs::read_to_string(order_path.as_ref()).map_err(|e| {
		Error::FailedToRead {
			path: order_path.as_ref().display().to_string(),
			error: e.to_string(),
		}
	})?;
	// The order file holds the signature, then the minter's public key.
	let mut lines = order.lines().map(str::trim);
	let order_signature = qos_hex::decode(lines.next().unwrap_or_default())?;
	let minter_public_key = qos_hex::decode(lines.next().unwrap_or_default())?;
	let req =
		ProtocolMsg::MintAppKeyRequest { order_signature, minter_public_key };

	match request::post(uri, &req).unwrap() {
		ProtocolMsg::MintAppKeyResponse => println!("App key minted."),
		r => {
			return Err(Error::UnexpectedProtocolMsgResponse(format!("{r:?}")));
		}
	}

	Ok(())
}

/// Ask the enclave at `uri`, which holds the app key, to seal it to the
/// waiting boot whose setup attestation document is at
/// `attestation_doc_path`, and write the result to `encrypted_app_key_path`.
pub(crate) fn export_app_key<P: AsRef<Path>>(
	uri: &str,
	attestation_doc_path: P,
	encrypted_app_key_path: P,
) -> Result<(), Error> {
	let cose_sign1_attestation_doc = fs::read(attestation_doc_path.as_ref())
		.map_err(Error::FailedToReadAttestationDoc)?;
	let ephemeral_public_key =
		read_ephemeral_public_key(&attestation_doc_path)?;
	let req = ProtocolMsg::ExportAppKeyRequest {
		cose_sign1_attestation_doc,
		ephemeral_public_key,
	};

	let sealed = match request::post(uri, &req).unwrap() {
		ProtocolMsg::ExportAppKeyResponse {
			encrypted_app_key,
			app_key_attestation_doc,
		} => EncryptedAppKey { encrypted_app_key, app_key_attestation_doc },
		r => {
			return Err(Error::UnexpectedProtocolMsgResponse(format!("{r:?}")));
		}
	};
	write_with_msg(
		encrypted_app_key_path.as_ref(),
		&serde_json::to_vec(&sealed).expect("hex fields always serialize"),
		"Encrypted app key",
	);

	Ok(())
}

/// Send the sealed app key at `encrypted_app_key_path` to the waiting boot it
/// was sealed to.
pub(crate) fn inject_app_key<P: AsRef<Path>>(
	uri: &str,
	encrypted_app_key_path: P,
) -> Result<(), Error> {
	let bytes = fs::read(encrypted_app_key_path.as_ref()).map_err(|e| {
		Error::FailedToRead {
			path: encrypted_app_key_path.as_ref().display().to_string(),
			error: e.to_string(),
		}
	})?;
	let EncryptedAppKey { encrypted_app_key, app_key_attestation_doc } =
		serde_json::from_slice(&bytes)
			.map_err(|e| Error::Deserialize(e.to_string()))?;
	let req = ProtocolMsg::InjectAppKeyRequest {
		encrypted_app_key,
		app_key_attestation_doc,
	};

	match request::post(uri, &req).unwrap() {
		ProtocolMsg::InjectAppKeyResponse => println!("App key injected."),
		r => {
			return Err(Error::UnexpectedProtocolMsgResponse(format!("{r:?}")));
		}
	}

	Ok(())
}

pub(crate) struct BootStandardArgs<P: AsRef<Path>> {
	pub uri: String,
	pub pivot_path: P,
	pub manifest_envelope_path: P,
	pub pcr3_preimage_path: P,
	pub unsafe_skip_attestation: bool,
}

fn boot_standard_attestation_doc_with_fallback(
	uri: &str,
	manifest_envelope: VersionedManifestEnvelope,
	pivot: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
	let req = ProtocolMsg::BootStandardJsonEnvelopeRequest {
		manifest_envelope: Box::new(JsonBytes::new(manifest_envelope)),
		pivot,
	};
	if let Ok(ProtocolMsg::BootStandardResponse {
		nsm_response: NsmResponse::Attestation { document },
		ephemeral_public_key,
	}) = request::post_borsh(uri, &req)
	{
		return Ok((document, ephemeral_public_key));
	}

	let ProtocolMsg::BootStandardJsonEnvelopeRequest {
		manifest_envelope,
		pivot,
	} = req
	else {
		unreachable!(
			"request was constructed as BootStandardJsonEnvelopeRequest"
		)
	};
	let req = ProtocolMsg::BootStandardRequest {
		manifest_envelope: Box::new(manifest_envelope.into_inner()),
		pivot,
	};
	match request::post_borsh(uri, &req) {
		Ok(ProtocolMsg::BootStandardResponse {
			nsm_response: NsmResponse::Attestation { document },
			ephemeral_public_key,
		}) => Ok((document, ephemeral_public_key)),
		Ok(r) => Err(Error::UnexpectedProtocolMsgResponse(format!("{r:?}"))),
		Err(err) => Err(Error::UnexpectedProtocolMsgResponse(err)),
	}
}

pub(crate) fn boot_standard<P: AsRef<Path>>(
	BootStandardArgs {
		uri,
		pivot_path,
		manifest_envelope_path,
		pcr3_preimage_path,
		unsafe_skip_attestation,
	}: BootStandardArgs<P>,
) -> Result<(), Error> {
	// Read in pivot binary
	let pivot =
		fs::read(pivot_path.as_ref()).map_err(Error::FailedToReadPivot)?;

	// Create manifest envelope
	let manifest_envelope =
		read_manifest_envelope_compat(manifest_envelope_path)?;
	let manifest = manifest_envelope.clone().manifest();

	// Broadcast boot standard instruction and extract the attestation doc from
	// the response.
	let (cose_sign1, ephemeral_public_key) =
		boot_standard_attestation_doc_with_fallback(
			&uri,
			manifest_envelope,
			pivot,
		)?;

	let attestation_doc =
		extract_attestation_doc(&cose_sign1, unsafe_skip_attestation, None);

	// Verify attestation document
	if unsafe_skip_attestation {
		println!("**WARNING:** Skipping attestation document verification.");
	} else {
		check_pcr3_preimage_against_manifest(
			&find_pcr3(&pcr3_preimage_path),
			&manifest.enclave().pcr3,
		)?;

		verify_attestation_doc_against_manifest_setup(
			&attestation_doc,
			ManifestAttestationInput {
				manifest_hash: &manifest.manifest_hash(),
				pcr0: &manifest.enclave().pcr0,
				pcr1: &manifest.enclave().pcr1,
				pcr2: &manifest.enclave().pcr2,
				pcr3: &manifest.enclave().pcr3,
			},
		)?;

		// Check the returned ephemeral key is the one the enclave attested
		attested_ephemeral_key(&attestation_doc, &ephemeral_public_key)?;
	}

	Ok(())
}

pub(crate) fn get_attestation_doc<P: AsRef<Path>>(
	uri: &str,
	attestation_doc_path: P,
	manifest_envelope_path: P,
) {
	let (cose_sign1, manifest_envelope, ephemeral_public_key) =
		match request::post(uri, &ProtocolMsg::LiveAttestationDocRequest) {
			Ok(ProtocolMsg::LiveAttestationDocResponse {
				nsm_response: NsmResponse::Attestation { document },
				manifest_envelope: Some(manifest_envelope),
				ephemeral_public_key,
			}) => (document, manifest_envelope, ephemeral_public_key),
			Ok(ProtocolMsg::LiveAttestationDocResponse {
				manifest_envelope: None,
				..
			}) => panic!(
				"ManifestEnvelope does not exist in enclave - likely waiting for boot instruction"
			),
			r => panic!("Unexpected response: {r:?}"),
		};

	write_with_msg(
		attestation_doc_path.as_ref(),
		&cose_sign1,
		"COSE Sign1 Attestation Doc",
	);
	write_ephemeral_public_key(&attestation_doc_path, &ephemeral_public_key);
	write_with_msg(
		manifest_envelope_path.as_ref(),
		&serde_json::to_vec(&manifest_envelope)
			.expect("manifest enevelope is valid json"),
		"Manifest envelope",
	);
}

pub(crate) struct ProxyReEncryptShareArgs<P: AsRef<Path>> {
	pub pair: PairOrYubi,
	pub share_path: P,
	pub attestation_doc_path: P,
	pub approval_path: P,
	pub eph_wrapped_share_path: P,
	pub pcr3_preimage_path: P,
	pub manifest_envelope_path: P,
	pub manifest_set_dir: P,
	pub alias: String,
	pub unsafe_skip_attestation: bool,
	pub unsafe_eph_path_override: Option<String>,
	pub unsafe_auto_confirm: bool,
}

// Verifications in this focus around ensuring
// - the intended manifest is being used
// - the manifest set approved the manifest and is the correct set
// - the enclave belongs to the intended organization (and not an attackers
//   organization)
pub(crate) fn proxy_re_encrypt_share<P: AsRef<Path>>(
	ProxyReEncryptShareArgs {
		mut pair,
		share_path,
		attestation_doc_path,
		approval_path,
		eph_wrapped_share_path,
		pcr3_preimage_path,
		manifest_set_dir,
		manifest_envelope_path,
		alias,
		unsafe_skip_attestation,
		unsafe_eph_path_override,
		unsafe_auto_confirm,
	}: ProxyReEncryptShareArgs<P>,
) -> Result<(), Error> {
	let manifest_envelope =
		read_manifest_envelope_compat(&manifest_envelope_path)?;
	let attestation_doc =
		read_attestation_doc(&attestation_doc_path, unsafe_skip_attestation)?;
	let encrypted_share = std::fs::read(share_path)
		.map_err(|e| Error::ReadShare(e.to_string()))?;

	let pcr3_preimage = find_pcr3(&pcr3_preimage_path);
	let manifest = manifest_envelope.clone().manifest();

	// Verify the attestation doc matches up with the pcrs in the manifest
	if unsafe_skip_attestation {
		println!("**WARNING:** Skipping attestation document verification.");
	} else {
		check_pcr3_preimage_against_manifest(
			&pcr3_preimage,
			&manifest.enclave().pcr3,
		)?;

		verify_attestation_doc_against_manifest_setup(
			&attestation_doc,
			ManifestAttestationInput {
				manifest_hash: &manifest_envelope.manifest_hash(),
				pcr0: &manifest.enclave().pcr0,
				pcr1: &manifest.enclave().pcr1,
				pcr2: &manifest.enclave().pcr2,
				pcr3: &manifest.enclave().pcr3,
			},
		)?;
	}

	// Pull out the ephemeral key or use the override
	let eph_pub: PairPublic = if let Some(ref eph_path) =
		unsafe_eph_path_override
	{
		PairKey::from_hex_file(eph_path)
			.unwrap_or_else(|e| panic!("proxy_re_encrypt_share: Could not read ephemeral key from {eph_path:?}: {e:?}"))
			.public_key()
	} else {
		attested_ephemeral_key(
			&attestation_doc,
			&read_ephemeral_public_key(&attestation_doc_path)?,
		)?
	};

	let member = QuorumMember { pub_key: pair.public_key_bytes()?, alias };

	if !proxy_re_encrypt_share_programmatic_verifications(
		&manifest_envelope,
		&get_manifest_holders(manifest_set_dir),
		&member,
	) {
		eprintln!("Exiting early without re-encrypting / approving");
		std::process::exit(1);
	}

	if !unsafe_auto_confirm {
		let stdin = io::stdin();
		let stdin_locked = stdin.lock();
		let mut prompter =
			Prompter { reader: stdin_locked, writer: io::stdout() };
		if !proxy_re_encrypt_share_human_verifications(
			&manifest_envelope,
			&pcr3_preimage,
			&mut prompter,
		) {
			eprintln!("Exiting early without re-encrypting / approving");
			std::process::exit(1);
		}
		drop(prompter);
	}

	let share = {
		let plaintext_share = &pair
			.decrypt(&encrypted_share)
			.expect("Failed to decrypt share with personal key.");
		eph_pub.encrypt(plaintext_share).expect("Envelope encryption error")
	};

	let approval = serde_json::to_vec(&Approval {
		signature: pair
			.sign(&manifest_envelope.manifest_hash())
			.expect("Failed to sign"),
		member,
	})
	.expect("Could not serialize Approval");

	write_with_msg(approval_path.as_ref(), &approval, "Share Set Approval");

	write_with_msg(
		eph_wrapped_share_path.as_ref(),
		&share,
		"Ephemeral key wrapped share",
	);

	drop(pair);

	Ok(())
}

/// Whether the manifest names `expected`'s tree: every threshold, group and
/// member by key digest, in any order.
fn names_manifest_set(
	manifest: &VersionedManifest,
	expected: &ManifestSetV2,
) -> bool {
	manifest
		.manifest_set()
		.is_ok_and(|named| expected.normalised() == named.normalised())
}

fn proxy_re_encrypt_share_programmatic_verifications(
	manifest_envelope: &VersionedManifestEnvelope,
	manifest_set: &ManifestSetV2,
	member: &QuorumMember,
) -> bool {
	let manifest = manifest_envelope.clone().manifest();

	if let Err(e) = manifest_envelope.check_approvals() {
		eprintln!("Manifest envelope did not have valid approvals: {e:?}");
		return false;
	}

	if !names_manifest_set(&manifest, manifest_set) {
		eprintln!(
			"Manifest's manifest set does not match locally found Manifest Set"
		);
		return false;
	}

	let is_holder = manifest
		.share_set()
		.and_then(|holders| holders.locate(member).ok().flatten())
		.is_some();
	if !is_holder {
		eprintln!(
			"The provided share set key is not a holder of the manifest's Share Set"
		);
		return false;
	}

	true
}

fn proxy_re_encrypt_share_human_verifications<R, W>(
	manifest_envelope: &VersionedManifestEnvelope,
	pcr3_preimage: &str,
	prompter: &mut Prompter<R, W>,
) -> bool
where
	R: BufRead,
	W: Write,
{
	let manifest = manifest_envelope.clone().manifest();

	// Check the namespace name
	{
		let prompt = format!(
			"Is this the correct namespace name: {}? (y/n)",
			manifest.namespace().name
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check the namespace nonce
	{
		let prompt = format!(
			"Is this the correct namespace nonce: {}? (y/n)",
			manifest.namespace().nonce
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	// Check that the IAM role is correct
	{
		let prompt = format!(
			"Does this AWS IAM role belong to the intended organization: {pcr3_preimage}? (y/n)"
		);
		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	{
		let mut approvers = manifest_envelope
			.manifest_set_approvals()
			.iter()
			.cloned()
			.map(|m| m.member.alias)
			.map(|a| format!("\talias: {a}"))
			.collect::<Vec<_>>();
		approvers.sort();
		let approvers = approvers.join("\n");

		let prompt = format!(
			"The following manifest set members approved:\n{approvers}\nIs this ok? (y/n)"
		);

		if !prompter.prompt_is_yes(&prompt) {
			return false;
		}
	}

	true
}

pub(crate) fn post_share<P: AsRef<Path>>(
	uri: &str,
	eph_wrapped_share_path: P,
	approval_path: P,
) -> Result<(), Error> {
	// Get the ephemeral key wrapped share
	let share = fs::read(eph_wrapped_share_path)
		.map_err(Error::FailedToReadEphWrappedShare)?;
	let approval = read_attestation_approval(&approval_path)?;

	let req = ProtocolMsg::ProvisionRequest { share, approval };
	let is_reconstructed = match request::post(uri, &req).unwrap() {
		ProtocolMsg::ProvisionResponse { reconstructed, awaiting_app_key } => {
			if awaiting_app_key {
				println!(
					"The enclave waits for its app key (mint-app-key or inject-app-key)."
				);
			}
			reconstructed
		}
		r => panic!("Unexpected response: {r:?}"),
	};

	if is_reconstructed {
		println!("The quorum key has been reconstructed.");
	} else {
		println!("The quorum key has *not* been reconstructed.");
	}

	Ok(())
}

/// Hand a booted enclave the quorum key envelope its manifest names, before
/// any shard is posted.
pub(crate) fn provide_quorum_key_envelope<P: AsRef<Path>>(
	uri: &str,
	envelope_path: P,
) -> Result<(), Error> {
	let envelope = fs::read(envelope_path.as_ref()).map_err(|e| {
		Error::FailedToReadQuorumKeyEnvelope(format!(
			"{}: {e}",
			envelope_path.as_ref().display()
		))
	})?;
	let req = ProtocolMsg::ProvideQuorumKeyEnvelopeRequest { envelope };
	match request::post(uri, &req).unwrap() {
		ProtocolMsg::ProvideQuorumKeyEnvelopeResponse => {
			println!("The enclave holds the quorum key envelope.");
			Ok(())
		}
		r => panic!("Unexpected response: {r:?}"),
	}
}

pub(crate) struct ApproveReshareArgs<P: AsRef<Path>> {
	pub pair: PairOrYubi,
	pub alias: String,
	pub manifest_path: P,
	pub share_set_dir: P,
	pub approval_path: P,
}

/// Sign a reshare of the manifest's quorum key to the share set directory's
/// holder tree, after showing that tree for review.
pub(crate) fn approve_reshare<P: AsRef<Path>>(
	ApproveReshareArgs {
		mut pair,
		alias,
		manifest_path,
		share_set_dir,
		approval_path,
	}: ApproveReshareArgs<P>,
) -> Result<(), Error> {
	let manifest = read_manifest_compat(&manifest_path)?;
	let new_set = get_genesis_set(&share_set_dir);
	new_set.validate()?;
	println!(
		"Reshare of {} nonce {}",
		manifest.namespace().name,
		manifest.namespace().nonce
	);
	print_holder_tree(&new_set);
	let digest =
		reshare_digest(&manifest.manifest_hash(), &new_set.holder_set()?)?;
	let approval = Approval {
		signature: pair.sign(&digest)?,
		member: QuorumMember { pub_key: pair.public_key_bytes()?, alias },
	};
	write_with_msg(
		approval_path.as_ref(),
		&serde_json::to_vec(&approval).expect("Failed to serialize approval"),
		"Reshare Approval",
	);
	Ok(())
}

fn print_holder_tree(set: &GenesisSet) {
	fn print_group(group: &ShareGroup, depth: usize) {
		let children = group.members.len() + group.groups.len();
		println!(
			"{}{}: {} of {children}",
			"  ".repeat(depth),
			group.alias,
			group.threshold
		);
		for member in &group.members {
			println!("{}{}", "  ".repeat(depth + 1), member.alias);
		}
		for subgroup in &group.groups {
			print_group(subgroup, depth + 1);
		}
	}
	println!(
		"new holder tree: {} of {}",
		set.threshold,
		set.members.len() + set.groups.len()
	);
	for member in &set.members {
		println!("  {}", member.alias);
	}
	for group in &set.groups {
		print_group(group, 1);
	}
}

pub(crate) struct ReshareQuorumKeyArgs<'a, P: AsRef<Path>> {
	pub uri: &'a str,
	pub share_set_dir: P,
	pub reshare_approvals_dir: P,
	pub namespace_dir: P,
	pub qos_release_dir_path: P,
	pub pcr3_preimage_path: P,
	pub unsafe_skip_attestation: bool,
}

/// Order a provisioned enclave to reshare its quorum key to the share set
/// directory's holder tree, check the attested output, and write it to the
/// namespace directory for the new holders' `after-reshare`.
pub(crate) fn reshare_quorum_key<P: AsRef<Path>>(
	ReshareQuorumKeyArgs {
		uri,
		share_set_dir,
		reshare_approvals_dir,
		namespace_dir,
		qos_release_dir_path,
		pcr3_preimage_path,
		unsafe_skip_attestation,
	}: ReshareQuorumKeyArgs<P>,
) -> Result<(), Error> {
	let set = get_genesis_set(&share_set_dir);
	let approvals = find_file_paths(&reshare_approvals_dir)
		.iter()
		.filter(|path| {
			split_file_name(path).last().is_some_and(|ext| ext == APPROVAL_EXT)
		})
		.map(read_attestation_approval)
		.collect::<Result<Vec<_>, _>>()?;
	let req =
		ProtocolMsg::ReshareQuorumKeyRequest { set: set.clone(), approvals };
	let (cose_sign1, output) = match request::post_json(uri, &req).unwrap() {
		ProtocolMsg::ReshareQuorumKeyResponse {
			nsm_response: NsmResponse::Attestation { document },
			output,
		} => (document, output),
		r => panic!("Unexpected response: {r:?}"),
	};
	if output.set != set {
		return Err(Error::GenesisOutputDoesNotMatchRequest);
	}
	let envelope = QuorumKeyEnvelope::decode(&output.envelope)
		.map_err(|e| Error::FailedToReadQuorumKeyEnvelope(format!("{e}")))?;
	if set.holder_set()?.tree()?.digest().0 != envelope.tree_digest {
		return Err(Error::QuorumKeyEnvelopeNotForShareSet);
	}
	if unsafe_skip_attestation {
		println!("**WARNING:** Skipping attestation document verification.");
	} else {
		let qos_pcrs = extract_qos_pcrs(qos_release_dir_path);
		verify_attestation_doc_against_user_input(
			&extract_attestation_doc(&cose_sign1, false, None),
			&output.qos_hash(),
			&qos_pcrs.pcr0,
			&qos_pcrs.pcr1,
			&qos_pcrs.pcr2,
			&extract_pcr3(pcr3_preimage_path),
		)?;
	}

	let dir = namespace_dir.as_ref();
	write_with_msg(
		&dir.join(RESHARE_OUTPUT_FILE),
		&borsh::to_vec(&*output).expect("reshare output serializes"),
		"Reshare Output",
	);
	write_with_msg(
		&dir.join(RESHARE_ATTESTATION_DOC_FILE),
		&cose_sign1,
		"Reshare Attestation Doc",
	);
	write_with_msg(
		&dir.join(QUORUM_KEY_ENVELOPE_FILE),
		&output.envelope,
		QUORUM_KEY_ENVELOPE_FILE,
	);
	Ok(())
}

pub(crate) struct AfterReshareArgs<P: AsRef<Path>> {
	pub holder: AfterGenesisArgs<P>,
	pub quorum_key_path: P,
	pub share_set_dir: P,
}

/// A new holder's `after-reshare`: check the attested reshare output seals the
/// expected quorum key over the approved holder tree, decrypt the holder's
/// shard, and keep it with a copy of the new envelope.
pub(crate) fn after_reshare<P: AsRef<Path>>(
	AfterReshareArgs { holder, quorum_key_path, share_set_dir }: AfterReshareArgs<
		P,
	>,
) -> Result<(), Error> {
	let AfterGenesisArgs {
		mut pair,
		share_path,
		alias,
		namespace_dir,
		qos_release_dir_path,
		pcr3_preimage_path,
		unsafe_skip_attestation,
		validation_time_override,
	} = holder;
	let dir = namespace_dir.as_ref();
	let output = ReshareOutput::try_from_slice(
		&fs::read(dir.join(RESHARE_OUTPUT_FILE)).map_err(|e| {
			Error::FailedToReadQuorumKeyEnvelope(format!("reshare output: {e}"))
		})?,
	)?;
	if !unsafe_skip_attestation {
		let cose_sign1 = fs::read(dir.join(RESHARE_ATTESTATION_DOC_FILE))
			.map_err(|e| {
				Error::FailedToReadQuorumKeyEnvelope(format!(
					"reshare attestation doc: {e}"
				))
			})?;
		let qos_pcrs = extract_qos_pcrs(&qos_release_dir_path);
		verify_attestation_doc_against_user_input(
			&extract_attestation_doc(
				&cose_sign1,
				false,
				validation_time_override,
			),
			&output.qos_hash(),
			&qos_pcrs.pcr0,
			&qos_pcrs.pcr1,
			&qos_pcrs.pcr2,
			&extract_pcr3(pcr3_preimage_path),
		)?;
	}

	let quorum_key = TripletPublic::from_hex_file(&quorum_key_path)
		.map_err(Error::FailedToReadQuorumPublicKey)?;
	if output.quorum_key != quorum_key.to_bytes() {
		return Err(Error::ReshareOutputNotForQuorumKey);
	}
	if output.set != get_genesis_set(&share_set_dir) {
		return Err(Error::ReshareOutputNotForShareSet);
	}
	let envelope = QuorumKeyEnvelope::decode(&output.envelope)
		.map_err(|e| Error::FailedToReadQuorumKeyEnvelope(format!("{e}")))?;
	if output.set.holder_set()?.tree()?.digest().0 != envelope.tree_digest {
		return Err(Error::QuorumKeyEnvelopeNotForShareSet);
	}

	let public = pair.public_key_bytes()?;
	let member_output = output
		.member_outputs
		.iter()
		.find(|m| {
			m.share_set_member.pub_key == public
				&& m.share_set_member.alias == alias
		})
		.ok_or(Error::NotAReshareHolder)?;
	let plaintext_shard =
		Zeroizing::new(pair.decrypt(&member_output.encrypted_shard)?);
	if sha_512(&plaintext_shard) != member_output.shard_hash
		|| plaintext_shard.get(..envelope.deal_id.0.len())
			!= Some(&envelope.deal_id.0[..])
	{
		return Err(Error::ReshareShardDoesNotMatch);
	}
	drop(plaintext_shard);

	write_with_msg(
		share_path.as_ref(),
		&member_output.encrypted_shard,
		"Encrypted envelope key shard",
	);
	write_with_msg(
		&envelope_copy_path(share_path.as_ref()),
		&output.envelope,
		"Quorum key envelope",
	);
	Ok(())
}

/// Sign a hex payload with the `YubiKey` member key and print the signature.
pub(crate) fn yubikey_sign(
	hex_payload: &str,
	yubikey: YubiKeyInputs,
) -> Result<(), Error> {
	let bytes = qos_hex::decode(hex_payload)?;

	let mut pair = PairOrYubi::from_inputs(true, None, yubikey)?;
	let signature_bytes = pair.sign(&bytes)?;
	let signature = qos_hex::encode(&signature_bytes);

	println!("{signature}");

	Ok(())
}

/// Print the `YubiKey` member public key as hex.
pub(crate) fn yubikey_public(yubikey: YubiKeyInputs) -> Result<(), Error> {
	let public =
		PairOrYubi::from_inputs(true, None, yubikey)?.public_key_bytes()?;

	let hex = qos_hex::encode(&public);
	println!("{hex}");

	Ok(())
}

pub(crate) fn hybrid_verify<P: AsRef<Path>>(
	payload_path: P,
	signature_path: P,
	pub_path: P,
) -> Result<(), Error> {
	let payload = fs::read(payload_path)?;
	let public = TripletPublic::from_hex_file(pub_path)?;
	let signature_bytes = {
		let signature_hex = fs::read_to_string(signature_path)?;

		let signature_hex = signature_hex.trim();
		qos_hex::decode(signature_hex)?
	};

	if let Err(e) = public.verify(&payload, &signature_bytes) {
		println!("Signature not valid: {e:?}");
		Err(e.into())
	} else {
		println!("Valid signature!");
		Ok(())
	}
}

pub(crate) fn hybrid_sign<P: AsRef<Path>>(
	payload_path: &str,
	signature_path: P,
	master_seed_path: P,
) -> Result<(), Error> {
	let payload = fs::read(payload_path)?;
	let pair = TripletKey::from_hex_file(master_seed_path)?;

	let signature = {
		let signature = pair.sign(&payload)?;
		qos_hex::encode(&signature)
	};
	write_with_msg(
		signature_path.as_ref(),
		signature.as_bytes(),
		"ML-DSA-87 + SLH-DSA-SHA2-256s + Ed25519 signature",
	);

	Ok(())
}

pub(crate) fn hybrid_asymmetric_encrypt<P: AsRef<Path>>(
	plaintext_path: P,
	ciphertext_path: P,
	pub_path: P,
) -> Result<(), Error> {
	let public = TripletPublic::from_hex_file(pub_path)?;
	let plaintext = std::fs::read(plaintext_path.as_ref())?;

	let ciphertext = public.encrypt(&plaintext)?;

	write_with_msg(ciphertext_path.as_ref(), &ciphertext, "Ciphertext");

	Ok(())
}

pub(crate) fn hybrid_asymmetric_decrypt<P: AsRef<Path>>(
	plaintext_path: P,
	ciphertext_path: P,
	master_seed_path: P,
	output_hex: bool,
) -> Result<(), Error> {
	let pair = TripletKey::from_hex_file(master_seed_path)?;
	let ciphertext = std::fs::read(ciphertext_path.as_ref())?;

	let plaintext = pair.decrypt(&ciphertext)?;
	let file_contents: Zeroizing<Vec<u8>> = if output_hex {
		Zeroizing::new(qos_hex::encode_to_vec(&plaintext))
	} else {
		plaintext
	};

	write_secret_with_msg(plaintext_path.as_ref(), &file_contents, "Plaintext");

	Ok(())
}

pub(crate) fn get_ephemeral_key_hex<P: AsRef<Path>>(
	attestation_doc_path: P,
	ephemeral_key_path: P,
) {
	let bytes = fs::read(&attestation_doc_path)
		.unwrap_or_else(|e| panic!("Failed reading attestation doc: {e:?}"));
	let attestation_doc: AttestationDoc =
		extract_attestation_doc(bytes.as_ref(), true, None);
	let ephemeral_public_key = read_ephemeral_public_key(&attestation_doc_path)
		.unwrap_or_else(|e| panic!("Failed reading ephemeral key: {e:?}"));
	let ephemeral_key =
		attested_ephemeral_key(&attestation_doc, &ephemeral_public_key)
			.expect("Ephemeral key is not the one the attestation doc binds");
	ephemeral_key.to_hex_file(ephemeral_key_path).unwrap_or_else(|e| {
		panic!("Failed to encode ephemeral key to hex: {e:?}")
	});
}

pub(crate) fn display<P: AsRef<Path>>(
	display_type: &DisplayType,
	file_path: P,
	json: bool,
) -> Result<(), Error> {
	match *display_type {
		DisplayType::Manifest => {
			let decoded = read_manifest_compat(file_path)?;

			if json {
				println!("{}", serde_json::to_string(&decoded).unwrap());
			} else {
				println!("{decoded:#?}");
			}
		}
		DisplayType::ManifestEnvelope => {
			let decoded = read_manifest_envelope_compat(file_path)?;

			if json {
				println!("{}", serde_json::to_string(&decoded).unwrap());
			} else {
				println!("{decoded:#?}");
			}
		}
		DisplayType::GenesisOutput => {
			let bytes = fs::read(file_path)
				.map_err(|e| Error::ReadShare(e.to_string()))?;
			let decoded = GenesisOutput::try_from_slice(&bytes)?;
			println!("{decoded:#?}");
		}
	}
	Ok(())
}

pub(crate) fn json_to_borsh<P: AsRef<Path>>(
	display_type: &DisplayType,
	file_path: P,
	output_path: P,
) -> Result<(), Error> {
	match *display_type {
		DisplayType::Manifest => {
			let manifest = read_manifest_v1_compat(&file_path)?;
			let borsh_bytes = borsh::to_vec(&manifest)?;
			fs::write(&output_path, borsh_bytes).map_err(|e| {
				Error::FailedToWrite {
					path: output_path.as_ref().display().to_string(),
					error: e.to_string(),
				}
			})?;
		}
		DisplayType::ManifestEnvelope => {
			let envelope = read_manifest_envelope_v1_compat(&file_path)?;
			let borsh_bytes = borsh::to_vec(&envelope)?;
			fs::write(&output_path, borsh_bytes).map_err(|e| {
				Error::FailedToWrite {
					path: output_path.as_ref().display().to_string(),
					error: e.to_string(),
				}
			})?;
		}
		DisplayType::GenesisOutput => {
			// GenesisOutput doesn't implement serde, so we can't read it from JSON
			return Err(Error::ReadShare(
				"GenesisOutput cannot be converted from JSON".to_string(),
			));
		}
	}
	Ok(())
}

#[allow(clippy::too_many_lines)]
pub(crate) fn dangerous_dev_boot<P: AsRef<Path>>(
	uri: &str,
	pivot_path: P,
	restart: RestartPolicy,
	args: Vec<String>,
	host_config: Vec<BridgeConfig>,
	unsafe_eph_path_override: Option<&str>,
) {
	// Generate a quorum key
	let quorum_pair = TripletKey::generate().expect("Failed hybrid key gen");
	let quorum_public = quorum_pair.public_key().to_bytes();
	let member = QuorumMember {
		alias: DANGEROUS_DEV_BOOT_MEMBER.to_string(),
		pub_key: quorum_public.clone(),
	};

	// Seal the quorum key in an envelope dealt over a one-holder tree: the
	// quorum member holds the only shard
	let mut holders = GenesisSet {
		threshold: 1,
		members: vec![member.clone()],
		groups: vec![],
	}
	.holder_set()
	.expect("dangerous_dev_boot: the one-member holder set is valid");
	let tree =
		holders.tree().expect("dangerous_dev_boot: the holder tree is valid");
	let (envelope, mut shards) =
		seal_quorum_key(quorum_pair.to_master_seed(), &quorum_public, &tree)
			.expect("dangerous_dev_boot: Failed to seal the quorum key");
	holders.envelope_digest = Some(envelope.digest().to_vec());
	let member_path = holders
		.locate(&member)
		.expect("dangerous_dev_boot: the member's key has digests")
		.expect("dangerous_dev_boot: the member holds a shard");
	let shard = shards
		.remove(&member_path)
		.expect("dangerous_dev_boot: the deal has the member's shard");

	// Read in the pivot
	let pivot_path = pivot_path.as_ref();
	let pivot = fs::read(pivot_path).unwrap_or_else(|e| {
		panic!(
			"dangerous_dev_boot: Could not read pivot binary from {}: {e}",
			pivot_path.display()
		)
	});

	let mock_pcr = vec![0; 48];
	// Create a manifest with manifest set of 1
	// everything below is hardcoded except pivot config
	let manifest = ManifestBuilder::v2()
		.namespace(Namespace {
			name: DANGEROUS_DEV_BOOT_NAMESPACE.to_string(),
			nonce: u32::MAX,
			quorum_key: quorum_public,
		})
		.enclave(NitroConfig {
			pcr0: mock_pcr.clone(),
			pcr1: mock_pcr.clone(),
			pcr2: mock_pcr.clone(),
			pcr3: mock_pcr,
			qos_commit: "mock-qos-commit-ref".to_string(),
			aws_root_certificate: cert_from_pem(AWS_ROOT_CERT_PEM).unwrap(),
		})
		.pivot_hash(sha_256(&pivot))
		.restart_policy(restart)
		.pivot_args(args)
		.bridge_config(host_config)
		.debug_mode(false)
		// The only member is the quorum member
		.manifest_set(ManifestSet {
			threshold: 1,
			members: vec![member.clone()],
		})
		.share_holders(holders)
		.build()
		.expect("dangerous_dev_boot: Failed to build the manifest");
	let VersionedManifest::V2(manifest) = manifest else {
		unreachable!("ManifestBuilder::v2 builds a v2 manifest");
	};

	// Create and post the boot standard instruction
	let manifest_envelope = {
		let mut envelope = VersionedManifestEnvelope::V2(ManifestEnvelopeV2 {
			manifest,
			manifest_set_approvals: vec![],
			share_set_approvals: vec![],
		});
		let signature = quorum_pair
			.sign(&envelope.manifest_hash())
			.expect("Failed to sign");
		if let VersionedManifestEnvelope::V2(v2) = &mut envelope {
			v2.manifest_set_approvals
				.push(Approval { signature, member: member.clone() });
		}
		Box::new(envelope)
	};

	let (document, ephemeral_public_key) =
		boot_standard_attestation_doc_with_fallback(
			uri,
			manifest_envelope.as_ref().clone(),
			pivot,
		)
		.unwrap();
	let attestation_doc = extract_attestation_doc(&document, true, None);

	// Pull out the ephemeral key or use the override
	let eph_pub: PairPublic = if let Some(eph_path) = unsafe_eph_path_override {
		PairKey::from_hex_file(eph_path)
			.unwrap_or_else(|e| {
				panic!(
					"dangerous_dev_boot: Could not read ephemeral key from {eph_path:?}: {e:?}"
				)
			})
			.public_key()
	} else {
		attested_ephemeral_key(&attestation_doc, &ephemeral_public_key).expect(
			"dangerous_dev_boot: Ephemeral key is not the one the attestation doc binds",
		)
	};

	// Hand the enclave the quorum key envelope the manifest names
	let resp = request::post(
		uri,
		&ProtocolMsg::ProvideQuorumKeyEnvelopeRequest {
			envelope: envelope.encode(),
		},
	)
	.unwrap();
	assert!(
		matches!(resp, ProtocolMsg::ProvideQuorumKeyEnvelopeResponse),
		"{resp:?}"
	);

	// Post the member's shard, approving the manifest; the one-holder tree
	// is satisfied by it
	let approval = Approval {
		signature: quorum_pair
			.sign(&manifest_envelope.manifest_hash())
			.expect("Failed to sign"),
		member,
	};
	let req = ProtocolMsg::ProvisionRequest {
		share: eph_pub
			.encrypt(&encode_shard(&envelope.deal_id, &shard))
			.expect("Failed to encrypt share to eph key."),
		approval,
	};
	let resp = request::post(uri, &req).unwrap();
	assert!(
		matches!(
			resp,
			ProtocolMsg::ProvisionResponse { reconstructed: true, .. }
		),
		"{resp:?}"
	);

	println!("Enclave is provisioned!");
}

pub(crate) fn shamir_split(
	secret_path: String,
	total_shares: usize,
	threshold: usize,
	output_dir: &str,
) -> Result<(), Error> {
	let secret = Zeroizing::new(fs::read(&secret_path).map_err(|e| {
		Error::FailedToRead { path: secret_path, error: e.to_string() }
	})?);
	let shares =
		qos_crypto::shamir::shares_generate(&secret, total_shares, threshold)
			.unwrap();

	for (i, share) in shares.iter().enumerate() {
		let file_name = format!("{}.share", i + 1);
		let file_path = PathBuf::from(&output_dir).join(&file_name);
		write_secret_with_msg(&file_path, &share[..], &file_name);
	}

	Ok(())
}

pub(crate) fn shamir_reconstruct(
	shares: Vec<String>,
	output_path: &str,
) -> Result<(), Error> {
	let shares = shares
		.into_iter()
		.map(|p| {
			fs::read(&p).map(Zeroizing::new).map_err(|e| Error::FailedToRead {
				path: p,
				error: e.to_string(),
			})
		})
		.collect::<Result<Vec<Zeroizing<Vec<u8>>>, Error>>()?;

	let secret = qos_crypto::shamir::shares_reconstruct(shares).unwrap();

	write_secret_with_msg(
		output_path.as_ref(),
		&secret,
		"Reconstructed secret",
	);

	Ok(())
}

fn find_file_paths<P: AsRef<Path>>(dir: P) -> Vec<PathBuf> {
	assert!(
		dir.as_ref().is_dir(),
		"Not a valid directory: {}",
		dir.as_ref().display()
	);

	fs::read_dir(dir.as_ref())
		.unwrap_or_else(|_| {
			panic!("Failed to read dir {}", dir.as_ref().display())
		})
		.map(|p| p.unwrap().path())
		.filter(|p| {
			// macOS creates ._ (dot-underscore) resource fork files when files
			// are copied to non-HFS volumes. We want to ignore these
			p.file_name()
				.and_then(|n| n.to_str())
				.is_none_or(|n| !n.starts_with("._"))
		})
		.collect()
}

/// Read a threshold file: one line holding a base 10 number.
fn read_threshold(path: &Path) -> u32 {
	let file = File::open(path).expect("failed to open quorum_threshold file");
	std::io::BufReader::new(file)
		.lines()
		.next() // First line
		.unwrap()
		.unwrap()
		.trim() // Trim any whitespace just to be sure
		.parse() // Parse into a u32
		.expect("Could not parse threshold into u32")
}

fn find_threshold<P: AsRef<Path>>(dir: P) -> u32 {
	// We expect the threshold file to be named `quorum_threshold` and contain a
	// single line with just the a base 10 number. It should live in the
	// directory containing the keys in the set.

	let mut probably_threshold: Vec<u32> = find_file_paths(&dir)
		.iter()
		.filter_map(|path| {
			let file_name = split_file_name(path);
			if file_name.len() != 1
				|| file_name
					.first()
					.is_none_or(|s| s.as_str() != QUORUM_THRESHOLD_FILE)
			{
				return None;
			}

			Some(read_threshold(path))
		})
		.collect();

	assert_eq!(
		probably_threshold.len(),
		1,
		"Did not find exactly 1 threshold."
	);

	probably_threshold.remove(0)
}

fn read_share_tree<P: AsRef<Path>>(
	dir: P,
) -> (u32, Vec<QuorumMember>, Vec<ShareGroup>) {
	let paths: Vec<_> = find_file_paths(&dir)
		.into_iter()
		.filter(|path| path.is_file())
		.collect();

	let mut nodes: BTreeMap<Vec<String>, (u32, Vec<QuorumMember>)> =
		BTreeMap::new();
	for path in &paths {
		let mut segments = split_file_name(path);
		if segments.len() < 2
			|| segments.last().map(String::as_str)
				!= Some(QUORUM_THRESHOLD_FILE)
		{
			continue;
		}
		segments.pop();
		nodes.insert(segments, (read_threshold(path), Vec::new()));
	}
	if nodes.is_empty() {
		let mut members = read_flat_members(&paths);
		// We want to try and build the same manifest regardless of the OS.
		members.sort();
		return (find_threshold(dir), members, Vec::new());
	}
	nodes.insert(Vec::new(), (find_threshold(&dir), Vec::new()));

	for group_path in nodes.keys() {
		if let Some((_, parent)) = group_path.split_last() {
			assert!(
				nodes.contains_key(parent),
				"share group {} sits in an undeclared group: add {}.{QUORUM_THRESHOLD_FILE}",
				group_path.join("."),
				parent.join(".")
			);
		}
	}

	for path in &paths {
		let mut segments = split_file_name(path);
		if segments.last().is_none_or(|s| s.as_str() != PUB_EXT) {
			continue;
		}
		segments.pop();
		let alias = segments.pop().unwrap_or_else(|| {
			panic!("{} names no member alias", path.display())
		});
		let public = TripletPublic::from_hex_file(path).unwrap_or_else(|e| {
			panic!(
				"get_share_set: Could not read public key from {}: {e:?}",
				path.display()
			)
		});
		let (_, members) = nodes.get_mut(&segments).unwrap_or_else(|| {
			panic!(
				"{} belongs to undeclared share group {}: add {}.{QUORUM_THRESHOLD_FILE}",
				path.display(),
				segments.join("."),
				segments.join(".")
			)
		});
		members.push(QuorumMember { alias, pub_key: public.to_bytes() });
	}

	let (threshold, members, groups) = take_share_node(&mut nodes, &[]);
	(threshold, members, groups)
}

/// Members of a flat share set directory: `<alias>[.<anything>].pub`.
fn read_flat_members(paths: &[PathBuf]) -> Vec<QuorumMember> {
	paths
		.iter()
		.filter_map(|path| {
			let mut file_name = split_file_name(path);
			if file_name.last().is_none_or(|s| s.as_str() != PUB_EXT) {
				return None;
			}
			let public =
				TripletPublic::from_hex_file(path).unwrap_or_else(|e| {
					panic!(
						"get_share_set: Could not read public key from {}: {e:?}",
						path.display()
					)
				});
			Some(QuorumMember {
				alias: mem::take(&mut file_name[0]),
				pub_key: public.to_bytes(),
			})
		})
		.collect()
}

/// Remove the node at `path` and its descendants from `nodes`, members and
/// groups sorted so every OS builds the same manifest.
fn take_share_node(
	nodes: &mut BTreeMap<Vec<String>, (u32, Vec<QuorumMember>)>,
	path: &[String],
) -> (u32, Vec<QuorumMember>, Vec<ShareGroup>) {
	let (threshold, mut members) =
		nodes.remove(path).expect("every share node path was declared");
	members.sort();
	let children: Vec<Vec<String>> = nodes
		.keys()
		.filter(|key| key.len() == path.len() + 1 && key.starts_with(path))
		.cloned()
		.collect();
	let groups = children
		.into_iter()
		.map(|child| {
			let (threshold, members, groups) = take_share_node(nodes, &child);
			let alias =
				child.last().expect("a group path is never empty").clone();
			ShareGroup { alias, threshold, members, groups }
		})
		.collect();
	(threshold, members, groups)
}

/// The manifest set directory as a v2 manifest names it: a tree read as the
/// share set directory is, members by key digest.
fn get_manifest_holders<P: AsRef<Path>>(dir: P) -> ManifestSetV2 {
	let (threshold, members, groups) = read_share_tree(dir);
	let set =
		ManifestSetV2::from_tree(&GenesisSet { members, threshold, groups })
			.expect(
				"get_manifest_holders: a manifest set member is not a hybrid key",
			);
	set.validate().unwrap_or_else(|e| {
		panic!("get_manifest_holders: invalid manifest set: {e:?}")
	});
	set
}

fn get_manifest_set<P: AsRef<Path>>(dir: P) -> ManifestSet {
	let mut members: Vec<_> = find_file_paths(&dir)
		.iter()
		.filter_map(|path| {
			let mut file_name = split_file_name(path);
			if file_name.last().is_none_or(|s| s.as_str() != PUB_EXT) {
				return None;
			}

			let public =
				TripletPublic::from_hex_file(path).unwrap_or_else(|e| {
					panic!(
						"get_manifest_set: Could not read public key from {}: {e:?}",
						path.display()
					)
				});
			Some(QuorumMember {
				alias: mem::take(&mut file_name[0]),
				pub_key: public.to_bytes(),
			})
		})
		.collect();

	// We want to try and build the same manifest regardless of the OS.
	members.sort();

	ManifestSet { members, threshold: find_threshold(dir) }
}

fn get_patch_set<P: AsRef<Path>>(dir: P) -> PatchSet {
	let mut members: Vec<_> = find_file_paths(&dir)
		.iter()
		.filter_map(|path| {
			let file_name = split_file_name(path);
			if file_name.last().is_none_or(|s| s.as_str() != PUB_EXT) {
				return None;
			}

			let public =
				TripletPublic::from_hex_file(path).unwrap_or_else(|e| {
					panic!(
						"get_patch_set: Could not read public key from {}: {e:?}",
						path.display()
					)
				});
			Some(MemberPubKey { pub_key: public.to_bytes() })
		})
		.collect();

	// We want to try and build the same manifest regardless of the OS.
	members.sort();

	PatchSet { members, threshold: find_threshold(dir) }
}

/// Read a share set directory, with each member's full key. Flat, it holds
/// `<alias>.pub` members and one `quorum_threshold`, as ever. A holder tree
/// names each group by its path: `<group>.quorum_threshold` declares a group
/// and its threshold, `<group>.<subgroup>.quorum_threshold` a group inside it,
/// and `<group>.<alias>.pub` a member of it. Once any group is declared, every
/// member's prefix must name a declared group, and a group inside an undeclared
/// parent panics.
fn get_genesis_set<P: AsRef<Path>>(dir: P) -> GenesisSet {
	let (threshold, members, groups) = read_share_tree(dir);
	GenesisSet { members, threshold, groups }
}

fn find_approvals<P: AsRef<Path>>(
	boot_dir: P,
	manifest: &VersionedManifest,
) -> Vec<Approval> {
	let manifest_hash = manifest.manifest_hash();
	let approvals: Vec<_> = find_file_paths(&boot_dir)
		.iter()
		.filter_map(|path| {
			let file_name = split_file_name(path);
			// Only look at files with the approval extension
			if file_name.last().is_none_or(|s| s.as_str() != APPROVAL_EXT) {
				return None;
			}

			let approval: Approval =
				serde_json::from_slice(&fs::read(path).unwrap_or_else(|e| {
					panic!(
						"find_approvals: Could not read approval from {}: {e}",
						path.display()
					)
				}))
				.unwrap_or_else(|e| {
					panic!(
						"find_approvals: Could not deserialize approval from {}: {e}",
						path.display()
					)
				});

			assert!(
				manifest.manifest_set().is_ok_and(|set| {
					set.locate(&approval.member)
						.is_ok_and(|path| path.is_some())
				}),
				"Found approval from member ({:?}) not included in the Manifest Set",
				approval.member.alias
			);

			let pub_key = TripletPublic::from_bytes(&approval.member.pub_key)
				.expect("Failed to interpret pub key");
			assert!(
				pub_key.verify(&manifest_hash, &approval.signature).is_ok(),
				"Approval signature could not be verified against manifest"
			);

			Some(approval)
		})
		.collect();
	assert!(
		manifest.manifest_set().is_ok_and(|set| set
			.is_satisfied_by_members(
				approvals.iter().map(|approval: &Approval| &approval.member)
			)
			.unwrap_or(false)),
		"the approvals do not satisfy the Manifest Set"
	);

	approvals
}

fn read_manifest_compat<P: AsRef<Path>>(
	file: P,
) -> Result<VersionedManifest, Error> {
	let bytes = fs::read(file).map_err(Error::FailedToReadManifestFile)?;
	VersionedManifest::try_from_slice_compat(&bytes).map_err(Error::from)
}

fn read_manifest_v1_compat<P: AsRef<Path>>(
	file: P,
) -> Result<ManifestV1, Error> {
	match read_manifest_compat(file)? {
		VersionedManifest::V2(_) => Err(Error::ManifestV2NotConvertibleToBorsh),
		VersionedManifest::V1(manifest) => Ok(manifest),
		VersionedManifest::V0(manifest) => Ok(manifest.into()),
		_ => Err(Error::UnsupportedManifestVersion),
	}
}

fn read_attestation_doc<P: AsRef<Path>>(
	path: P,
	unsafe_skip_attestation: bool,
) -> Result<AttestationDoc, Error> {
	let cose_sign1_der =
		fs::read(path).map_err(Error::FailedToReadAttestationDoc)?;

	Ok(extract_attestation_doc(
		cose_sign1_der.as_ref(),
		unsafe_skip_attestation,
		None,
	))
}

fn read_manifest_envelope_compat<P: AsRef<Path>>(
	file: P,
) -> Result<VersionedManifestEnvelope, Error> {
	let bytes = fs::read(file).map_err(Error::FailedToReadManifestFile)?;

	VersionedManifestEnvelope::try_from_slice_compat(&bytes)
		.map_err(Error::from)
}

fn read_manifest_envelope_v1_compat<P: AsRef<Path>>(
	file: P,
) -> Result<ManifestEnvelopeV1, Error> {
	match read_manifest_envelope_compat(file)? {
		VersionedManifestEnvelope::V2(_) => {
			Err(Error::ManifestV2NotConvertibleToBorsh)
		}
		VersionedManifestEnvelope::V1(envelope) => Ok(envelope),
		VersionedManifestEnvelope::V0(envelope) => Ok(ManifestEnvelopeV1 {
			manifest: envelope.manifest.into(),
			manifest_set_approvals: envelope.manifest_set_approvals,
			share_set_approvals: envelope.share_set_approvals,
		}),
	}
}

fn read_attestation_approval<P: AsRef<Path>>(
	path: P,
) -> Result<Approval, Error> {
	let manifest_envelope =
		fs::read(path).map_err(Error::FailedToReadAttestationApproval)?;

	serde_json::from_slice(&manifest_envelope)
		.map_err(|_| Error::FileDidNotHaveValidAttestationApproval)
}

fn lines_to_entries<P: AsRef<Path>>(path: P) -> Vec<[String; 2]> {
	let file = File::open(path).expect("failed to open a file");

	let lines = std::io::BufReader::new(file)
		.lines()
		.collect::<Result<Vec<String>, _>>()
		.unwrap();

	lines
		.into_iter()
		.map(|line| {
			let entry: Vec<_> = line.split(' ').map(String::from).collect();
			entry.try_into().expect("Not exactly 2 words in line of file")
		})
		.collect()
}

struct QosPcrs {
	pcr0: Vec<u8>,
	pcr1: Vec<u8>,
	pcr2: Vec<u8>,
}

fn get_entry(
	entries: &[[String; 2]],
	index: usize,
	expected_label: &str,
) -> Vec<u8> {
	let [value, label] = &entries[index];
	assert_eq!(label, expected_label, "Label of entry does not match");
	qos_hex::decode(&value[..])
		.unwrap_or_else(|_| panic!("Invalid hex for {expected_label}"))
}

fn extract_qos_pcrs<P: AsRef<Path>>(qos_release_dir_path: P) -> QosPcrs {
	let pcr_path = PathBuf::from(qos_release_dir_path.as_ref()).join(PCRS_PATH);

	let entries = lines_to_entries(pcr_path);
	QosPcrs {
		pcr0: get_entry(&entries, 0, "PCR0"),
		pcr1: get_entry(&entries, 1, "PCR1"),
		pcr2: get_entry(&entries, 2, "PCR2"),
	}
}

fn find_pcr3<P: AsRef<Path>>(file_path: P) -> String {
	let file = File::open(file_path).expect("failed to open pcr3 preimage");
	let mut lines = std::io::BufReader::new(file)
		.lines()
		.collect::<Result<Vec<_>, _>>()
		.unwrap();

	lines.remove(0)
}

fn pcr3_from_preimage(role_arn: &str) -> Vec<u8> {
	let preimage = {
		// Pad preimage with 48 bytes
		let mut preimage = [0u8; 48].to_vec();
		preimage.extend_from_slice(role_arn.as_bytes());
		preimage
	};

	sha_384(&preimage).to_vec()
}

fn extract_pcr3<P: AsRef<Path>>(file_path: P) -> Vec<u8> {
	pcr3_from_preimage(&find_pcr3(file_path))
}

fn check_pcr3_preimage_against_manifest(
	pcr3_preimage: &str,
	manifest_pcr3: &[u8],
) -> Result<(), Error> {
	let file_pcr3 = pcr3_from_preimage(pcr3_preimage);
	if file_pcr3 == manifest_pcr3 {
		Ok(())
	} else {
		Err(Error::Pcr3PreimageDoesNotMatchManifest {
			manifest_pcr3: qos_hex::encode(manifest_pcr3),
			file_pcr3: qos_hex::encode(&file_pcr3),
		})
	}
}

fn extract_pivot_hash<P: AsRef<Path>>(file_path: P) -> Vec<u8> {
	let file = File::open(file_path)
		.expect("failed to open qos build fingerprints file");
	let lines = std::io::BufReader::new(file)
		.lines()
		.collect::<Result<Vec<_>, _>>()
		.unwrap();

	qos_hex::decode(&lines[0]).expect("Failed to decode pivot hash as hex")
}

/// Extract the attestation doc from a COSE Sign1 structure. Validates the cert
/// chain and basic semantics.
///
/// # Panics
///
/// Panics if extraction or validation fails.
pub(crate) fn extract_attestation_doc(
	cose_sign1_der: &[u8],
	unsafe_skip_attestation: bool,
	// in seconds since unix epoch
	validation_time_override: Option<u64>,
) -> AttestationDoc {
	if unsafe_skip_attestation {
		unsafe_attestation_doc_from_der(cose_sign1_der)
			.expect("Failed to extract attestation doc")
	} else {
		let validation_time = if let Some(t) = validation_time_override {
			t
		} else {
			std::time::SystemTime::now()
				.duration_since(std::time::UNIX_EPOCH)
				.unwrap()
				.as_secs()
		};

		attestation_doc_from_der(
			cose_sign1_der,
			&cert_from_pem(AWS_ROOT_CERT_PEM)
				.expect("AWS ROOT CERT is not valid PEM"),
			validation_time,
		)
		.expect("Failed to extract and verify attestation doc")
	}
}

/// Get the file name from a path and split on `"."`.
fn split_file_name(p: &Path) -> Vec<String> {
	let file_name =
		p.file_name().map(std::ffi::OsStr::to_string_lossy).unwrap();
	file_name.split('.').map(String::from).collect()
}

/// Write `buf` to the file specified by `path` and write to stdout that
/// `item_name` was written to `path`.
fn write_with_msg(path: &Path, buf: &[u8], item_name: &str) {
	let path_str = path.as_os_str().to_string_lossy();
	fs::write(path, buf).unwrap_or_else(|e| {
		panic!("Failed writing {} to file: {:?}", path_str.clone(), e)
	});
	println!("{item_name} written to: {path_str}");
}

fn write_secret_with_msg(path: &Path, buf: &[u8], item_name: &str) {
	if let Err(refusal) = crate::ram_volume::admit_file(path) {
		let path_str = path.as_os_str().to_string_lossy();
		panic!("Refusing to write {item_name} to {path_str}: {refusal}");
	}
	write_key_file_with_msg(path, buf, item_name);
}

/// Write `buf` to `path` readable by its owner only, wherever `path` is: for
/// a file-held key meant to outlive the session, such as an operator's
/// identity seed.
fn write_key_file_with_msg(path: &Path, buf: &[u8], item_name: &str) {
	use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

	let path_str = path.as_os_str().to_string_lossy();
	fs::OpenOptions::new()
		.write(true)
		.create(true)
		.truncate(true)
		.mode(0o600)
		.open(path)
		.and_then(|mut file| {
			file.set_permissions(fs::Permissions::from_mode(0o600))?;
			file.write_all(buf)
		})
		.unwrap_or_else(|e| {
			panic!("Failed writing {} to file: {:?}", path_str.clone(), e)
		});
	println!("{item_name} written to: {path_str}");
}

struct Prompter<R, W> {
	reader: R,
	writer: W,
}

impl<R, W> Prompter<R, W>
where
	R: BufRead,
	W: Write,
{
	fn prompt(&mut self, question: &str) -> String {
		writeln!(&mut self.writer, "{question}").expect("Unable to write");
		let mut s = String::new();
		let _amt = self.reader.read_line(&mut s).expect("Unable to read");
		s.trim().to_string()
	}

	fn prompt_is_yes(&mut self, question: &str) -> bool {
		// Fixed amount of attempts to avoid a "while true" loop
		let mut attempts = 3;
		// First prompt is the question. Subsequent prompts (if any) are the reminder to answer either yes or no.
		let mut prompt = question;

		while attempts > 0 {
			let answer = self.prompt(prompt);

			if ["yes", "Yes", "YES", "Y", "y"].contains(&answer.as_ref()) {
				return true;
			}

			if ["no", "No", "NO", "N", "n"].contains(&answer.as_ref()) {
				return false;
			}

			attempts -= 1;
			prompt = "Please answer with either \"yes\" (y) or \"no\" (n)";
		}
		false
	}
}

#[cfg(test)]
mod tests {
	use std::vec;

	use qos_core::protocol::{
		QosHash,
		msg::ProtocolMsgEncoding,
		services::boot::{
			Approval, DnsConfig, Manifest, ManifestEnvelope,
			ManifestEnvelopeV2, ManifestSet, ManifestV2, ManifestVersion,
			MemberPubKey, Namespace, NitroConfig, PatchSet, PivotConfig,
			PivotConfigV2, PivotEnv, QuorumMember, RestartPolicy, ShareSet,
			ShareSetV2, VersionedManifest, VersionedManifestEnvelope,
		},
	};
	use qos_hybrid::{TripletKey, TripletPublic};
	use qos_nsm::nitro::{AWS_ROOT_CERT_PEM, cert_from_pem};
	use qos_test_primitives::PathWrapper;

	use super::{
		ExpectedShareSet, Prompter, approve_manifest_human_verifications,
		approve_manifest_programmatic_verifications,
		proxy_re_encrypt_share_human_verifications,
		proxy_re_encrypt_share_programmatic_verifications,
	};

	struct Setup {
		manifest: VersionedManifest,
		manifest_set: ManifestSet,
		share_set: ShareSet,
		pairs: Vec<TripletKey>,
		nitro_config: NitroConfig,
		pivot_hash: Vec<u8>,
		quorum_key: TripletPublic,
		manifest_envelope: VersionedManifestEnvelope,
		patch_set: PatchSet,
	}
	fn setup() -> Setup {
		let pairs: Vec<_> =
			(0..3).map(|_| TripletKey::generate().unwrap()).collect();

		let members: Vec<_> = pairs
			.iter()
			.enumerate()
			.map(|(i, pair)| QuorumMember {
				pub_key: pair.public_key().to_bytes(),
				alias: i.to_string(),
			})
			.collect();
		let patch_members = members
			.iter()
			.cloned()
			.map(|m| MemberPubKey { pub_key: m.pub_key })
			.collect();

		let manifest_set =
			ManifestSet { members: members.clone(), threshold: 2 };
		let share_set = ShareSet { members: members.clone(), threshold: 2 };
		let patch_set = PatchSet { members: patch_members, threshold: 2 };
		let nitro_config = NitroConfig {
			pcr0: vec![1; 42],
			pcr1: vec![2; 42],
			pcr2: vec![3; 42],
			pcr3: vec![4; 42],
			qos_commit: "good-qos-commit".to_string(),
			aws_root_certificate: cert_from_pem(AWS_ROOT_CERT_PEM).unwrap(),
		};
		let pivot_hash = vec![5; 32];
		let quorum_key: TripletPublic =
			TripletKey::generate().unwrap().public_key();

		let manifest_v1 = Manifest {
			namespace: Namespace {
				name: "test-namespace".to_string(),
				nonce: 2,
				quorum_key: quorum_key.to_bytes(),
			},
			pivot: PivotConfig {
				hash: pivot_hash.clone().try_into().unwrap(),
				restart: RestartPolicy::Never,
				args: ["--option1", "argument"]
					.into_iter()
					.map(String::from)
					.collect(),
				..Default::default()
			},
			manifest_set: manifest_set.clone(),
			share_set: share_set.clone(),
			patch_set: patch_set.clone(),
			enclave: nitro_config.clone(),
		};
		let manifest = VersionedManifest::V1(manifest_v1.clone());

		let manifest_envelope =
			VersionedManifestEnvelope::V1(ManifestEnvelope {
				manifest: manifest_v1.clone(),
				manifest_set_approvals: std::iter::zip(
					pairs[..2].iter(),
					members.iter(),
				)
				.map(|(pair, member)| Approval {
					signature: pair.sign(&manifest_v1.qos_hash()).unwrap(),
					member: member.clone(),
				})
				.collect(),
				share_set_approvals: vec![],
			});

		Setup {
			manifest,
			manifest_set,
			share_set,
			pairs,
			nitro_config,
			pivot_hash,
			quorum_key,
			manifest_envelope,
			patch_set,
		}
	}

	/// Return the v1 manifest for tests that intentionally build v1 fixtures.
	///
	/// # Panics
	///
	/// Panics if the fixture is not a v1 manifest.
	fn v1_manifest(manifest: &VersionedManifest) -> &Manifest {
		match manifest {
			VersionedManifest::V1(manifest) => manifest,
			_ => panic!("expected v1 manifest in test setup"),
		}
	}

	/// Build a v2 manifest mirroring the v1 test fixture, with optional DNS
	/// resolver configuration.
	///
	/// # Panics
	///
	/// Panics if the fixture is not a v1 manifest.
	fn v2_manifest_from(
		manifest: &VersionedManifest,
		dns: Option<DnsConfig>,
	) -> VersionedManifest {
		let manifest = v1_manifest(manifest).clone();
		VersionedManifest::V2(ManifestV2 {
			version: ManifestVersion::V2,
			namespace: manifest.namespace,
			pivot: PivotConfigV2 {
				hash: manifest.pivot.hash,
				restart: manifest.pivot.restart,
				bridge_config: manifest.pivot.bridge_config,
				debug_mode: manifest.pivot.debug_mode,
				args: manifest.pivot.args,
				env: PivotEnv::new(),
			},
			manifest_set: (&manifest.manifest_set).try_into().unwrap(),
			share_set: manifest.share_set.try_into().unwrap(),
			enclave: manifest.enclave,
			dns,
			app_key_minter: None,
			no_quorum_key: false,
		})
	}

	/// Return the v1 manifest envelope for tests that intentionally build v1 fixtures.
	///
	/// # Panics
	///
	/// Panics if the fixture is not a v1 manifest envelope.
	fn v1_manifest_envelope(
		envelope: &VersionedManifestEnvelope,
	) -> &ManifestEnvelope {
		match envelope {
			VersionedManifestEnvelope::V1(envelope) => envelope,
			_ => panic!("expected v1 manifest envelope in test setup"),
		}
	}

	/// Return a mutable v1 manifest envelope for tests that intentionally build
	/// v1 fixtures.
	///
	/// # Panics
	///
	/// Panics if the fixture is not a v1 manifest envelope.
	fn v1_manifest_envelope_mut(
		envelope: &mut VersionedManifestEnvelope,
	) -> &mut ManifestEnvelope {
		match envelope {
			VersionedManifestEnvelope::V1(envelope) => envelope,
			_ => panic!("expected v1 manifest envelope in test setup"),
		}
	}

	#[test]
	fn manifest_envelope_protocol_encodings_try_v1_borsh_first() {
		let Setup { manifest_envelope, .. } = setup();
		let manifest =
			v1_manifest_envelope(&manifest_envelope).manifest.clone();

		assert_eq!(
			super::manifest_envelope_protocol_encodings(&manifest_envelope),
			[ProtocolMsgEncoding::Borsh, ProtocolMsgEncoding::Json]
		);

		let v2_envelope = VersionedManifestEnvelope::V2(ManifestEnvelopeV2 {
			manifest: ManifestV2 {
				version: ManifestVersion::V2,
				namespace: manifest.namespace,
				pivot: PivotConfigV2 {
					hash: manifest.pivot.hash,
					restart: manifest.pivot.restart,
					bridge_config: manifest.pivot.bridge_config,
					debug_mode: manifest.pivot.debug_mode,
					args: manifest.pivot.args,
					env: PivotEnv::new(),
				},
				manifest_set: (&manifest.manifest_set).try_into().unwrap(),
				share_set: manifest.share_set.try_into().unwrap(),
				enclave: manifest.enclave,
				dns: None,
				app_key_minter: None,
				no_quorum_key: false,
			},
			manifest_set_approvals: vec![],
			share_set_approvals: vec![],
		});

		assert_eq!(
			super::manifest_envelope_protocol_encodings(&v2_envelope),
			[ProtocolMsgEncoding::Json]
		);
	}

	mod quorum_key_and_share_set {
		use super::*;

		#[test]
		fn a_manifest_without_a_quorum_key_names_none_and_an_empty_share_set() {
			let (quorum_key, share_set) =
				super::super::quorum_key_and_share_set::<&str>(
					true, None, None,
				)
				.unwrap();
			assert!(quorum_key.is_empty());
			assert_eq!(share_set, ShareSetV2::default());
		}

		#[test]
		fn a_manifest_without_a_quorum_key_refuses_one_or_a_share_set() {
			for (quorum_key_path, share_set_dir) in
				[(Some("quorum.pub"), None), (None, Some("share-set"))]
			{
				assert!(matches!(
					super::super::quorum_key_and_share_set(
						true,
						quorum_key_path,
						share_set_dir
					),
					Err(super::super::Error::NoQuorumKeyTakesNoQuorumKeyOrShareSet)
				));
			}
		}

		#[test]
		fn a_manifest_with_a_quorum_key_needs_it_and_its_share_set() {
			for (quorum_key_path, share_set_dir) in [
				(Some("quorum.pub"), None),
				(None, Some("share-set")),
				(None, None),
			] {
				assert!(matches!(
					super::super::quorum_key_and_share_set(
						false,
						quorum_key_path,
						share_set_dir
					),
					Err(super::super::Error::MissingQuorumKeyOrShareSet)
				));
			}
		}
	}

	mod approve_manifest_programmatic_verifications {
		use super::*;

		#[test]
		fn works() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				nitro_config,
				pivot_hash,
				quorum_key,
				patch_set,
				..
			} = setup();

			assert!(approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}

		#[test]
		fn rejects_mismatch_manifest_set() {
			let Setup {
				manifest,
				mut manifest_set,
				share_set,
				nitro_config,
				pivot_hash,
				quorum_key,
				patch_set,
				..
			} = setup();

			manifest_set.members.get_mut(0).unwrap().alias =
				"vape2live".to_string();

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}

		#[test]
		fn rejects_mismatched_share_set() {
			let Setup {
				manifest,
				manifest_set,
				mut share_set,
				patch_set,
				nitro_config,
				pivot_hash,
				quorum_key,
				..
			} = setup();

			share_set.members.get_mut(0).unwrap().alias =
				"vape2live".to_string();

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}

		#[test]
		fn rejects_mismatched_patch_set() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				mut patch_set,
				nitro_config,
				pivot_hash,
				quorum_key,
				..
			} = setup();

			patch_set.members.get_mut(0).unwrap().pub_key = vec![1; 65];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}

		#[test]
		fn rejects_mismatched_pcr0() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				mut nitro_config,
				pivot_hash,
				quorum_key,
				patch_set,
				..
			} = setup();

			nitro_config.pcr0 = vec![42; 42];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}

		#[test]
		fn rejects_mismatched_pcr1() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				patch_set,
				mut nitro_config,
				pivot_hash,
				quorum_key,
				..
			} = setup();

			nitro_config.pcr1 = vec![42; 42];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}

		#[test]
		fn rejects_mismatched_pcr2() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				mut nitro_config,
				pivot_hash,
				quorum_key,
				patch_set,
				..
			} = setup();

			nitro_config.pcr2 = vec![42; 42];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}

		#[test]
		fn rejects_mismatched_pcr3() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				mut nitro_config,
				pivot_hash,
				quorum_key,
				patch_set,
				..
			} = setup();

			nitro_config.pcr3 = vec![42; 42];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}

		#[test]
		fn rejects_mismatched_qos_commit() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				patch_set,
				mut nitro_config,
				pivot_hash,
				quorum_key,
				..
			} = setup();

			nitro_config.qos_commit = "bad qos commit".to_string();

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}

		#[test]
		fn rejects_mismatched_pivot_hash() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				patch_set,
				nitro_config,
				pivot_hash: _,
				quorum_key,
				..
			} = setup();

			let pivot_hash = vec![42; 32];

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}

		#[test]
		fn rejects_mismatched_quorum_key() {
			let Setup {
				manifest,
				manifest_set,
				share_set,
				patch_set,
				nitro_config,
				pivot_hash,
				..
			} = setup();

			let quorum_key: TripletPublic =
				TripletKey::generate().unwrap().public_key();

			assert!(!approve_manifest_programmatic_verifications(
				&manifest,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&ExpectedShareSet::Flat(share_set.clone()),
				Some(&patch_set),
				&nitro_config,
				&pivot_hash,
				&quorum_key.to_bytes(),
			));
		}
	}

	mod approve_manifest_human_verifications {
		use super::*;
		#[test]
		fn human_verification_works() {
			let Setup { manifest, .. } = setup();

			let mut vec_out = Vec::<u8>::new();
			let vec_in = "yes\nyes\nyes\nyes\nyes\nyes\nyes\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));
		}

		#[test]
		fn exits_early_with_bad_namespace_name() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nNo\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[1],
				"Is this the correct namespace name: test-namespace? (y/n)"
			);
		}

		#[test]
		fn exits_early_with_bad_namespace_nonce() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nye".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[2],
				"Is this the correct namespace nonce: 2? (y/n)"
			);
		}

		#[test]
		fn exits_early_with_bad_restart_policy() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nno".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[3],
				"Is this the correct pivot restart policy: RestartPolicy::Never? (y/n)"
			);
		}

		#[test]
		fn exits_early_with_bad_pivot_args() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nyes\nno".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(output[4], "Are these the correct pivot args:");
			assert_eq!(output[5], "[\"--option1\", \"argument\"]?");
			assert_eq!(output[6], "(y/n)");
		}

		#[test]
		fn exits_early_with_bad_manifest_schema_version() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "no\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[0],
				"Is this the correct manifest schema version: v1? (y/n)"
			);
		}

		#[test]
		fn exits_early_with_bad_debug_mode() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nyes\nyes\nno".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[7],
				"Is this the correct pivot debug mode: false? (y/n)"
			);
		}

		#[test]
		fn exits_early_with_bad_bridge_config() {
			let Setup { manifest, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nyes\nyes\nyes\nno".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!super::approve_manifest_human_verifications(
				&manifest,
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.split('\n').collect();

			assert_eq!(
				output[8],
				"Is this the correct pivot bridge configuration:"
			);
			assert_eq!(output[9], "[]?");
			assert_eq!(output[10], "(y/n)");
		}

		#[test]
		fn prompts_each_v2_dns_configuration() {
			for (dns, expected) in [
				(None, "Is this the correct DNS configuration: absent? (y/n)"),
				(
					Some(DnsConfig { resolvers: vec![] }),
					"Is this the correct DNS configuration: configured with no resolvers? (y/n)",
				),
				(
					Some(DnsConfig {
						resolvers: vec!["1.1.1.1".parse().unwrap()],
					}),
					"Are these the correct DNS resolvers:",
				),
			] {
				let Setup { manifest, .. } = setup();
				let manifest = v2_manifest_from(&manifest, dns);

				let mut vec_out: Vec<u8> = vec![];
				let vec_in = "yes\nyes\nyes\nyes\nyes\nyes\nyes\nno".as_bytes();
				let mut prompter =
					Prompter { reader: vec_in, writer: &mut vec_out };

				assert!(!approve_manifest_human_verifications(
					&manifest,
					&mut prompter
				));

				let output = String::from_utf8(vec_out).unwrap();
				let output: Vec<_> = output.split('\n').collect();
				assert_eq!(
					output[0],
					"Is this the correct manifest schema version: v2? (y/n)"
				);
				assert_eq!(output[11], expected);
			}
		}
	}

	mod proxy_re_encrypt_share_programmatic_verifications {
		use super::*;

		#[test]
		fn accepts_valid() {
			let Setup { manifest, manifest_set, share_set, pairs, .. } =
				setup();
			let VersionedManifest::V2(manifest) =
				v2_manifest_from(&manifest, None)
			else {
				panic!("v2_manifest_from makes a v2 manifest");
			};
			let hash = VersionedManifest::V2(manifest.clone()).manifest_hash();
			let manifest_envelope =
				VersionedManifestEnvelope::V2(ManifestEnvelopeV2 {
					manifest,
					manifest_set_approvals: std::iter::zip(
						&pairs[..2],
						&manifest_set.members,
					)
					.map(|(pair, member)| Approval {
						signature: pair.sign(&hash).unwrap(),
						member: member.clone(),
					})
					.collect(),
					share_set_approvals: vec![],
				});

			let member = share_set.members[0].clone();
			assert!(proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&member
			));
		}

		#[test]
		fn rejects_a_v1_manifest_which_has_no_holder_tree() {
			let Setup { manifest_set, share_set, manifest_envelope, .. } =
				setup();
			let member = share_set.members[0].clone();
			assert!(!proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&member
			));
		}

		#[test]
		fn rejects_invalid_approval() {
			let Setup {
				manifest_set, share_set, mut manifest_envelope, ..
			} = setup();

			v1_manifest_envelope_mut(&mut manifest_envelope)
				.manifest_set_approvals
				.get_mut(0)
				.unwrap()
				.signature = vec![0; 32];

			let member = share_set.members[0].clone();
			assert!(!proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&member
			));
		}

		#[test]
		fn rejects_approval_from_member_not_part_of_manifest_set() {
			let Setup {
				manifest_set, share_set, mut manifest_envelope, ..
			} = setup();

			v1_manifest_envelope_mut(&mut manifest_envelope)
				.manifest_set_approvals
				.get_mut(0)
				.unwrap()
				.member
				.alias = "not-a-member".to_string();

			let member = share_set.members[0].clone();
			assert!(!proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&member
			));
		}

		#[test]
		fn rejects_if_not_enough_approvals() {
			let Setup {
				manifest_set, share_set, mut manifest_envelope, ..
			} = setup();

			v1_manifest_envelope_mut(&mut manifest_envelope)
				.manifest_set_approvals
				.pop()
				.unwrap();

			let member = share_set.members[0].clone();
			assert!(!proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&member
			));
		}

		#[test]
		fn rejects_mismatched_manifest_sets() {
			let Setup {
				mut manifest_set, share_set, manifest_envelope, ..
			} = setup();

			manifest_set.members.push(QuorumMember {
				alias: "got what plants need".to_string(),
				pub_key: TripletKey::generate()
					.unwrap()
					.public_key()
					.to_bytes(),
			});

			let member = share_set.members[0].clone();
			assert!(!proxy_re_encrypt_share_programmatic_verifications(
				&manifest_envelope,
				&qos_core::protocol::services::boot::ManifestSetV2::try_from(
					&manifest_set
				)
				.unwrap(),
				&member
			));
		}
	}

	mod proxy_re_encrypt_share_human_verifications {
		use super::*;
		#[test]
		fn accepts_all_yes_responses() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nyes\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));
		}

		#[test]
		fn accepts_with_some_typos_from_operator() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			// Try all the accepted yes variants: y, yes, Yes, and YES!
			let vec_in = "y\nyes\nyea\ntes\nYes\nYES\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.lines().collect();
			assert_eq!(
				output,
				vec![
					"Is this the correct namespace name: test-namespace? (y/n)",
					"Is this the correct namespace nonce: 2? (y/n)",
					"Does this AWS IAM role belong to the intended organization: pr3? (y/n)",
					"Please answer with either \"yes\" (y) or \"no\" (n)",
					"Please answer with either \"yes\" (y) or \"no\" (n)",
					"The following manifest set members approved:",
					"\talias: 0",
					"\talias: 1",
					"Is this ok? (y/n)",
				]
			);
		}

		#[test]
		fn exits_early_bad_namespace_name() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "no\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			assert_eq!(
				&output,
				"Is this the correct namespace name: test-namespace? (y/n)\n"
			);
		}

		#[test]
		fn exits_early_bad_namespace_nonce() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nno\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.lines().collect();
			assert_eq!(
				output.last().unwrap(),
				&"Is this the correct namespace nonce: 2? (y/n)"
			);
		}

		#[test]
		fn exits_early_bad_iam_role() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nNO\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.lines().collect();
			assert_eq!(
				output.last().unwrap(),
				&"Does this AWS IAM role belong to the intended organization: pr3? (y/n)"
			);
		}

		#[test]
		fn exits_early_bad_manifest_set_members() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "yes\nyes\nyes\nno".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.lines().collect();

			assert_eq!(
				output[3],
				"The following manifest set members approved:"
			);
			assert_eq!(output[4], "\talias: 0");
			assert_eq!(output[5], "\talias: 1");
			assert_eq!(output[6], "Is this ok? (y/n)");
			assert_eq!(output.len(), 7);
		}

		#[test]
		fn exits_after_three_hesitations() {
			let Setup { manifest_envelope, .. } = setup();

			let mut vec_out: Vec<u8> = vec![];
			let vec_in = "maybe\ndunno\nunsure\n".as_bytes();

			let mut prompter =
				Prompter { reader: vec_in, writer: &mut vec_out };

			assert!(!proxy_re_encrypt_share_human_verifications(
				&manifest_envelope,
				"pr3",
				&mut prompter
			));

			let output = String::from_utf8(vec_out).unwrap();
			let output: Vec<_> = output.lines().collect();

			assert_eq!(
				output,
				vec![
					"Is this the correct namespace name: test-namespace? (y/n)",
					"Please answer with either \"yes\" (y) or \"no\" (n)",
					"Please answer with either \"yes\" (y) or \"no\" (n)",
				]
			);
		}
	}

	mod pcr3_preimage_verification {
		use super::super::{
			Error, check_pcr3_preimage_against_manifest, pcr3_from_preimage,
		};

		const ROLE_ARN: &str = "arn:aws:iam::123456789012:role/Webserver";
		const EXPECTED_PCR3_HEX: &str = "78fce75db17cd4e0a3fb8dad3ad128ca5e77edbb2b2c7f75329dccd99aa5f6ef4fc1f1a452e315b9e98f9e312e6921e6";

		#[test]
		fn pcr3_from_preimage_derives_expected_pcr3() {
			assert_eq!(
				pcr3_from_preimage(ROLE_ARN),
				qos_hex::decode(EXPECTED_PCR3_HEX).unwrap()
			);
		}

		#[test]
		fn check_pcr3_preimage_against_manifest_enforces_match() {
			let manifest_pcr3 = pcr3_from_preimage(ROLE_ARN);
			assert!(
				check_pcr3_preimage_against_manifest(ROLE_ARN, &manifest_pcr3)
					.is_ok()
			);
			match check_pcr3_preimage_against_manifest(ROLE_ARN, &[4u8; 48]) {
				Err(Error::Pcr3PreimageDoesNotMatchManifest {
					manifest_pcr3,
					file_pcr3,
				}) => {
					assert_eq!(manifest_pcr3, qos_hex::encode(&[4u8; 48]));
					assert_eq!(file_pcr3, EXPECTED_PCR3_HEX);
				}
				other => panic!("unexpected result: {other:?}"),
			}
		}
	}

	mod json_to_borsh {
		use std::fs;

		use borsh::BorshDeserialize;
		use qos_core::protocol::services::boot::{
			ManifestEnvelopeV2, ManifestV2, ManifestVersion, PivotConfigV2,
			PivotEnv,
		};

		use super::*;
		use crate::cli::DisplayType;

		#[test]
		fn converts_manifest_json_to_borsh() {
			let Setup { manifest, .. } = setup();

			let temp_dir = std::env::temp_dir();
			let json_path = temp_dir.join("test_manifest.json");
			let borsh_path = temp_dir.join("test_manifest.borsh");

			// Write manifest as JSON
			let json_bytes = serde_json::to_vec(&manifest).unwrap();
			fs::write(&json_path, &json_bytes).unwrap();

			// Convert to borsh
			super::super::json_to_borsh(
				&DisplayType::Manifest,
				&json_path,
				&borsh_path,
			)
			.unwrap();

			// Read back and verify
			let borsh_bytes = fs::read(&borsh_path).unwrap();
			let decoded = Manifest::try_from_slice(&borsh_bytes).unwrap();
			assert_eq!(decoded, *v1_manifest(&manifest));

			// Cleanup
			let _ = fs::remove_file(&json_path);
			let _ = fs::remove_file(&borsh_path);
		}

		#[test]
		fn converts_manifest_envelope_json_to_borsh() {
			let Setup { manifest_envelope, .. } = setup();

			let temp_dir = std::env::temp_dir();
			let json_path = temp_dir.join("test_manifest_envelope.json");
			let borsh_path = temp_dir.join("test_manifest_envelope.borsh");

			// Write manifest envelope as JSON
			let json_bytes = serde_json::to_vec(&manifest_envelope).unwrap();
			fs::write(&json_path, &json_bytes).unwrap();

			// Convert to borsh
			super::super::json_to_borsh(
				&DisplayType::ManifestEnvelope,
				&json_path,
				&borsh_path,
			)
			.unwrap();

			// Read back and verify
			let borsh_bytes = fs::read(&borsh_path).unwrap();
			let decoded =
				ManifestEnvelope::try_from_slice(&borsh_bytes).unwrap();
			assert_eq!(decoded, *v1_manifest_envelope(&manifest_envelope));

			// Cleanup
			let _ = fs::remove_file(&json_path);
			let _ = fs::remove_file(&borsh_path);
		}

		#[test]
		fn genesis_output_returns_error() {
			let temp_dir = std::env::temp_dir();
			let json_path = temp_dir.join("test_genesis.json");
			let borsh_path = temp_dir.join("test_genesis.borsh");

			// Create a dummy file
			fs::write(&json_path, b"{}").unwrap();

			// Should return an error for GenesisOutput
			let result = super::super::json_to_borsh(
				&DisplayType::GenesisOutput,
				&json_path,
				&borsh_path,
			);
			assert!(result.is_err());

			// Cleanup
			let _ = fs::remove_file(&json_path);
		}

		#[test]
		fn rejects_v2_json_manifest() {
			let Setup { manifest, .. } = setup();
			let manifest = v1_manifest(&manifest).clone();
			let temp_dir = std::env::temp_dir();
			let json_path =
				PathWrapper::from(temp_dir.join("test_manifest_v2.json"));
			let borsh_path =
				PathWrapper::from(temp_dir.join("test_manifest_v2.borsh"));
			let v2 = ManifestV2 {
				version: ManifestVersion::V2,
				namespace: manifest.namespace,
				pivot: PivotConfigV2 {
					hash: manifest.pivot.hash,
					restart: manifest.pivot.restart,
					bridge_config: manifest.pivot.bridge_config,
					debug_mode: manifest.pivot.debug_mode,
					args: manifest.pivot.args,
					env: PivotEnv::new(),
				},
				manifest_set: (&manifest.manifest_set).try_into().unwrap(),
				share_set: manifest.share_set.try_into().unwrap(),
				enclave: manifest.enclave,
				dns: None,
				app_key_minter: None,
				no_quorum_key: false,
			};
			fs::write(&json_path, qos_json::to_vec(&v2).unwrap()).unwrap();

			let result = super::super::json_to_borsh(
				&DisplayType::Manifest,
				&json_path,
				&borsh_path,
			);

			assert!(matches!(
				result,
				Err(super::super::Error::ManifestV2NotConvertibleToBorsh)
			));
		}

		#[test]
		fn rejects_v2_json_manifest_envelope() {
			let Setup { manifest_envelope, .. } = setup();
			let manifest_envelope = v1_manifest_envelope(&manifest_envelope);
			let manifest = manifest_envelope.manifest.clone();
			let temp_dir = std::env::temp_dir();
			let json_path = PathWrapper::from(
				temp_dir.join("test_manifest_envelope_v2.json"),
			);
			let borsh_path = PathWrapper::from(
				temp_dir.join("test_manifest_envelope_v2.borsh"),
			);
			let v2_manifest = ManifestV2 {
				version: ManifestVersion::V2,
				namespace: manifest.namespace,
				pivot: PivotConfigV2 {
					hash: manifest.pivot.hash,
					restart: manifest.pivot.restart,
					bridge_config: manifest.pivot.bridge_config,
					debug_mode: manifest.pivot.debug_mode,
					args: manifest.pivot.args,
					env: PivotEnv::new(),
				},
				manifest_set: (&manifest.manifest_set).try_into().unwrap(),
				share_set: manifest.share_set.try_into().unwrap(),
				enclave: manifest.enclave,
				dns: None,
				app_key_minter: None,
				no_quorum_key: false,
			};
			let v2_envelope = ManifestEnvelopeV2 {
				manifest: v2_manifest,
				manifest_set_approvals: manifest_envelope
					.manifest_set_approvals
					.clone(),
				share_set_approvals: manifest_envelope
					.share_set_approvals
					.clone(),
			};
			fs::write(&json_path, qos_json::to_vec(&v2_envelope).unwrap())
				.unwrap();

			let result = super::super::json_to_borsh(
				&DisplayType::ManifestEnvelope,
				&json_path,
				&borsh_path,
			);

			assert!(matches!(
				result,
				Err(super::super::Error::ManifestV2NotConvertibleToBorsh)
			));
		}
	}

	#[test]
	fn find_file_paths_ignores_dot_underscore_files() {
		let dir = std::env::temp_dir().join("find_file_paths_dot_underscore");
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();

		// Create a normal file and a macOS dot-underscore resource fork file
		std::fs::write(dir.join("alice.pub"), b"key").unwrap();
		std::fs::write(dir.join("._alice.pub"), b"junk").unwrap();

		let paths = super::find_file_paths(&dir);
		let names: Vec<_> = paths
			.iter()
			.map(|p| p.file_name().unwrap().to_str().unwrap())
			.collect();

		assert_eq!(names, vec!["alice.pub"]);

		let _ = std::fs::remove_dir_all(&dir);
	}

	mod share_set_dir {
		use std::path::{Path, PathBuf};

		use qos_core::protocol::services::{
			boot::{QuorumMember, ShareGroup},
			genesis::GenesisSet,
		};
		use qos_hybrid::{TripletKey, TripletPublic};

		use super::super::get_genesis_set;

		struct Dir(PathBuf);

		impl Dir {
			fn new(name: &str) -> Self {
				let dir = std::env::temp_dir().join(name);
				let _ = std::fs::remove_dir_all(&dir);
				std::fs::create_dir_all(&dir).unwrap();
				Self(dir)
			}

			fn threshold(&self, name: &str, threshold: u32) {
				std::fs::write(self.0.join(name), threshold.to_string())
					.unwrap();
			}

			/// Write `<file_name>.pub` and return the member it should read as.
			fn member(&self, file_name: &str, alias: &str) -> QuorumMember {
				let public = TripletKey::generate().unwrap().public_key();
				public
					.to_hex_file(self.0.join(format!("{file_name}.pub")))
					.unwrap();
				QuorumMember {
					alias: alias.to_string(),
					pub_key: TripletPublic::from_hex_file(
						self.0.join(format!("{file_name}.pub")),
					)
					.unwrap()
					.to_bytes(),
				}
			}

			fn path(&self) -> &Path {
				&self.0
			}
		}

		impl Drop for Dir {
			fn drop(&mut self) {
				let _ = std::fs::remove_dir_all(&self.0);
			}
		}

		#[test]
		fn a_manifest_set_directory_reads_as_a_tree_or_flat() {
			use qos_core::protocol::services::boot::{
				MemberDigest, ShareHolderNode,
			};

			use super::super::get_manifest_holders;

			let tree = Dir::new("manifest_set_dir_tree");
			tree.threshold("quorum_threshold", 2);
			tree.threshold("umbra.quorum_threshold", 2);
			tree.threshold("external.quorum_threshold", 1);
			let u0 = tree.member("umbra.u0", "u0");
			let u1 = tree.member("umbra.u1", "u1");
			let e0 = tree.member("external.e0", "e0");
			let set = get_manifest_holders(tree.path());
			assert_eq!(set.threshold, 2);
			assert!(set.members.is_empty());
			assert_eq!(
				set.groups.iter().map(|g| g.alias.as_str()).collect::<Vec<_>>(),
				["external", "umbra"]
			);
			assert!(set.is_satisfied_by_members([&u0, &u1, &e0]).unwrap());
			assert!(!set.is_satisfied_by_members([&u0, &u1]).unwrap());

			let flat = Dir::new("manifest_set_dir_flat");
			flat.threshold("quorum_threshold", 1);
			let only = flat.member("p1", "p1");
			let set = get_manifest_holders(flat.path());
			assert_eq!(set.threshold, 1);
			assert!(set.groups.is_empty());
			assert_eq!(
				set.members,
				vec![MemberDigest::from_member(&only).unwrap()]
			);
		}

		#[test]
		fn a_flat_directory_reads_as_before() {
			let dir = Dir::new("share_set_dir_flat");
			dir.threshold("quorum_threshold", 2);
			let alice = dir.member("alice", "alice");
			// Anything between the alias and `.pub` is ignored, as it always was.
			let bob = dir.member("bob.share", "bob");
			assert_eq!(
				get_genesis_set(dir.path()),
				GenesisSet {
					threshold: 2,
					members: vec![alice, bob],
					groups: vec![]
				}
			);
		}

		#[test]
		fn file_names_carry_the_group_path() {
			let dir = Dir::new("share_set_dir_tree");
			dir.threshold("quorum_threshold", 2);
			dir.threshold("umbra.quorum_threshold", 2);
			dir.threshold("external.quorum_threshold", 1);
			dir.threshold("external.team1.quorum_threshold", 1);
			let lead = dir.member("lead", "lead");
			let u0 = dir.member("umbra.u0", "u0");
			let u1 = dir.member("umbra.u1", "u1");
			let e0 = dir.member("external.e0", "e0");
			let c0 = dir.member("external.team1.c0", "c0");

			let expected = GenesisSet {
				threshold: 2,
				members: vec![lead],
				groups: vec![
					ShareGroup {
						alias: "external".to_string(),
						threshold: 1,
						members: vec![e0],
						groups: vec![ShareGroup {
							alias: "team1".to_string(),
							threshold: 1,
							members: vec![c0],
							groups: vec![],
						}],
					},
					ShareGroup {
						alias: "umbra".to_string(),
						threshold: 2,
						members: vec![u0, u1],
						groups: vec![],
					},
				],
			};
			assert_eq!(get_genesis_set(dir.path()), expected);
			assert_eq!(
				get_genesis_set(dir.path()),
				GenesisSet {
					members: expected.members,
					threshold: expected.threshold,
					groups: expected.groups,
				}
			);
		}

		#[test]
		#[should_panic(expected = "undeclared share group umbra")]
		fn a_member_of_an_undeclared_group_panics() {
			let dir = Dir::new("share_set_dir_undeclared_group");
			dir.threshold("quorum_threshold", 1);
			dir.threshold("external.quorum_threshold", 1);
			dir.member("external.e0", "e0");
			dir.member("umbra.u0", "u0");
			get_genesis_set(dir.path());
		}

		#[test]
		#[should_panic(expected = "sits in an undeclared group")]
		fn a_group_in_an_undeclared_parent_panics() {
			let dir = Dir::new("share_set_dir_undeclared_parent");
			dir.threshold("quorum_threshold", 1);
			dir.threshold("external.team1.quorum_threshold", 1);
			dir.member("external.team1.c0", "c0");
			get_genesis_set(dir.path());
		}

		#[test]
		fn after_reshare_takes_only_the_expected_key_and_tree() {
			use qos_core::protocol::services::{
				envelope::{encode_shard, seal_quorum_key},
				genesis::GenesisMemberOutput,
				reshare::ReshareOutput,
			};

			use qos_core::protocol::services::boot::{
				ShareHolderNode, ShareNode,
			};
			use qos_crypto::sha_512;

			use super::super::{
				AfterGenesisArgs, AfterReshareArgs, Error, PairOrYubi,
				RESHARE_OUTPUT_FILE, after_reshare,
			};

			let dir = Dir::new("after_reshare_checks");
			let set_dir = dir.path().join("set");
			let other_set_dir = dir.path().join("other");
			let namespace_dir = dir.path().join("namespace");
			for path in [&set_dir, &other_set_dir, &namespace_dir] {
				std::fs::create_dir_all(path).unwrap();
			}
			let holder = TripletKey::generate().unwrap();
			for path in [&set_dir, &other_set_dir] {
				std::fs::write(path.join("quorum_threshold"), "1").unwrap();
				holder.public_key().to_hex_file(path.join("u0.pub")).unwrap();
			}
			TripletKey::generate()
				.unwrap()
				.public_key()
				.to_hex_file(other_set_dir.join("e0.pub"))
				.unwrap();

			let set = get_genesis_set(&set_dir);
			let holders = set.holder_set().unwrap();
			let quorum = TripletKey::generate().unwrap();
			let quorum_key = quorum.public_key().to_bytes();
			let (envelope, shards) = seal_quorum_key(
				quorum.to_master_seed(),
				&quorum_key,
				&holders.tree().unwrap(),
			)
			.unwrap();
			let member = set.members[0].clone();
			let path = holders.locate(&member).unwrap().unwrap();
			let encoded = encode_shard(&envelope.deal_id, &shards[&path]);
			let output = ReshareOutput {
				set: set.clone(),
				quorum_key,
				member_outputs: vec![GenesisMemberOutput {
					share_set_member: member,
					encrypted_shard: holder
						.public_key()
						.encrypt(&encoded)
						.unwrap(),
					shard_hash: sha_512(&encoded),
				}],
				envelope: envelope.encode(),
			};
			std::fs::write(
				namespace_dir.join(RESHARE_OUTPUT_FILE),
				borsh::to_vec(&output).unwrap(),
			)
			.unwrap();
			let quorum_key_path = dir.path().join("quorum_key.pub");
			quorum.public_key().to_hex_file(&quorum_key_path).unwrap();
			let other_key_path = dir.path().join("other_key.pub");
			TripletKey::generate()
				.unwrap()
				.public_key()
				.to_hex_file(&other_key_path)
				.unwrap();

			let run = |quorum_key_path: &Path, share_set_dir: &Path| {
				after_reshare(AfterReshareArgs {
					holder: AfterGenesisArgs {
						pair: PairOrYubi::Pair(holder.clone()),
						share_path: dir.path().join("u0.share"),
						alias: "u0".to_string(),
						namespace_dir: namespace_dir.clone(),
						qos_release_dir_path: dir.path().to_path_buf(),
						pcr3_preimage_path: dir.path().join("pcr3"),
						unsafe_skip_attestation: true,
						validation_time_override: None,
					},
					quorum_key_path: quorum_key_path.to_path_buf(),
					share_set_dir: share_set_dir.to_path_buf(),
				})
			};
			assert!(matches!(
				run(&other_key_path, &set_dir),
				Err(Error::ReshareOutputNotForQuorumKey)
			));
			assert!(matches!(
				run(&quorum_key_path, &other_set_dir),
				Err(Error::ReshareOutputNotForShareSet)
			));
			assert!(!dir.path().join("u0.share").exists());
			run(&quorum_key_path, &set_dir).unwrap();
			assert!(dir.path().join("u0.share.envelope").exists());
		}

		#[test]
		fn an_approve_reshare_signature_verifies_over_the_enclaves_digest() {
			use qos_core::protocol::services::{
				boot::{
					Approval, ManifestBuilder, ManifestSet, Namespace,
					NitroConfig, ShareNode, ShareSetV2,
				},
				reshare::reshare_digest,
			};

			use super::super::{
				ApproveReshareArgs, PairOrYubi, approve_reshare,
			};

			let dir = Dir::new("approve_reshare_digest");
			dir.threshold("quorum_threshold", 1);
			dir.member("u0", "u0");
			dir.member("e0", "e0");
			let manifest = ManifestBuilder::v2()
				.namespace(Namespace {
					nonce: 1,
					name: "reshare".to_string(),
					quorum_key: vec![],
				})
				.pivot_hash([0; 32])
				.manifest_set(ManifestSet { threshold: 1, members: vec![] })
				.share_holders(ShareSetV2::default())
				.no_quorum_key()
				.enclave(NitroConfig::default())
				.build()
				.unwrap();
			let manifest_path = dir.path().join("manifest");
			std::fs::write(
				&manifest_path,
				qos_json::to_vec(&manifest).unwrap(),
			)
			.unwrap();
			let approval_path = dir.path().join("reshare.approval");
			let signer = TripletKey::generate().unwrap();

			approve_reshare(ApproveReshareArgs {
				pair: PairOrYubi::Pair(signer.clone()),
				alias: "u0".to_string(),
				manifest_path: manifest_path.clone(),
				share_set_dir: dir.path().to_path_buf(),
				approval_path: approval_path.clone(),
			})
			.unwrap();

			let approval: Approval =
				serde_json::from_slice(&std::fs::read(&approval_path).unwrap())
					.unwrap();
			let new_holders = get_genesis_set(dir.path()).holder_set().unwrap();
			let digest =
				reshare_digest(&manifest.manifest_hash(), &new_holders)
					.unwrap();
			signer.public_key().verify(&digest, &approval.signature).unwrap();
		}
	}
}
