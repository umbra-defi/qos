//! The services involved in the key forwarding flow.

use aws_nitro_enclaves_nsm_api::api::AttestationDoc;
use borsh::{BorshDeserialize, BorshSerialize};
use qos_hybrid::{PairPublic, SigningPurpose, TripletKey, TripletPublic};
use qos_nsm::{nitro::attestation_doc_from_der, types::NsmResponse};
use serde::{Deserialize, Serialize};

use crate::protocol::{
	ProtocolError, ProtocolState,
	services::{
		app_key::{Settled, seal_app_key, settle_quorum_key},
		boot::{
			ShareHolderNode, VersionedManifestEnvelope,
			manifest::canonical_json_hash, put_manifest_and_pivot,
		},
	},
};

/// An encrypted quorum key along with a signature over the encrypted payload
/// from the sender, and the app key when the sender runs the same manifest.
#[derive(BorshDeserialize, BorshSerialize, Serialize, Deserialize)]
pub struct EncryptedQuorumKey {
	/// The encrypted payload: a quorum key
	#[serde(with = "qos_hex::serde")]
	pub encrypted_quorum_key: Vec<u8>,
	/// Signature over the encrypted quorum key
	#[serde(with = "qos_hex::serde")]
	pub signature: Vec<u8>,
	/// The app key's master seed encrypted to the recipient's setup
	/// Ephemeral Key, present only when both enclaves run the same manifest.
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		with = "qos_hex::serde::option"
	)]
	pub encrypted_app_key: Option<Vec<u8>>,
	/// The sender's COSE Sign1 attestation document, whose `user_data` is
	/// [`super::app_key::app_key_transfer_user_data`] over
	/// `encrypted_app_key`.
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		with = "qos_hex::serde::option"
	)]
	pub app_key_attestation_doc: Option<Vec<u8>>,
}

pub(in crate::protocol) fn inject_key(
	state: &mut ProtocolState,
	EncryptedQuorumKey {
		encrypted_quorum_key,
		signature,
		encrypted_app_key,
		app_key_attestation_doc,
	}: EncryptedQuorumKey,
) -> Result<Settled, ProtocolError> {
	let manifest_envelope = state.handles.get_manifest_envelope()?;
	let manifest = manifest_envelope.manifest();

	// 1. Verify the signature over the `encrypted_quorum_key` against the
	// Quorum Key specified in the New Manifest.
	let quorum_public =
		TripletPublic::from_bytes(&manifest.namespace().quorum_key)?;
	quorum_public
		.verify_for(
			SigningPurpose::QuorumKeyForward,
			&encrypted_quorum_key,
			&signature,
		)
		.map_err(|_| ProtocolError::InvalidEncryptedQuorumKeySignature)?;

	// 2. Decrypt the encrypted Quorum Key in the request with the Ephemeral
	// Key.
	let quorum_master_seed: zeroize::Zeroizing<
		[u8; qos_hybrid::MASTER_SEED_LEN],
	> = {
		let ephemeral_pair = state.handles.get_ephemeral_key()?;
		let bytes = ephemeral_pair.decrypt(&encrypted_quorum_key)?;
		zeroize::Zeroizing::new(
			bytes[..]
				.try_into()
				.map_err(|_| ProtocolError::EncryptedQuorumKeyInvalidLen)?,
		)
	};

	// 3. Check that the decrypted Quorum Key public key matches the one
	// specified in the New Manifest.
	let decrypted_quorum_pair =
		TripletKey::from_master_seed(&quorum_master_seed)
			.map_err(|_| ProtocolError::InvalidQuorumSecret)?;
	if decrypted_quorum_pair.public_key() != quorum_public {
		return Err(ProtocolError::WrongQuorumKey);
	}

	// 4. Finish with the app key the sender forwarded, or wait for one when
	// the manifest names a minter and the sender runs another manifest. The
	// pivot starts once the Quorum Key file is written.
	// (see `src/qos_core/src/reaper.rs`: we loop until the quorum key file exists)
	let forwarded = match (encrypted_app_key, app_key_attestation_doc) {
		(Some(encrypted), Some(doc)) => Some((encrypted, doc)),
		(None, None) => None,
		_ => return Err(ProtocolError::AppKeyTransferIncomplete),
	};
	settle_quorum_key(state, decrypted_quorum_pair, forwarded)
}

pub(in crate::protocol) fn boot_key_forward(
	state: &mut ProtocolState,
	manifest_envelope: impl Into<VersionedManifestEnvelope>,
	pivot: &[u8],
) -> Result<(NsmResponse, Vec<u8>), ProtocolError> {
	let manifest_envelope = manifest_envelope.into();
	if manifest_envelope.no_quorum_key() {
		return Err(ProtocolError::NoQuorumKeyToForward);
	}
	put_manifest_and_pivot(state, &manifest_envelope, pivot)
}

pub(in crate::protocol) fn export_key(
	state: &mut ProtocolState,
	new_manifest_envelope: impl Into<VersionedManifestEnvelope>,
	cose_sign1_attestation_document: &[u8],
	ephemeral_public_key: &[u8],
) -> Result<EncryptedQuorumKey, ProtocolError> {
	let new_manifest_envelope = new_manifest_envelope.into();
	// 1. Check the basic validity of the attestation doc (cert chain etc).
	// Ensures that the attestation document is actually from an AWS controlled
	// NSM module and the document's timestamp was recent.
	let attestation_doc = verify_and_extract_attestation_doc_from_der(
		cose_sign1_attestation_document,
		&*state.attestor,
	)?;

	export_key_internal(
		state,
		&new_manifest_envelope,
		&attestation_doc,
		ephemeral_public_key,
	)
}

/// Parse the full ephemeral key the New Node sent and check that the
/// attestation document's `public_key` field holds its attestation binding.
pub(in crate::protocol) fn attested_ephemeral_key(
	attestation_doc: &AttestationDoc,
	ephemeral_public_key: &[u8],
) -> Result<PairPublic, ProtocolError> {
	let attested_binding = attestation_doc
		.public_key
		.as_ref()
		.ok_or(ProtocolError::MissingEphemeralKey)?;
	let eph_key = PairPublic::from_bytes(ephemeral_public_key)
		.map_err(|_| ProtocolError::InvalidEphemeralKey)?;
	if eph_key.attestation_binding().as_slice() != attested_binding.as_slice() {
		return Err(ProtocolError::EphemeralKeyNotAttested);
	}

	Ok(eph_key)
}

// Primary logic of `export_key` pulled out so it can be unit tested.
fn export_key_internal(
	state: &mut ProtocolState,
	new_manifest_envelope: impl Into<VersionedManifestEnvelope>,
	attestation_doc: &AttestationDoc,
	ephemeral_public_key: &[u8],
) -> Result<EncryptedQuorumKey, ProtocolError> {
	let new_manifest_envelope = new_manifest_envelope.into();
	let old_manifest_envelope = state.handles.get_manifest_envelope()?;
	// steps 2 through 9
	validate_manifest(
		&new_manifest_envelope,
		&old_manifest_envelope,
		attestation_doc,
	)?;

	let eph_key =
		attested_ephemeral_key(attestation_doc, ephemeral_public_key)?;

	let quorum_key = state.handles.get_quorum_key()?;
	// 10. Return the Quorum Key encrypted to the New Node's Ephemeral Key,
	// whose attestation binding is in the attestation document, and a
	// signature over the encrypted payload. The Original Node uses its Quorum
	// Key to create the signature.
	let encrypted_quorum_key =
		eph_key.encrypt(&quorum_key.to_master_seed()[..])?;
	let signature = quorum_key
		.sign_for(SigningPurpose::QuorumKeyForward, &encrypted_quorum_key)?;

	// 11. When the New Node boots this node's manifest and the manifest has an
	// app key, also seal the app key to its Ephemeral Key, and attest the exact
	// ciphertext so the New Node can tell it came from an enclave of its
	// manifest.
	let (encrypted_app_key, app_key_attestation_doc) = if new_manifest_envelope
		.manifest_hash()
		== old_manifest_envelope.manifest_hash()
		&& old_manifest_envelope.app_key_minter().is_some()
	{
		let (encrypted, doc) = seal_app_key(state, &eph_key)?;
		(Some(encrypted), Some(doc))
	} else {
		(None, None)
	};

	Ok(EncryptedQuorumKey {
		encrypted_quorum_key,
		signature,
		encrypted_app_key,
		app_key_attestation_doc,
	})
}

/// Manifest validation logic. Extracted to make unit testing easier.
fn validate_manifest(
	new_manifest_envelope: impl Into<VersionedManifestEnvelope>,
	old_manifest_envelope: impl Into<VersionedManifestEnvelope>,
	attestation_doc: &AttestationDoc,
) -> Result<(), ProtocolError> {
	let new_manifest_envelope = new_manifest_envelope.into();
	let old_manifest_envelope = old_manifest_envelope.into();
	// 2. Check the signatures over the New Manifest. Ensures that K Manifest
	// Set Members approved the New Manifest.
	new_manifest_envelope.check_approvals()?;

	if !new_manifest_envelope.share_set_approvals().is_empty() {
		return Err(ProtocolError::BadShareSetApprovals);
	}

	let new_manifest = new_manifest_envelope.manifest();
	let old_manifest = old_manifest_envelope.manifest();

	// 3. Check that the Quorum Key of the Local Manifest matches the Quorum Key
	// of the New Manifest. This ensures the request is for the correct Quorum
	// Key.
	if old_manifest.namespace().quorum_key
		!= new_manifest.namespace().quorum_key
	{
		return Err(ProtocolError::DifferentQuorumKey {
			expected: qos_hex::encode(&old_manifest.namespace().quorum_key),
			actual: qos_hex::encode(&new_manifest.namespace().quorum_key),
		});
	}

	// 4. Check that the Manifest Set of the New Manifest matches the Manifest
	// Set of the Local Manifest. Ensures that the signatures are from a trusted
	// Manifest Set. Note that there is still a vulnerability here if we have
	// try to retire a Manifest Set because a critical threshold of it was
	// compromised - that malicious Manifest Set could boot off of an Original
	// Node - thus it's important to retire all Original Nodes ASAP that use
	// compromised Manifest Sets.
	{
		// The tree's digest covers every threshold and key digest, not aliases.
		let old_set = old_manifest.manifest_set()?.normalised();
		let new_set = new_manifest.manifest_set()?.normalised();
		if old_set.tree()?.digest() != new_set.tree()?.digest() {
			return Err(ProtocolError::DifferentManifestSet {
				expected: qos_hex::encode(&canonical_json_hash(&old_set)),
				actual: qos_hex::encode(&canonical_json_hash(&new_set)),
			});
		}
	}

	// 4b. Check that the New Manifest names the Share Set of the Local Manifest
	// exactly: every holder, alias and position, every threshold and the
	// envelope digest. Genesis deals a quorum key's envelope once, so its
	// holders are permanent, and a manifest naming any others would claim a
	// custody no shard backs.
	if old_manifest.share_set() != new_manifest.share_set() {
		return Err(ProtocolError::DifferentShareSet {
			expected: qos_hex::encode(&canonical_json_hash(
				&old_manifest.share_set(),
			)),
			actual: qos_hex::encode(&canonical_json_hash(
				&new_manifest.share_set(),
			)),
		});
	}

	// 5. Check that the Namespace of the Local Manifest matches the namespace
	// of the New Manifest. Namespaces are a social construct, but we only want
	// to allow forwarding a Quorum Key to Nodes in the same Namespace to help
	// ensure that the nonce is not abused.
	if old_manifest.namespace().name != new_manifest.namespace().name {
		return Err(ProtocolError::DifferentNamespaceName {
			expected: old_manifest.namespace().name.clone(),
			actual: new_manifest.namespace().name.clone(),
		});
	}

	// 6. Check that the nonce of the New Manifest is greater than or equal to
	// the nonce of the Local Manifest. If they have the same nonce, we check
	// that the Local Manifest has the same hash as an extra measure. Note that
	// while the nonce is verified programmatically in this routine, its
	// maintenance relative to other manifests in the namespace is a social
	// coordination problem and is meant to be solved by the Manifest Set
	// Members approving the manifest. In other words, we rely on the Manifest
	// Set Members to correctly increment the nonce when any change is made to
	// the latest manifest for a namespace.
	if old_manifest.namespace().nonce > new_manifest.namespace().nonce {
		return Err(ProtocolError::LowNonce {
			expected: old_manifest.namespace().nonce,
			actual: new_manifest.namespace().nonce,
		});
	} else if old_manifest.namespace().nonce == new_manifest.namespace().nonce
		&& old_manifest.manifest_hash() != new_manifest.manifest_hash()
	{
		return Err(ProtocolError::DifferentManifest {
			expected: qos_hex::encode(&old_manifest.manifest_hash()),
			actual: qos_hex::encode(&new_manifest.manifest_hash()),
		});
	}

	// 7. Verify the setup attestation against the New Manifest.
	// This checks that the new manifest hash is in `user_data`, PCR0 through
	// PCR3 match the New Manifest, every release-pinned PCR is present, and
	// PCR16 matches the setup manifest/key commitment for the attested public
	// key. This ensures the New Manifest was used against a Nitro enclave
	// booted with the intended version of QOS. Note that we assume the values
	// for PCR{0, 1, 2} correspond to a desired version of QOS because the
	// Manifest Set Members had K approvals.
	qos_nsm::nitro::verify_attestation_doc_against_manifest_setup(
		attestation_doc,
		qos_nsm::nitro::ManifestAttestationInput {
			manifest_hash: &new_manifest.manifest_hash(),
			pcr0: &new_manifest.enclave().pcr0,
			pcr1: &new_manifest.enclave().pcr1,
			pcr2: &new_manifest.enclave().pcr2,
			pcr3: &new_manifest.enclave().pcr3,
		},
	)?;

	// 9. Check that PCR3 in the New Manifest is in the Local Manifests. PCR3 is
	// the IAM role assigned to the EC2 host of the enclave. An IAM role
	// contains an AWS organization's unique ID. By only using the approved PCR3
	// value we ensure that we only ever send the Quorum Key to an enclave that
	// is controlled by the operator, not an enclave that some malicious entity
	// runs that otherwise configured identically to one of the operator's
	// enclaves.
	if old_manifest.enclave().pcr3 != new_manifest.enclave().pcr3 {
		return Err(ProtocolError::DifferentPcr3 {
			expected: qos_hex::encode(&old_manifest.enclave().pcr3),
			actual: qos_hex::encode(&new_manifest.enclave().pcr3),
		});
	}

	Ok(())
}

pub(in crate::protocol) fn verify_and_extract_attestation_doc_from_der(
	cose_sign1_der: &[u8],
	nsm: &dyn qos_nsm::NsmProvider,
) -> Result<AttestationDoc, ProtocolError> {
	let current_time_milliseconds = nsm.timestamp_ms()?;
	let current_time_seconds = current_time_milliseconds / 1_000;
	// The trust anchor follows the NSM provider: the AWS Nitro root CA in
	// production, or the mock root CA when running with a mock provider.
	let der_cert = nsm.attestation_root_ca_der();
	attestation_doc_from_der(cose_sign1_der, &der_cert, current_time_seconds)
		.map_err(Into::into)
}

#[cfg(test)]
pub(super) mod test {
	use std::collections::BTreeMap;

	use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Digest};
	use qos_crypto::sha_256;
	use qos_hybrid::{PairKey, SigningPurpose, TripletKey};
	use qos_nsm::{
		NsmProvider,
		mock::MockNsm,
		nitro,
		types::{NsmRequest, NsmResponse},
	};
	use qos_test_primitives::PathWrapper;
	use serde_bytes::ByteBuf;

	use super::{
		boot_key_forward, export_key, export_key_internal, validate_manifest,
	};
	use crate::{
		handles::Handles,
		protocol::{
			ProtocolError, ProtocolPhase, ProtocolState, QosHash,
			services::{
				app_key::Settled,
				boot::{
					Approval, Manifest, ManifestEnvelope, ManifestSet,
					Namespace, NitroConfig, PivotConfig, QuorumMember,
					RestartPolicy, ShareSet,
				},
				key::{EncryptedQuorumKey, inject_key},
			},
		},
	};

	pub(in crate::protocol::services) struct TestArgs {
		pub(in crate::protocol::services) manifest_envelope: ManifestEnvelope,
		pub(in crate::protocol::services) members_with_keys:
			Vec<(TripletKey, QuorumMember)>,
		pub(in crate::protocol::services) att_doc: AttestationDoc,
		pub(in crate::protocol::services) eph_pair: PairKey,
		pub(in crate::protocol::services) quorum_pair: TripletKey,
		pub(in crate::protocol::services) pivot: Vec<u8>,
	}

	#[allow(clippy::too_many_lines)]
	pub(in crate::protocol::services) fn get_test_args() -> TestArgs {
		let quorum_pair = TripletKey::generate().unwrap();
		let member1_pair = TripletKey::generate().unwrap();
		let member2_pair = TripletKey::generate().unwrap();
		let member3_pair = TripletKey::generate().unwrap();

		let pivot = b"this is a pivot binary".to_vec();

		let quorum_members = vec![
			QuorumMember {
				alias: "member1".to_string(),
				pub_key: member1_pair.public_key().to_bytes(),
			},
			QuorumMember {
				alias: "member2".to_string(),
				pub_key: member2_pair.public_key().to_bytes(),
			},
			QuorumMember {
				alias: "member3".to_string(),
				pub_key: member3_pair.public_key().to_bytes(),
			},
		];

		let members_with_keys = vec![
			(member1_pair, quorum_members.first().unwrap().clone()),
			(member2_pair, quorum_members.get(1).unwrap().clone()),
			(member3_pair, quorum_members.get(2).unwrap().clone()),
		];

		let pcr0 = vec![4; 32];
		let pcr1 = vec![3; 32];
		let pcr2 = vec![2; 32];
		let pcr3 = vec![1; 32];
		let manifest = Manifest {
			namespace: Namespace {
				nonce: 420,
				name: "mock namespace".to_string(),
				quorum_key: quorum_pair.public_key().to_bytes(),
			},
			enclave: NitroConfig {
				pcr0: pcr0.clone(),
				pcr1: pcr1.clone(),
				pcr2: pcr2.clone(),
				pcr3: pcr3.clone(),
				aws_root_certificate: b"mock cert".to_vec(),
				qos_commit: "mock qos commit".to_string(),
			},
			pivot: PivotConfig {
				hash: sha_256(&pivot),
				restart: RestartPolicy::Always,
				args: vec![],
				..Default::default()
			},
			manifest_set: ManifestSet { threshold: 2, members: quorum_members },
			share_set: ShareSet { threshold: 2, members: vec![] },
			..Default::default()
		};

		let manifest_set_approvals = (0..2)
			.map(|i| {
				let (pair, member) = &members_with_keys[i];
				Approval {
					signature: pair
						.sign_for(
							SigningPurpose::ManifestApproval,
							&manifest.qos_hash(),
						)
						.unwrap(),
					member: member.clone(),
				}
			})
			.collect();

		let eph_pair = PairKey::generate().unwrap();
		let eph_binding = eph_pair.public_key().attestation_binding().to_vec();

		let mut pcr_map = BTreeMap::new();
		for idx in 0..nitro::ATTESTABLE_PCR_COUNT {
			pcr_map.insert(
				usize::from(idx),
				ByteBuf::from(vec![0u8; nitro::PCR_SHA384_LEN]),
			);
		}
		pcr_map.insert(0, ByteBuf::from(pcr0));
		pcr_map.insert(1, ByteBuf::from(pcr1));
		pcr_map.insert(2, ByteBuf::from(pcr2));
		pcr_map.insert(3, ByteBuf::from(pcr3));
		pcr_map.insert(
			usize::from(nitro::SETUP_MANIFEST_COMMITMENT_PCR_INDEX),
			ByteBuf::from(
				nitro::expected_manifest_commitment_pcr::<nitro::Setup>(
					&manifest.qos_hash(),
					&eph_binding,
				)
				.unwrap()
				.to_vec(),
			),
		);

		let att_doc = AttestationDoc {
			module_id: String::default(),
			cabundle: Vec::default(),
			pcrs: pcr_map,
			timestamp: u64::default(),
			nonce: None,
			public_key: Some(ByteBuf::from(eph_binding)),
			user_data: Some(ByteBuf::from(manifest.qos_hash())),
			digest: Digest::SHA384,
			certificate: ByteBuf::default(),
		};

		let manifest_envelope = ManifestEnvelope {
			manifest,
			manifest_set_approvals,
			share_set_approvals: Vec::default(),
		};

		TestArgs {
			manifest_envelope,
			members_with_keys,
			att_doc,
			eph_pair,
			quorum_pair,
			pivot,
		}
	}

	mod boot_key_forward {
		use super::*;

		#[test]
		fn accepts_approved_manifest() {
			let TestArgs { manifest_envelope, pivot, .. } = get_test_args();

			let pivot_file = PathWrapper::from(
				"/tmp/boot_key_forward_accepts_approved_manifest.pivot",
			);
			let ephemeral_file = PathWrapper::from(
				"/tmp/boot_key_accepts_approved_manifest.eph.secret",
			);
			let manifest_file = PathWrapper::from(
				"/tmp/boot_key_accepts_approved_manifest.manifest",
			);

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"qorum".to_string(),
				"qorum.app".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				handles.clone(),
				None,
			);

			let (response, ephemeral_public_key) =
				boot_key_forward(&mut state, &manifest_envelope, &pivot)
					.unwrap();
			if let NsmResponse::Attestation { document } = response {
				assert!(!document.is_empty());
			} else {
				panic!()
			}

			assert!(handles.pivot_exists());
			assert_eq!(
				handles.get_manifest_envelope().unwrap(),
				crate::protocol::services::boot::VersionedManifestEnvelope::V1(
					manifest_envelope,
				)
			);

			assert_eq!(
				handles.get_ephemeral_key().unwrap().public_key().to_bytes(),
				ephemeral_public_key
			);
		}

		#[test]
		fn rejects_manifest_if_not_enough_approvals() {
			let TestArgs { mut manifest_envelope, pivot, .. } = get_test_args();

			let pivot_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_not_enough_approvals.pivot",
			);
			let ephemeral_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_not_enough_approvals.secret",
			);
			let manifest_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_not_enough_approvals.manifest",
			);

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"qorum".to_string(),
				"qorum.app".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				handles.clone(),
				None,
			);

			// Remove an approval
			manifest_envelope.manifest_set_approvals.pop().unwrap();
			let err = boot_key_forward(&mut state, &manifest_envelope, &pivot);
			assert_eq!(Err(ProtocolError::NotEnoughApprovals), err,);

			// check that nothing was written
			assert!(!handles.pivot_exists());
			assert!(!handles.manifest_envelope_exists());
			// phase hasn't changed
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}

		#[test]
		fn rejects_manifest_if_wrong_pivot_hash() {
			let TestArgs { manifest_envelope, .. } = get_test_args();

			let pivot_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_wrong_pivot_hash.pivot",
			);
			let ephemeral_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_wrong_pivot_hash.secret",
			);
			let manifest_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_wrong_pivot_hash.manifest",
			);

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"qorum".to_string(),
				"qorum.app".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				handles.clone(),
				None,
			);

			// Use a different pivot then what is referenced in the manifest
			let other_pivot = b"other pivot".to_vec();
			let err =
				boot_key_forward(&mut state, &manifest_envelope, &other_pivot);
			assert!(
				matches!(err, Err(ProtocolError::InvalidPivotHash { .. })),
				"expected InvalidPivotHash error, got {err:?}"
			);

			// check that nothing was written
			assert!(!handles.pivot_exists());
			assert!(!handles.manifest_envelope_exists());
			// phase hasn't changed
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}

		#[test]
		fn rejects_manifest_with_bad_approval_signature() {
			let TestArgs { mut manifest_envelope, pivot, .. } = get_test_args();

			let pivot_file = PathWrapper::from(
				"/tmp/boot_key_rejects_rejects_manifest_with_bad_approval_signature.pivot",
			);
			let ephemeral_file = PathWrapper::from(
				"/tmp/boot_key_rejects_rejects_manifest_with_bad_approval_signature.secret",
			);
			let manifest_file = PathWrapper::from(
				"/tmp/boot_key_rejects_rejects_manifest_with_bad_approval_signature.manifest",
			);

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"quorum".to_string(),
				"quorum.app".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				handles.clone(),
				None,
			);

			// Change the signature to something invalid
			manifest_envelope.manifest_set_approvals[0].signature = vec![1; 32];
			let bad_approval =
				manifest_envelope.manifest_set_approvals[0].clone();

			let err = boot_key_forward(&mut state, &manifest_envelope, &pivot);
			assert_eq!(
				Err(ProtocolError::InvalidManifestApproval(bad_approval)),
				err,
			);

			// check that nothing was written
			assert!(!handles.pivot_exists());
			assert!(!handles.manifest_envelope_exists());
			// phase hasn't changed
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}

		#[test]
		fn rejects_manifest_with_approval_from_non_member() {
			let TestArgs { mut manifest_envelope, pivot, .. } = get_test_args();

			let non_member_pair = TripletKey::generate().unwrap();
			let non_member = QuorumMember {
				alias: "member1".to_string(),
				pub_key: non_member_pair.public_key().to_bytes(),
			};
			let non_member_approval = Approval {
				signature: non_member_pair
					.sign_for(
						SigningPurpose::ManifestApproval,
						&manifest_envelope.manifest.qos_hash(),
					)
					.unwrap(),
				member: non_member,
			};

			let pivot_file = PathWrapper::from(
				"/tmp/boot_key_reject_manifest_with_approval_from_non_memberpivot",
			);
			let ephemeral_file = PathWrapper::from(
				"/tmp/boot_key_reject_manifest_with_approval_from_non_membersecret",
			);
			let manifest_file = PathWrapper::from(
				"/tmp/boot_key_reject_manifest_with_approval_from_non_membermanifest",
			);

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"quorum".to_string(),
				"quorum.app".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				handles.clone(),
				None,
			);

			// Add an approval from a random key
			manifest_envelope.manifest_set_approvals.push(non_member_approval);

			let err = boot_key_forward(&mut state, &manifest_envelope, &pivot);
			assert_eq!(Err(ProtocolError::NotManifestSetMember), err,);

			// check that nothing was written
			assert!(!handles.pivot_exists());
			assert!(!handles.manifest_envelope_exists());
			// phase hasn't changed
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}
	}

	mod validate_manifest {
		use super::*;
		use crate::protocol::services::{
			app_key::test::{approved, v2_envelope},
			boot::{
				MemberDigest,
				manifest::{VersionedManifestEnvelope, v2::ShareSetV2},
			},
		};

		#[test]
		fn accepts_matching_manifests() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			assert!(
				validate_manifest(
					&manifest_envelope,
					&manifest_envelope,
					&att_doc
				)
				.is_ok()
			);
		}

		#[test]
		fn accepts_manifest_with_greater_nonce() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.namespace.nonce -= 1;

			assert!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				)
				.is_ok()
			);
		}

		#[test]
		fn rejects_manifest_with_lower_nonce() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.namespace.nonce += 1;

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::LowNonce { .. })
			));
		}

		#[test]
		fn rejects_manifest_with_matching_nonce_different_hash() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.enclave.pcr0 = vec![128; 32];

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentManifest { .. })
			));
		}

		#[test]
		fn rejects_manifest_with_different_quorum_key() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			let different_quorum_key =
				TripletKey::generate().unwrap().public_key().to_bytes();
			old_manifest_envelope.manifest.namespace.quorum_key =
				different_quorum_key;

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentQuorumKey { .. })
			));
		}

		#[test]
		fn does_not_accept_manifest_with_different_manifest_set() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.manifest_set.members.pop();
			old_manifest_envelope.manifest.namespace.nonce -= 1;

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentManifestSet { .. })
			));

			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.manifest_set.threshold = 1;
			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentManifestSet { .. })
			));
		}

		type ShareSetChange = Box<dyn FnOnce(&mut ShareSetV2)>;

		/// The test manifest as a v2 envelope at `nonce`, approved, whose share
		/// set is 2 of the three test members and an envelope digest, changed by
		/// `change`.
		fn v2_with_share_set(
			args: &TestArgs,
			nonce: u32,
			change: impl FnOnce(&mut ShareSetV2),
		) -> VersionedManifestEnvelope {
			let VersionedManifestEnvelope::V2(envelope) =
				v2_envelope(args, None, nonce)
			else {
				unreachable!("v2_envelope builds a v2 envelope")
			};
			let mut manifest = envelope.manifest;
			manifest.share_set = ShareSetV2 {
				threshold: 2,
				members: args
					.members_with_keys
					.iter()
					.map(|(_, member)| {
						MemberDigest::from_member(member).unwrap()
					})
					.collect(),
				groups: vec![],
				envelope_digest: Some(vec![9; 64]),
			};
			change(&mut manifest.share_set);
			approved(args, manifest)
		}

		#[test]
		fn accepts_a_v2_manifest_naming_the_same_share_set() {
			let args = get_test_args();
			let new_manifest_envelope = v2_with_share_set(&args, 2, |_| {});
			let old_manifest_envelope = v2_with_share_set(&args, 1, |_| {});

			assert!(!matches!(
				validate_manifest(
					new_manifest_envelope,
					old_manifest_envelope,
					&args.att_doc
				),
				Err(ProtocolError::DifferentShareSet { .. })
			));
		}

		#[test]
		fn refuses_a_manifest_naming_another_share_set() {
			let args = get_test_args();
			let new_manifest_envelope = v2_with_share_set(&args, 2, |_| {});
			let changes: [(&str, ShareSetChange); 5] = [
				("a lower threshold", Box::new(|set| set.threshold = 1)),
				(
					"a removed holder",
					Box::new(|set| {
						set.members.pop();
					}),
				),
				(
					"holders in other positions",
					Box::new(|set| set.members.reverse()),
				),
				(
					"a renamed holder",
					Box::new(|set| {
						set.members[0].alias = "renamed".to_string();
					}),
				),
				(
					"another envelope digest",
					Box::new(|set| set.envelope_digest = Some(vec![7; 64])),
				),
			];

			for (change, apply) in changes {
				let old_manifest_envelope = v2_with_share_set(&args, 1, apply);
				assert!(
					matches!(
						validate_manifest(
							new_manifest_envelope.clone(),
							old_manifest_envelope,
							&args.att_doc
						),
						Err(ProtocolError::DifferentShareSet { .. })
					),
					"the holders genesis named are permanent, so key forward must refuse {change}"
				);
			}
		}

		#[test]
		fn refuses_a_v2_manifest_forwarded_from_a_v1_manifest() {
			let args = get_test_args();
			let new_manifest_envelope = v2_with_share_set(&args, 2, |_| {});

			assert!(
				matches!(
					validate_manifest(
						new_manifest_envelope,
						&args.manifest_envelope,
						&args.att_doc
					),
					Err(ProtocolError::DifferentShareSet { .. })
				),
				"a v1 manifest names no envelope holders, so a v2 manifest naming some differs"
			);
		}

		#[test]
		fn accepts_manifest_with_different_ordered_manifest_set_members() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			let last_member =
				old_manifest_envelope.manifest.manifest_set.members.remove(2);
			old_manifest_envelope
				.manifest
				.manifest_set
				.members
				.insert(0, last_member);

			old_manifest_envelope.manifest.namespace.nonce -= 1;

			assert!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				)
				.is_ok(),
			);
		}

		#[test]
		fn rejects_manifest_with_different_namespace_name() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.namespace.name =
				"other namespace".to_string();

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentNamespaceName { .. }),
			));
		}

		#[test]
		fn reject_manifest_with_different_pcr3() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.enclave.pcr3 = vec![128; 32];
			old_manifest_envelope.manifest.namespace.nonce -= 1;

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentPcr3 { .. }),
			));
		}

		#[test]
		fn errors_with_two_few_manifest_approvals() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();

			new_manifest_envelope.manifest_set_approvals.pop().unwrap();
			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::NotEnoughApprovals)
			);
		}

		#[test]
		fn rejects_manifest_with_bad_approval_signature() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();

			new_manifest_envelope.manifest_set_approvals[0].signature =
				vec![1; 32];
			let bad_approval =
				new_manifest_envelope.manifest_set_approvals[0].clone();

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::InvalidManifestApproval(bad_approval))
			);
		}

		#[test]
		fn rejects_manifest_with_approval_from_non_member() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			let non_member_pair = TripletKey::generate().unwrap();

			let non_member = QuorumMember {
				alias: "member1".to_string(),
				pub_key: non_member_pair.public_key().to_bytes(),
			};
			let non_member_approval = Approval {
				signature: non_member_pair
					.sign_for(
						SigningPurpose::ManifestApproval,
						&manifest_envelope.manifest.qos_hash(),
					)
					.unwrap(),
				member: non_member,
			};
			// Add approval from
			new_manifest_envelope
				.manifest_set_approvals
				.push(non_member_approval);

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::NotManifestSetMember)
			);
		}
	}

	mod validate_manifest_attestation_tests {
		use super::*;
		#[test]
		fn errors_if_pcr0_does_match_attestation_doc() {
			let TestArgs {
				manifest_envelope,
				mut att_doc,
				members_with_keys,
				..
			} = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			new_manifest_envelope.manifest.namespace.nonce += 1;
			new_manifest_envelope.manifest.enclave.pcr0 = vec![128; 32];

			let new_manifest_hash = new_manifest_envelope.manifest.qos_hash();
			att_doc.user_data = Some(ByteBuf::from(new_manifest_hash));

			let manifest_set_approvals = (0..2)
				.map(|i| {
					let (pair, member) = &members_with_keys[i];
					Approval {
						signature: pair
							.sign_for(
								SigningPurpose::ManifestApproval,
								&new_manifest_hash,
							)
							.unwrap(),
						member: member.clone(),
					}
				})
				.collect();
			new_manifest_envelope.manifest_set_approvals =
				manifest_set_approvals;

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::QosAttestError(
					"DifferentPcr0 { expected: \"8080808080808080808080808080808080808080808080808080808080808080\", actual: \"0404040404040404040404040404040404040404040404040404040404040404\" }".to_string()
				))
			);
		}

		#[test]
		fn errors_if_pcr1_does_match_attestation_doc() {
			let TestArgs {
				manifest_envelope,
				mut att_doc,
				members_with_keys,
				..
			} = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			new_manifest_envelope.manifest.namespace.nonce += 1;
			new_manifest_envelope.manifest.enclave.pcr1 = vec![128; 32];

			let new_manifest_hash = new_manifest_envelope.manifest.qos_hash();
			att_doc.user_data = Some(ByteBuf::from(new_manifest_hash));

			let manifest_set_approvals = (0..2)
				.map(|i| {
					let (pair, member) = &members_with_keys[i];
					Approval {
						signature: pair
							.sign_for(
								SigningPurpose::ManifestApproval,
								&new_manifest_hash,
							)
							.unwrap(),
						member: member.clone(),
					}
				})
				.collect();
			new_manifest_envelope.manifest_set_approvals =
				manifest_set_approvals;

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::QosAttestError(
					"DifferentPcr1 { expected: \"8080808080808080808080808080808080808080808080808080808080808080\", actual: \"0303030303030303030303030303030303030303030303030303030303030303\" }".to_string()
				))
			);
		}

		#[test]
		fn errors_if_pcr2_does_match_attesation_doc() {
			let TestArgs {
				manifest_envelope,
				mut att_doc,
				members_with_keys,
				..
			} = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			new_manifest_envelope.manifest.namespace.nonce += 1;
			new_manifest_envelope.manifest.enclave.pcr2 = vec![128; 32];

			let new_manifest_hash = new_manifest_envelope.manifest.qos_hash();
			att_doc.user_data = Some(ByteBuf::from(new_manifest_hash));

			let manifest_set_approvals = (0..2)
				.map(|i| {
					let (pair, member) = &members_with_keys[i];
					Approval {
						signature: pair
							.sign_for(
								SigningPurpose::ManifestApproval,
								&new_manifest_hash,
							)
							.unwrap(),
						member: member.clone(),
					}
				})
				.collect();
			new_manifest_envelope.manifest_set_approvals =
				manifest_set_approvals;

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::QosAttestError(
					"DifferentPcr2 { expected: \"8080808080808080808080808080808080808080808080808080808080808080\", actual: \"0202020202020202020202020202020202020202020202020202020202020202\" }".to_string()
				))
			);
		}

		#[test]
		fn errors_if_pcr3_does_match_attestation_doc() {
			let TestArgs {
				manifest_envelope,
				mut att_doc,
				members_with_keys,
				..
			} = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			new_manifest_envelope.manifest.namespace.nonce += 1;
			new_manifest_envelope.manifest.enclave.pcr3 = vec![128; 32];

			let new_manifest_hash = new_manifest_envelope.manifest.qos_hash();
			att_doc.user_data = Some(ByteBuf::from(new_manifest_hash));

			let manifest_set_approvals = (0..2)
				.map(|i| {
					let (pair, member) = &members_with_keys[i];
					Approval {
						signature: pair
							.sign_for(
								SigningPurpose::ManifestApproval,
								&new_manifest_hash,
							)
							.unwrap(),
						member: member.clone(),
					}
				})
				.collect();
			new_manifest_envelope.manifest_set_approvals =
				manifest_set_approvals;

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::QosAttestError(
					"DifferentPcr3 { expected: \"8080808080808080808080808080808080808080808080808080808080808080\", actual: \"0101010101010101010101010101010101010101010101010101010101010101\" }".to_string()
				))
			);
		}

		#[test]
		fn errors_if_manifest_hash_does_not_match_attestation_doc() {
			let TestArgs {
				manifest_envelope, att_doc, members_with_keys, ..
			} = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			new_manifest_envelope.manifest.namespace.nonce += 1;

			let manifest_set_approvals = (0..2)
				.map(|i| {
					let (pair, member) = &members_with_keys[i];
					Approval {
						signature: pair
							.sign_for(
								SigningPurpose::ManifestApproval,
								&new_manifest_envelope.manifest.qos_hash(),
							)
							.unwrap(),
						member: member.clone(),
					}
				})
				.collect();
			new_manifest_envelope.manifest_set_approvals =
				manifest_set_approvals;

			// Don't update the manifest hash in the attestation doc

			let err = validate_manifest(
				&new_manifest_envelope,
				&manifest_envelope,
				&att_doc,
			);
			// The hash values are dynamically generated, so we check the error format
			assert!(
				matches!(&err, Err(ProtocolError::QosAttestError(msg)) if msg.starts_with("DifferentUserData {"))
			);
		}
	}
	mod export_key_inner {
		use super::*;
		use crate::protocol::services::key::EncryptedQuorumKey;

		/// Set up handles for an "old" enclave that has a manifest, quorum
		/// key, and its own ephemeral key on disk.
		pub(super) fn setup_export_key_handles(
			name: &str,
			manifest_envelope: &ManifestEnvelope,
			quorum_pair: &TripletKey,
			app_pair: &PairKey,
		) -> Handles {
			let temp_dir = std::env::temp_dir();
			let ephemeral_file = temp_dir
				.join(format!("{name}.eph.secret"))
				.to_string_lossy()
				.into_owned();
			let quorum_file = temp_dir
				.join(format!("{name}.quorum.secret"))
				.to_string_lossy()
				.into_owned();
			let app_key_file = temp_dir
				.join(format!("{name}.app.secret"))
				.to_string_lossy()
				.into_owned();
			let manifest_file = temp_dir
				.join(format!("{name}.manifest"))
				.to_string_lossy()
				.into_owned();

			PairKey::generate().unwrap().to_hex_file(&ephemeral_file).unwrap();
			quorum_pair.to_hex_file(&quorum_file).unwrap();
			app_pair.to_hex_file(&app_key_file).unwrap();
			std::fs::write(
				&manifest_file,
				serde_json::to_vec(manifest_envelope).unwrap(),
			)
			.unwrap();

			Handles::new(
				ephemeral_file,
				quorum_file,
				app_key_file,
				manifest_file,
				"pivot".to_string(),
			)
		}

		/// Build a mock NSM whose PCR bank matches the manifest measurements
		/// and setup commitment, mirroring the state of a "new" enclave that
		/// booted with `manifest_envelope` and `eph_pair`.
		pub(super) fn new_enclave_mock_nsm(
			manifest_envelope: &ManifestEnvelope,
			eph_pair: &PairKey,
		) -> MockNsm {
			let manifest = &manifest_envelope.manifest;
			let setup_commitment_pcr =
				nitro::expected_manifest_commitment_pcr::<nitro::Setup>(
					&manifest.qos_hash(),
					&eph_pair.public_key().attestation_binding(),
				)
				.unwrap();

			MockNsm::new()
				.with_pcr(0, manifest.enclave.pcr0.clone())
				.with_pcr(1, manifest.enclave.pcr1.clone())
				.with_pcr(2, manifest.enclave.pcr2.clone())
				.with_pcr(3, manifest.enclave.pcr3.clone())
				.with_pcr(
					nitro::SETUP_MANIFEST_COMMITMENT_PCR_INDEX,
					setup_commitment_pcr.to_vec(),
				)
				.with_pcr(
					nitro::MANIFEST_ONLY_COMMITMENT_PCR_INDEX,
					nitro::expected_manifest_only_commitment_pcr(
						&manifest.qos_hash(),
					)
					.unwrap()
					.to_vec(),
				)
		}

		/// Request a signed attestation document like a "new" enclave would
		/// return from a key forward boot.
		pub(super) fn signed_attestation_document(
			nsm: &MockNsm,
			manifest_envelope: &ManifestEnvelope,
			eph_pair: &PairKey,
		) -> Vec<u8> {
			let NsmResponse::Attestation { document } = nsm
				.nsm_process_request(NsmRequest::Attestation {
					user_data: Some(
						manifest_envelope.manifest.qos_hash().to_vec(),
					),
					nonce: None,
					public_key: Some(
						eph_pair.public_key().attestation_binding().to_vec(),
					),
				})
			else {
				panic!("expected attestation response");
			};
			document
		}

		#[test]
		fn export_key_works_with_fully_verified_attestation_doc() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();
			let handles = setup_export_key_handles(
				"export_key_works_with_fully_verified_attestation_doc",
				&manifest_envelope,
				&quorum_pair,
				&PairKey::generate().unwrap(),
			);

			let nsm = new_enclave_mock_nsm(&manifest_envelope, &eph_pair);
			let document = signed_attestation_document(
				&nsm,
				&manifest_envelope,
				&eph_pair,
			);

			let mut state = ProtocolState::new(Box::new(nsm), handles, None);
			let EncryptedQuorumKey { encrypted_quorum_key, signature, .. } =
				export_key(
					&mut state,
					&manifest_envelope,
					&document,
					&eph_pair.public_key().to_bytes(),
				)
				.unwrap();

			// quorum key signature over payload is valid
			assert!(
				quorum_pair
					.public_key()
					.verify_for(
						SigningPurpose::QuorumKeyForward,
						&encrypted_quorum_key,
						&signature
					)
					.is_ok()
			);
			// the quorum key was encrypted to the *attested* ephemeral key
			let decrypted_quorum_secret =
				eph_pair.decrypt(&encrypted_quorum_key).unwrap();
			let reconstructed_quorum_pair =
				TripletKey::from_master_seed(&zeroize::Zeroizing::new(
					decrypted_quorum_secret[..].try_into().unwrap(),
				))
				.unwrap();
			assert!(quorum_pair == reconstructed_quorum_pair);
		}

		#[test]
		fn export_key_rejects_doc_not_signed_by_the_trusted_root() {
			/// A provider that serves mock-signed attestation docs but
			/// trusts the (default) AWS Nitro root when verifying peers.
			struct AwsRootMockNsm(MockNsm);
			impl NsmProvider for AwsRootMockNsm {
				fn nsm_process_request(
					&self,
					request: NsmRequest,
				) -> NsmResponse {
					self.0.nsm_process_request(request)
				}
				fn timestamp_ms(&self) -> Result<u64, nitro::AttestError> {
					self.0.timestamp_ms()
				}
				// `attestation_root_ca_der` is intentionally NOT overridden:
				// the default is the AWS Nitro root CA.
			}

			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();
			let handles = setup_export_key_handles(
				"export_key_rejects_doc_not_signed_by_the_trusted_root",
				&manifest_envelope,
				&quorum_pair,
				&PairKey::generate().unwrap(),
			);

			let nsm = new_enclave_mock_nsm(&manifest_envelope, &eph_pair);
			let document = signed_attestation_document(
				&nsm,
				&manifest_envelope,
				&eph_pair,
			);

			let mut state = ProtocolState::new(
				Box::new(AwsRootMockNsm(nsm)),
				handles,
				None,
			);
			let Err(err) = export_key(
				&mut state,
				&manifest_envelope,
				&document,
				&eph_pair.public_key().to_bytes(),
			) else {
				panic!("expected export_key to reject the document");
			};

			assert!(matches!(err, ProtocolError::QosAttestError(_)));
		}

		#[test]
		fn export_key_rejects_doc_with_wrong_pcrs() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();
			let handles = setup_export_key_handles(
				"export_key_rejects_doc_with_wrong_pcrs",
				&manifest_envelope,
				&quorum_pair,
				&PairKey::generate().unwrap(),
			);

			// PCR0 does not match the manifest.
			let nsm = new_enclave_mock_nsm(&manifest_envelope, &eph_pair)
				.with_pcr(0, vec![128; 32]);
			let document = signed_attestation_document(
				&nsm,
				&manifest_envelope,
				&eph_pair,
			);

			let mut state = ProtocolState::new(Box::new(nsm), handles, None);
			let Err(err) = export_key(
				&mut state,
				&manifest_envelope,
				&document,
				&eph_pair.public_key().to_bytes(),
			) else {
				panic!("expected export_key to reject the document");
			};

			assert!(matches!(err, ProtocolError::QosAttestError(_)));
		}

		#[test]
		fn export_key_rejects_an_ephemeral_key_the_doc_does_not_bind() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();
			let handles = setup_export_key_handles(
				"export_key_rejects_an_ephemeral_key_the_doc_does_not_bind",
				&manifest_envelope,
				&quorum_pair,
				&PairKey::generate().unwrap(),
			);

			let nsm = new_enclave_mock_nsm(&manifest_envelope, &eph_pair);
			let document = signed_attestation_document(
				&nsm,
				&manifest_envelope,
				&eph_pair,
			);
			let substituted_key =
				PairKey::generate().unwrap().public_key().to_bytes();

			let mut state = ProtocolState::new(Box::new(nsm), handles, None);
			let Err(err) = export_key(
				&mut state,
				&manifest_envelope,
				&document,
				&substituted_key,
			) else {
				panic!(
					"export_key must refuse to encrypt the quorum key to a key \
					 whose binding is not in the attestation document"
				);
			};

			assert_eq!(err, ProtocolError::EphemeralKeyNotAttested);
		}

		#[test]
		fn works() {
			let TestArgs {
				manifest_envelope,
				att_doc,
				eph_pair,
				quorum_pair,
				..
			} = get_test_args();

			let ephemeral_file =
				PathWrapper::from("export_key_inner_works.eph.secret");
			eph_pair.to_hex_file(&*ephemeral_file).unwrap();

			let manifest_file =
				PathWrapper::from("export_key_inner_works.manifest");

			let quorum_file =
				PathWrapper::from("export_key_inner_works.quorum.secret");
			quorum_pair.to_hex_file(&*quorum_file).unwrap();
			let app_key_file =
				PathWrapper::from("export_key_inner_works.app.secret");
			PairKey::generate().unwrap().to_hex_file(&*app_key_file).unwrap();

			std::fs::write(
				&*manifest_file,
				serde_json::to_vec(&manifest_envelope).unwrap(),
			)
			.unwrap();
			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				quorum_file.display().to_string(),
				app_key_file.display().to_string(),
				manifest_file.display().to_string(),
				"pivot".to_string(),
			);

			let mut protocol_state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);
			let EncryptedQuorumKey { encrypted_quorum_key, signature, .. } =
				export_key_internal(
					&mut protocol_state,
					&manifest_envelope,
					&att_doc,
					&eph_pair.public_key().to_bytes(),
				)
				.unwrap();

			// quorum key signature over payload is valid
			assert!(
				quorum_pair
					.public_key()
					.verify_for(
						SigningPurpose::QuorumKeyForward,
						&encrypted_quorum_key,
						&signature
					)
					.is_ok()
			);

			let decrypted_quorum_secret =
				eph_pair.decrypt(&encrypted_quorum_key).unwrap();
			let reconstructed_quorum_pair =
				TripletKey::from_master_seed(&zeroize::Zeroizing::new(
					decrypted_quorum_secret[..].try_into().unwrap(),
				))
				.unwrap();
			assert!(quorum_pair == reconstructed_quorum_pair);
		}
	}

	mod inject_key {

		use std::{fs, path::Path};

		use super::*;

		#[test]
		fn works() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();

			let ephemeral_file =
				PathWrapper::from("inject_key_works.eph.secret");
			eph_pair.to_hex_file(&*ephemeral_file).unwrap();
			let manifest_file = PathWrapper::from("inject_key_works.manifest");
			let quorum_file =
				PathWrapper::from("inject_key_works.quorum.secret");
			let app_key_file = PathWrapper::from("inject_key_works.app.secret");
			std::fs::write(
				&*manifest_file,
				serde_json::to_vec(&manifest_envelope).unwrap(),
			)
			.unwrap();

			let encrypted_quorum_key = eph_pair
				.public_key()
				.encrypt(&quorum_pair.to_master_seed()[..])
				.unwrap();
			let signature = quorum_pair
				.sign_for(
					SigningPurpose::QuorumKeyForward,
					&encrypted_quorum_key,
				)
				.unwrap();

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				quorum_file.display().to_string(),
				app_key_file.display().to_string(),
				manifest_file.display().to_string(),
				"pivot".to_string(),
			);
			let mut protocol_state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);
			let live_eph_pair = PairKey::generate().unwrap();
			protocol_state
				.set_pending_live_ephemeral_key(live_eph_pair.clone());
			protocol_state
				.transition(ProtocolPhase::WaitingForForwardedKey)
				.unwrap();

			let boot_eph_key = fs::read(&*ephemeral_file).unwrap();

			assert_eq!(
				inject_key(
					&mut protocol_state,
					EncryptedQuorumKey {
						encrypted_quorum_key,
						signature,
						encrypted_app_key: None,
						app_key_attestation_doc: None,
					}
				),
				Ok(Settled::Pivoting)
			);

			// writes the quorum key; a manifest naming no minter has no app key
			assert!(protocol_state.handles.quorum_key_exists());
			assert!(protocol_state.handles.get_app_key().is_err());

			// Make sure the EK is persisted
			assert!(Path::new(&*ephemeral_file).exists());

			// Make sure the EK still exists, and ensure rotation happened post injection
			let new_eph_key = std::fs::read(&*ephemeral_file).unwrap();
			assert_ne!(new_eph_key, boot_eph_key);
			assert_eq!(
				new_eph_key,
				live_eph_pair.to_master_seed_hex().as_slice()
			);
		}

		#[test]
		fn rejects_wrong_encrypted_key() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();

			let ephemeral_file =
				PathWrapper::from("inject_rejects_bad_signature.eph.secret");
			eph_pair.to_hex_file(&*ephemeral_file).unwrap();
			let manifest_file =
				PathWrapper::from("inject_rejects_bad_signature.manifest");
			let quorum_file =
				PathWrapper::from("inject_rejects_bad_signature.quorum.secret");
			let app_key_file =
				PathWrapper::from("inject_rejects_bad_signature.app.secret");
			std::fs::write(
				&*manifest_file,
				serde_json::to_vec(&manifest_envelope).unwrap(),
			)
			.unwrap();

			let wrong_key = TripletKey::generate().unwrap();
			let encrypted_quorum_key = eph_pair
				.public_key()
				.encrypt(&wrong_key.to_master_seed()[..])
				.unwrap();
			let signature = quorum_pair
				.sign_for(
					SigningPurpose::QuorumKeyForward,
					&encrypted_quorum_key,
				)
				.unwrap();

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				quorum_file.display().to_string(),
				app_key_file.display().to_string(),
				manifest_file.display().to_string(),
				"pivot".to_string(),
			);
			let mut protocol_state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);

			assert_eq!(
				inject_key(
					&mut protocol_state,
					EncryptedQuorumKey {
						encrypted_quorum_key,
						signature,
						encrypted_app_key: None,
						app_key_attestation_doc: None,
					}
				),
				Err(ProtocolError::WrongQuorumKey)
			);

			// does not write the quorum key
			assert!(!protocol_state.handles.quorum_key_exists());
			// does not change phase
			assert_eq!(
				protocol_state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}

		#[test]
		fn rejects_bad_signature() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();

			let ephemeral_file = PathWrapper::from(
				"inject_key_rejects_wrong_quorum_key.eph.secret",
			);
			eph_pair.to_hex_file(&*ephemeral_file).unwrap();
			let manifest_file = PathWrapper::from(
				"inject_key_rejects_wrong_quorum_key.manifest",
			);
			let quorum_file = PathWrapper::from(
				"inject_key_rejects_wrong_quorum_key.quorum.secret",
			);
			let app_key_file = PathWrapper::from(
				"inject_key_rejects_wrong_quorum_key.app.secret",
			);
			std::fs::write(
				&*manifest_file,
				serde_json::to_vec(&manifest_envelope).unwrap(),
			)
			.unwrap();

			let wrong_key = TripletKey::generate().unwrap();
			let encrypted_quorum_key = eph_pair
				.public_key()
				.encrypt(&quorum_pair.to_master_seed()[..])
				.unwrap();
			let signature = wrong_key
				.sign_for(
					SigningPurpose::QuorumKeyForward,
					&encrypted_quorum_key,
				)
				.unwrap();

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				quorum_file.display().to_string(),
				app_key_file.display().to_string(),
				manifest_file.display().to_string(),
				"pivot".to_string(),
			);
			let mut protocol_state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);

			assert_eq!(
				inject_key(
					&mut protocol_state,
					EncryptedQuorumKey {
						encrypted_quorum_key,
						signature,
						encrypted_app_key: None,
						app_key_attestation_doc: None,
					}
				),
				Err(ProtocolError::InvalidEncryptedQuorumKeySignature)
			);

			// does not write the quorum key
			assert!(!protocol_state.handles.quorum_key_exists());
			// does not change phase
			assert_eq!(
				protocol_state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}

		#[test]
		fn rejects_invalid_quorum_key() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();

			let ephemeral_file = PathWrapper::from(
				"inject_key_rejects_invalid_quorum_key.eph.secret",
			);
			eph_pair.to_hex_file(&*ephemeral_file).unwrap();
			let manifest_file = PathWrapper::from(
				"inject_key_rejects_invalid_quorum_key.manifest",
			);
			let quorum_file = PathWrapper::from(
				"inject_key_rejects_invalid_quorum_key.quorum.secret",
			);
			let app_key_file = PathWrapper::from(
				"inject_key_rejects_invalid_quorum_key.app.secret",
			);
			std::fs::write(
				&*manifest_file,
				serde_json::to_vec(&manifest_envelope).unwrap(),
			)
			.unwrap();

			let mut invalid_master_seed =
				zeroize::Zeroizing::new(quorum_pair.to_master_seed().to_vec());
			invalid_master_seed.remove(0);
			let invalid_encrypted_quorum_key =
				eph_pair.public_key().encrypt(&invalid_master_seed).unwrap();
			let signature = quorum_pair
				.sign_for(
					SigningPurpose::QuorumKeyForward,
					&invalid_encrypted_quorum_key,
				)
				.unwrap();

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				quorum_file.display().to_string(),
				app_key_file.display().to_string(),
				manifest_file.display().to_string(),
				"pivot".to_string(),
			);
			let mut protocol_state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);

			assert_eq!(
				inject_key(
					&mut protocol_state,
					EncryptedQuorumKey {
						encrypted_quorum_key: invalid_encrypted_quorum_key,
						signature,
						encrypted_app_key: None,
						app_key_attestation_doc: None,
					}
				),
				Err(ProtocolError::EncryptedQuorumKeyInvalidLen)
			);

			// does not write the quorum key
			assert!(!protocol_state.handles.quorum_key_exists());
			// does not change phase
			assert_eq!(
				protocol_state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}
	}
}
