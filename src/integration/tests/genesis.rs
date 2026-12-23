use std::{
	fs,
	io::{self, BufRead},
	path::Path,
	process::Command,
};

use borsh::de::BorshDeserialize;
use integration::{LOCAL_HOST, PCR3_PRE_IMAGE_PATH, QOS_DIST_DIR};
use qos_core::protocol::services::{
	boot::{ShareHolderNode, ShareNode},
	envelope::{QuorumKeyEnvelope, decode_shard, open_quorum_key},
	genesis::GenesisOutput,
};
use qos_crypto::sha_512;
use qos_hybrid::{TripletKey, TripletPublic};
use qos_nsm::nitro::unsafe_attestation_doc_from_der;
use qos_test_primitives::{ChildWrapper, PathWrapper};
use rand::{rng, seq::SliceRandom};

const DR_KEY_PUBLIC_PATH: &str = "./mock/mock_dr.pub";
const DR_KEY_PRIVATE_PATH: &str = "./mock/mock_dr.secret.keep";

#[tokio::test(flavor = "multi_thread")]
async fn genesis_e2e() {
	let host_port = qos_test_primitives::find_free_port().unwrap();
	let tmp_dir = PathWrapper::from("/tmp/genesis-e2e");
	fs::create_dir_all(&*tmp_dir).unwrap();

	let usock = tmp_dir.join("genesis_e2e.sock");
	let secret_path = tmp_dir.join("genesis_e2e.secret");
	let app_key_path = tmp_dir.join("genesis_e2e.app.secret");
	let pivot_path = tmp_dir.join("genesis_e2e.pivot");
	let manifest_path = tmp_dir.join("manifest.manifest");

	let all_personal_dir = tmp_dir.join("all-personal-dir");
	let genesis_dir = tmp_dir.join("genesis-dir");

	let attestation_doc_path = genesis_dir.join("genesis_attestation_doc");
	let genesis_output_path = genesis_dir.join("genesis_output");
	let dr_wrapped_quorum_key_path = genesis_dir.join("dr_wrapped_quorum_key");
	let dr_artifacts_path = genesis_dir.join("genesis_dr_artifacts");

	let personal_dir =
		|user: &str| all_personal_dir.join(format!("{user}-dir"));
	let get_key_paths =
		|user: &str| (format!("{user}.secret"), format!("{user}.pub"));

	let threshold = 2;
	let user1 = "user1";
	let (user1_private_share_key, user1_public_share_key) =
		get_key_paths(user1);

	let user2 = "user2";
	let (user2_private_share_key, user2_public_share_key) =
		get_key_paths(user2);

	let user3 = "user3";
	let (user3_private_share_key, user3_public_share_key) =
		get_key_paths(user3);

	// -- CLIENT Create 3 setup keys
	// Make sure the directory keys are getting written to already exist.
	for (user, private, public) in [
		(&user1, &user1_private_share_key, &user1_public_share_key),
		(&user2, &user2_private_share_key, &user2_public_share_key),
		(&user3, &user3_private_share_key, &user3_public_share_key),
	] {
		fs::create_dir_all(personal_dir(user)).unwrap();
		let master_seed_path = personal_dir(user).join(private);
		let public_path = personal_dir(user).join(public);
		assert!(
			Command::new(integration::QOS_CLIENT_PATH)
				.args([
					"generate-file-key",
					"--master-seed-path",
					master_seed_path.to_str().unwrap(),
					"--pub-path",
					public_path.to_str().unwrap(),
				])
				.spawn()
				.unwrap()
				.wait()
				.unwrap()
				.success()
		);
		assert!(Path::new(&*personal_dir(user)).join(public).is_file());
		assert!(Path::new(&*personal_dir(user)).join(private).is_file());
	}

	// Make the genesis dir
	fs::create_dir_all(&*genesis_dir).unwrap();
	// Move the setup keys to the genesis dir - this will be the Genesis Set
	for (user, public) in [
		(&user1, &user1_public_share_key),
		(&user2, &user2_public_share_key),
		(&user3, &user3_public_share_key),
	] {
		let from = Path::new(&*personal_dir(user)).join(public);
		let to = Path::new(&*genesis_dir).join(public);
		fs::copy(from, to).unwrap();
	}
	let quorum_threshold_path =
		Path::new(&*genesis_dir).join("quorum_threshold");
	fs::write(quorum_threshold_path, b"2\n").unwrap();

	// Each holder keeps its own copy of the share set, away from the files the
	// genesis writes
	let holder_share_set_dir = tmp_dir.join("holder-share-set");
	let other_share_set_dir = tmp_dir.join("other-share-set");
	for (dir, set_threshold) in
		[(&holder_share_set_dir, "2\n"), (&other_share_set_dir, "3\n")]
	{
		fs::create_dir_all(dir).unwrap();
		for public in [
			&user1_public_share_key,
			&user2_public_share_key,
			&user3_public_share_key,
		] {
			fs::copy(genesis_dir.join(public), dir.join(public)).unwrap();
		}
		fs::write(dir.join("quorum_threshold"), set_threshold).unwrap();
	}

	// -- ENCLAVE start enclave
	let mut _enclave_child_process: ChildWrapper =
		Command::new(integration::QOS_CORE_PATH)
			.args([
				"--usock",
				usock.to_str().unwrap(),
				"--quorum-file",
				secret_path.to_str().unwrap(),
				"--app-key-file",
				app_key_path.to_str().unwrap(),
				"--pivot-file",
				pivot_path.to_str().unwrap(),
				"--mock",
				"--manifest-file",
				manifest_path.to_str().unwrap(),
			])
			.spawn()
			.unwrap()
			.into();

	// -- HOST start host
	let mut _host_child_process: ChildWrapper =
		Command::new(integration::QOS_HOST_PATH)
			.args([
				"--host-port",
				&*host_port.to_string(),
				"--host-ip",
				LOCAL_HOST,
				"--usock",
				usock.to_str().unwrap(),
			])
			.spawn()
			.unwrap()
			.into();

	// -- Make sure the enclave and host have time to boot
	qos_test_primitives::wait_until_port_is_bound(host_port);

	// -- CLIENT Run boot genesis, creating a genesis set from the setup keys in
	// the genesis dir
	assert!(
		Command::new(integration::QOS_CLIENT_PATH)
			.args([
				"boot-genesis",
				"--share-set-dir",
				genesis_dir.to_str().unwrap(),
				"--namespace-dir",
				genesis_dir.to_str().unwrap(),
				"--host-ip",
				LOCAL_HOST,
				"--host-port",
				&*host_port.to_string(),
				"--qos-release-dir",
				QOS_DIST_DIR,
				"--pcr3-preimage-path",
				PCR3_PRE_IMAGE_PATH,
				"--dr-key-path",
				DR_KEY_PUBLIC_PATH,
				"--unsafe-skip-attestation"
			])
			.spawn()
			.unwrap()
			.wait()
			.unwrap()
			.success()
	);

	// -- Check files generated from the genesis boot
	drop(unsafe_attestation_doc_from_der(
		&fs::read(&*attestation_doc_path).unwrap(),
	));
	let genesis_output = GenesisOutput::try_from_slice(
		&fs::read(&*genesis_output_path).unwrap(),
	)
	.unwrap();

	// -- Rebuild the envelope key from the encrypted shards and open the
	// quorum key envelope.
	let holders = genesis_output.set.holder_set().unwrap();
	let mut decrypted_shards: Vec<_> = genesis_output
		.member_outputs
		.iter()
		.map(|member| {
			let alias = &member.share_set_member.alias;

			let (private_share_key, _) = get_key_paths(alias);
			let share_key_path =
				Path::new(&*personal_dir(alias)).join(private_share_key);

			let share_pair = TripletKey::from_hex_file(share_key_path).unwrap();

			// Decrypt the shard with the personal key
			let plain_text_shard =
				share_pair.decrypt(&member.encrypted_shard).unwrap();

			assert_eq!(sha_512(&plain_text_shard[..]), member.shard_hash);

			let path =
				holders.locate(&member.share_set_member).unwrap().unwrap();
			(path, decode_shard(&plain_text_shard).unwrap().1)
		})
		.collect();

	// Try recovering from a random permutation
	decrypted_shards.shuffle(&mut rng());
	let envelope = QuorumKeyEnvelope::decode(&genesis_output.envelope).unwrap();
	let master_secret = open_quorum_key(
		&envelope,
		&genesis_output.quorum_key,
		&holders.tree().unwrap(),
		&decrypted_shards.into_iter().take(threshold).collect(),
	)
	.unwrap();
	let reconstructed = TripletKey::from_master_seed(&master_secret).unwrap();
	assert!(
		reconstructed.public_key()
			== TripletPublic::from_bytes(&genesis_output.quorum_key).unwrap()
	);

	// -- CLIENT make sure each user can run `after-genesis` against their
	// member output and decrypt their share with their share key.
	for user in [&user1, &user2, &user3] {
		let share_path = personal_dir(user).join(format!("{user}.share"));
		let secret_path = personal_dir(user).join(format!("{user}.secret"));
		let after_genesis = |share_set_dir: &Path, dr_key: &[&str]| {
			Command::new(integration::QOS_CLIENT_PATH)
				.args([
					"after-genesis",
					"--secret-path",
					secret_path.to_str().unwrap(),
					"--share-path",
					share_path.to_str().unwrap(),
					"--alias",
					user,
					"--namespace-dir",
					genesis_dir.to_str().unwrap(),
					"--share-set-dir",
					share_set_dir.to_str().unwrap(),
					"--qos-release-dir",
					QOS_DIST_DIR,
					"--pcr3-preimage-path",
					"./mock/pcr3-preimage.txt",
					"--unsafe-skip-attestation",
				])
				.args(dr_key)
				.spawn()
				.unwrap()
				.wait()
				.unwrap()
				.success()
		};
		let expected_dr_key = ["--dr-key-path", DR_KEY_PUBLIC_PATH];

		// A DR key or a share set the holder did not expect leaves no share
		assert!(!after_genesis(&holder_share_set_dir, &[]));
		assert!(!after_genesis(&other_share_set_dir, &expected_dr_key));
		assert!(!share_path.exists());

		assert!(after_genesis(&holder_share_set_dir, &expected_dr_key));

		let share_key_path =
			Path::new(&personal_dir(user)).join(format!("{user}.secret"));
		let share_path =
			Path::new(&personal_dir(user)).join(format!("{user}.share"));
		let share_key_pair = TripletKey::from_hex_file(share_key_path).unwrap();

		// Check the shard is encrypted to the personal key and belongs to this
		// genesis's envelope, and the holder kept a copy of the envelope
		let shard =
			share_key_pair.decrypt(&fs::read(&share_path).unwrap()).unwrap();
		assert_eq!(decode_shard(&shard).unwrap().0, envelope.deal_id);
		let mut envelope_copy = share_path.into_os_string();
		envelope_copy.push(".envelope");
		assert_eq!(fs::read(envelope_copy).unwrap(), genesis_output.envelope);
	}

	// Check that we can use the DR key to decrypt the quorum key
	let dr_key_pair = TripletKey::from_hex_file(DR_KEY_PRIVATE_PATH).unwrap();

	let dr_wrapped_quorum_key = fs::read(dr_wrapped_quorum_key_path).unwrap();
	let master_seed: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
		dr_key_pair.decrypt(&dr_wrapped_quorum_key).unwrap()[..]
			.try_into()
			.unwrap(),
	);
	let pair = TripletKey::from_master_seed(&master_seed).unwrap();
	assert!(pair == reconstructed);

	let dr_artifacts_contents = fs::File::open(dr_artifacts_path).unwrap();
	assert_eq!(io::BufReader::new(dr_artifacts_contents).lines().count(), 4);

	// Check that we can verify the dr artifacts.
	let reconstructed_path =
		tmp_dir.join("reconstructed_quorum_master_seed_hex");
	reconstructed.to_hex_file(&reconstructed_path).unwrap();
	assert!(
		Command::new(integration::QOS_CLIENT_PATH)
			.arg("verify-genesis")
			.arg("--namespace-dir")
			.arg(genesis_dir)
			.arg("--master-seed-path")
			.arg(reconstructed_path)
			.spawn()
			.unwrap()
			.wait()
			.unwrap()
			.success()
	);
}
