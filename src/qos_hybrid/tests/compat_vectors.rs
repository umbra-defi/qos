//! Byte-exact vectors pinning `qos_hybrid` key derivation, public key
//! encoding, the sealed envelope, the attestation binding and both signature
//! schemes.
//!
//! Enclaves and clients exchange keys, signatures and ciphertexts produced by
//! this crate, so a dependency upgrade must not change a single byte of
//! output. Signing is deterministic, so each signature is pinned by its
//! Keccak-512 digest; encryption is randomized, so `vectors/envelope.hex`
//! pins the envelope format by decrypting. If one of these tests fails after
//! an upgrade, the upgrade breaks interoperability: do not regenerate the
//! vectors.

use qos_hybrid::{
	AES_GCM_256_CUSTOMIZATION, HybridPair, MASTER_SEED_LEN, Pair, PairKey,
	SEALING_SEED_CUSTOMIZATION, SIGNING_SEED_CUSTOMIZATION, Scheme, Triplet,
	TripletKey, derive_secret,
};
use qos_hybrid_crypto::{
	hash::keccak512_fields, sealing::RECIPIENT_SEED_BYTES,
};
use zeroize::Zeroizing;

const MESSAGE: &[u8] = b"qos_hybrid compatibility vector";
const SEED: &str =
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const SEALING_SEED_DIGEST: &str = "d578c968acbcf869c5f13ee515ba103c31bff6ec3ce2028ffc1c989c307d41e1029972011ed7dacafda8d2d83ae789b97b4ec4af0e48b63fa0ae5ccc768f2a60";
const PAIR_SIGNING_SEED_DIGEST: &str = "d5e7958a3b5735e26861bb2320737aa331973768e52a78d7cb5fc0a11ff0c52b2bf9e37546dcbddba6dfe8324fac8470bdb4a7345cbe007506df10ee22e66918";
const TRIPLET_SIGNING_SEED_DIGEST: &str = "a843f53b8f1b335fade213a5a4eae5099211503853c439116cf67aa4a4269042ffc551733541c71558b7929fcbc703268f2d86093ff007a33ff9390580e342e5";
const AES_GCM_256_SECRET: &str =
	"f82d44ab9ecbc6bd2505308916a18130fac20a0786403fc7d2f97a2265596afe";
const PAIR_PUBLIC_KEY_DIGEST: &str = "13a2ba093eb4beb00c3172d09b8d88c53748b12fae9892979a409f605807045e52655ddaf2524e0542be454509023dd808e44bd92e06f0f65715509f36abbcb4";
const TRIPLET_PUBLIC_KEY_DIGEST: &str = "821eb214c854e384c6ba4ca3a3473cc9fab1ec8d1be41eea3d6cb23a9c14f10880c8243e3f14ad3c78597bbcf0ab0de5447a540ac7c35b1d4731990138498fcd";
const PAIR_ATTESTATION_BINDING: &str = "47c2a2b6ae61410991a57e4da26dbc729d07c9ee9517d71141fd7c4fbd7489334a0593e6c3976b64f2c0d9ec1447069a05828b10b332c48da6cb62aaa3192627";
const TRIPLET_ATTESTATION_BINDING: &str = "f92cae7f1426597cf71b8b3de29cb34c3075e321672d331c9613433d1c2eba51f5f6601da2b4b95a1f203b01b03f116eef9dac80a9009b831ecf6f6038d313e9";
const PAIR_SIGNATURE_DIGEST: &str = "480776176cc67c7e8ff83372c8b07affa8a78219554258751fd6b0ed888e11d97b71d7e97e0f942060cc39d41302aeafd3998247018c6c6750c7490840e0ea4a";
const TRIPLET_SIGNATURE_DIGEST: &str = "576bd29fdf370c480ebbfc6f29822fb0000229f8b9f9ac7a9fe759ddfe32047932446174abbb521b0b5dcc516bd30f609c3d0dfacd7948bb45c9c466ae1297ea";
const ENVELOPE: &str = include_str!("vectors/envelope.hex");
const SYMMETRIC_ENVELOPE: &str = "8dfd64f9dcc4fd6ac211d9a72f000000574ef3a7c2a887bc99805cd7ab03208fcf239912b30c6d2d537165497fbd381d2d13c8492bd96f7e9bfc6b9f079ef5";

fn seed() -> Zeroizing<[u8; MASTER_SEED_LEN]> {
	let mut seed = Zeroizing::new([0u8; MASTER_SEED_LEN]);
	qos_hex::decode_to_buf(SEED, &mut *seed).unwrap();
	seed
}

fn digest(bytes: &[u8]) -> String {
	qos_hex::encode(&keccak512_fields(&[bytes]))
}

fn derived(customization: &str, length: usize) -> Vec<u8> {
	let mut out = vec![0u8; length];
	derive_secret(&seed(), customization, &mut out);
	out
}

fn signing_seed<S: Scheme>() -> Vec<u8> {
	derived(&format!("{SIGNING_SEED_CUSTOMIZATION}{}", S::NAME), S::SEED_BYTES)
}

fn signature_digest<S: Scheme>() -> String {
	digest(
		&HybridPair::<S>::from_master_seed(&seed())
			.unwrap()
			.sign(MESSAGE)
			.unwrap(),
	)
}

#[test]
#[ignore = "prints fresh vectors; run only to create them for a new format"]
fn print_vectors() {
	let pair = PairKey::from_master_seed(&seed()).unwrap();
	let triplet = TripletKey::from_master_seed(&seed()).unwrap();
	let lines = [
		(
			"SEALING_SEED_DIGEST",
			digest(&derived(SEALING_SEED_CUSTOMIZATION, RECIPIENT_SEED_BYTES)),
		),
		("PAIR_SIGNING_SEED_DIGEST", digest(&signing_seed::<Pair>())),
		("TRIPLET_SIGNING_SEED_DIGEST", digest(&signing_seed::<Triplet>())),
		(
			"AES_GCM_256_SECRET",
			qos_hex::encode(&derived(AES_GCM_256_CUSTOMIZATION, 32)),
		),
		("PAIR_PUBLIC_KEY_DIGEST", digest(&pair.public_key().to_bytes())),
		("TRIPLET_PUBLIC_KEY_DIGEST", digest(&triplet.public_key().to_bytes())),
		(
			"PAIR_ATTESTATION_BINDING",
			qos_hex::encode(&pair.public_key().attestation_binding()),
		),
		(
			"TRIPLET_ATTESTATION_BINDING",
			qos_hex::encode(&triplet.public_key().attestation_binding()),
		),
		("PAIR_SIGNATURE_DIGEST", signature_digest::<Pair>()),
		("TRIPLET_SIGNATURE_DIGEST", signature_digest::<Triplet>()),
		(
			"SYMMETRIC_ENVELOPE",
			qos_hex::encode(&pair.aes_gcm_256_encrypt(MESSAGE).unwrap()),
		),
	];
	for (name, value) in lines {
		println!("{name} {value}");
	}
	std::fs::write(
		concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/envelope.hex"),
		qos_hex::encode(&pair.public_key().encrypt(MESSAGE).unwrap()),
	)
	.unwrap();
}

#[test]
fn derived_seeds_are_pinned() {
	assert_eq!(
		digest(&derived(SEALING_SEED_CUSTOMIZATION, RECIPIENT_SEED_BYTES)),
		SEALING_SEED_DIGEST
	);
	assert_eq!(digest(&signing_seed::<Pair>()), PAIR_SIGNING_SEED_DIGEST);
	assert_eq!(digest(&signing_seed::<Triplet>()), TRIPLET_SIGNING_SEED_DIGEST);
	assert_eq!(
		qos_hex::encode(&derived(AES_GCM_256_CUSTOMIZATION, 32)),
		AES_GCM_256_SECRET
	);
	assert_eq!(
		qos_hex::encode(
			&PairKey::from_master_seed(&seed()).unwrap().aes_gcm_256_secret()[..]
		),
		AES_GCM_256_SECRET
	);
}

#[test]
fn public_keys_and_bindings_are_pinned() {
	let pair = PairKey::from_master_seed(&seed()).unwrap().public_key();
	let triplet = TripletKey::from_master_seed(&seed()).unwrap().public_key();

	assert_eq!(digest(&pair.to_bytes()), PAIR_PUBLIC_KEY_DIGEST);
	assert_eq!(digest(&triplet.to_bytes()), TRIPLET_PUBLIC_KEY_DIGEST);
	assert_eq!(
		qos_hex::encode(&pair.attestation_binding()),
		PAIR_ATTESTATION_BINDING
	);
	assert_eq!(
		qos_hex::encode(&triplet.attestation_binding()),
		TRIPLET_ATTESTATION_BINDING
	);
}

#[test]
fn signatures_are_pinned() {
	assert_eq!(signature_digest::<Pair>(), PAIR_SIGNATURE_DIGEST);
	assert_eq!(signature_digest::<Triplet>(), TRIPLET_SIGNATURE_DIGEST);
}

#[test]
fn envelopes_open() {
	let pair = PairKey::from_master_seed(&seed()).unwrap();

	let envelope = qos_hex::decode(ENVELOPE.trim()).unwrap();
	assert_eq!(&pair.decrypt(&envelope).unwrap()[..], MESSAGE);

	let symmetric = qos_hex::decode(SYMMETRIC_ENVELOPE).unwrap();
	assert_eq!(&pair.aes_gcm_256_decrypt(&symmetric).unwrap()[..], MESSAGE);
}
