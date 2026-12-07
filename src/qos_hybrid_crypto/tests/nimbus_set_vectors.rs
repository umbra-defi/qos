use std::path::PathBuf;

use sha2::{Digest, Sha256};
use umbra_hybrid_crypto::nimbus_set::{SetDescription, SetSignature, SetSignatureError};

struct Fixture {
    description: Vec<u8>,
    set_id: [u8; 32],
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn fixture(label: &str) -> Fixture {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join("nimbus-set-signatures.txt");
    let text = std::fs::read_to_string(&path).expect("the NimbusOS fixture file is present");
    let line = text
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .find(|line| line.split('|').next() == Some(label))
        .unwrap_or_else(|| panic!("the fixture file has no {label} case"));
    let fields: Vec<Vec<u8>> = line
        .split('|')
        .skip(1)
        .map(|field| hex::decode(field).expect("fixture fields are hex"))
        .collect();
    assert_eq!(fields.len(), 4, "{label} is malformed");
    Fixture {
        description: fields[0].clone(),
        set_id: fields[1].clone().try_into().expect("a set ID is 32 bytes"),
        message: fields[2].clone(),
        signature: fields[3].clone(),
    }
}

fn decoded(label: &str) -> (Fixture, SetDescription, SetSignature) {
    let fixture = fixture(label);
    let set = SetDescription::decode(&fixture.description).expect("a NimbusOS hybrid set decodes");
    let signature = SetSignature::decode(&fixture.signature).expect("a NimbusOS signature decodes");
    (fixture, set, signature)
}

#[test]
fn nimbus_os_signatures_by_both_hybrid_sets_verify() {
    for label in ["hybrid-signing", "hybrid-reordered"] {
        let (fixture, set, signature) = decoded(label);
        assert_eq!(
            set.set_id(),
            fixture.set_id,
            "{label}: the set ID must be the one NimbusOS computed"
        );
        assert_eq!(
            signature.verify(&set, &fixture.message),
            Ok(fixture.set_id),
            "{label}: NimbusOS accepted this signature, so this verifier must"
        );
        assert_eq!(
            set.encode(),
            fixture.description,
            "{label}: the description re-encodes to NimbusOS's bytes"
        );
        assert_eq!(
            signature.encode(),
            fixture.signature,
            "{label}: the signature re-encodes to NimbusOS's bytes"
        );
    }
}

#[test]
fn a_signature_missing_any_one_member_signature_is_refused() {
    let (fixture, set, signature) = decoded("hybrid-signing");
    for position in 0..signature.signatures.len() {
        let mut missing = signature.clone();
        missing.signatures.remove(position);
        let reread = SetSignature::decode(&missing.encode()).expect("two signatures still decode");
        assert_eq!(
            reread.verify(&set, &fixture.message),
            Err(SetSignatureError::SignatureCount),
            "without member {position}'s signature the approval rests on two algorithms"
        );
    }
}

#[test]
fn a_signature_with_any_one_member_signature_altered_is_refused() {
    let (fixture, set, signature) = decoded("hybrid-signing");
    for position in 0..signature.signatures.len() {
        let mut altered = signature.clone();
        let middle = altered.signatures[position].len() / 2;
        altered.signatures[position][middle] ^= 1;
        assert_eq!(
            altered.verify(&set, &fixture.message),
            Err(SetSignatureError::MemberRefused { position }),
            "a flipped bit in member {position}'s signature must void the approval"
        );
    }
}

#[test]
fn a_signature_is_refused_over_a_different_message() {
    let (fixture, set, signature) = decoded("hybrid-signing");
    let other = b"another intent digest";
    assert_eq!(
        signature.verify(&set, other),
        Err(SetSignatureError::OtherMessage),
        "the signature's digest names the message it signed"
    );
    let mut redigested = signature.clone();
    redigested.message_digest = Sha256::digest(other).into();
    assert_eq!(
        redigested.verify(&set, other),
        Err(SetSignatureError::MemberRefused { position: 0 }),
        "rewriting the digest does not make the members' signatures cover another message"
    );
    assert!(signature.verify(&set, &fixture.message).is_ok());
}

#[test]
fn a_signature_is_refused_under_a_different_set_id() {
    let (fixture, set, signature) = decoded("hybrid-signing");
    let mut renamed = signature.clone();
    renamed.set_id[0] ^= 1;
    assert_eq!(
        renamed.verify(&set, &fixture.message),
        Err(SetSignatureError::OtherSet),
        "a signature naming another set ID is not this set's"
    );
    let (_, reordered, _) = decoded("hybrid-reordered");
    assert_eq!(
        signature.verify(&reordered, &fixture.message),
        Err(SetSignatureError::OtherSet),
        "a different set of the same algorithms has another ID"
    );
}

#[test]
fn a_nimbus_os_set_with_the_wrong_algorithms_is_refused() {
    let fixture = fixture("without-slh-dsa");
    assert!(
        SetSignature::decode(&fixture.signature).is_ok(),
        "the signature itself is well formed; the refusal must come from the set"
    );
    assert_eq!(
        SetDescription::decode(&fixture.description),
        Err(SetSignatureError::UnsupportedSet),
        "NimbusOS accepts an ML-DSA-87 and Ed25519 set, but an approval needs SLH-DSA too"
    );
}
