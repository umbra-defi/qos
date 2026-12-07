use std::path::PathBuf;

use sha3::{Digest, Keccak256};
use umbra_hybrid_crypto::sealing::schedule::{combine, reply_key, sealed_key};
use umbra_hybrid_crypto::sealing::{
    ENCAPSULATION_RANDOMNESS_BYTES, HQC_CIPHERTEXT_BYTES, ML_KEM_CIPHERTEXT_BYTES,
    P521_POINT_BYTES, RECIPIENT_SEED_BYTES, RecipientKeypair, RecipientPublicKey, SALT_BYTES,
    Sealed, SealedReply, open, seal,
};
use umbra_hybrid_crypto::signing::{
    Pair, Scheme, Signature, SigningKey, Triplet, VerifyingKey, bound_message,
};
use umbra_hybrid_crypto::{Domain, SecretBytes};

const HEADER: &str = "\
# umbra hybrid-crypto vectors
#
# bound|scheme|verifying_key_hex|domain|message_hex|bound_message_hex
# sign|scheme|seed_hex|domain|message_hex|verifying_key_hex|signature_keccak256_hex
# combine|ml_kem_secret_hex|hqc_secret_hex|p521_secret_hex|ml_kem_ciphertext_hex|hqc_ciphertext_hex|p521_ephemeral_hex|recipient_public_key_hex|shared_secret_hex
# sealed_key|shared_secret_hex|domain|key_hex|nonce_hex
# reply_key|shared_secret_hex|domain|salt_hex|key_hex|nonce_hex
# seal|seed_hex|randomness_hex|domain|binding_hex|plaintext_hex|salt_hex|reply_hex|sealed_hex|sealed_reply_hex
#
# bound, combine, sealed_key and reply_key lines check one step each from fixed inputs, so a
# mismatch in an independent implementation localizes to the step. sign lines check the whole
# signature: the verifying key the seed derives, and the Keccak-256 of the deterministic signature,
# which then verifies. seal lines check the whole exchange: the recipient key the seed derives,
# the body sealed with the randomness and opened again, and the reply sealed under the salt and
# opened by the sender. scheme is the scheme's name; domain is ASCII.
#
# Asserted by libs/rust/hybrid-crypto (tests/vectors.rs). Regenerate with the ignored emitter there.
";

const DOMAINS: &[&str] = &[
    "umbra/coprocessor/v1/claim",
    "umbra/guardian/v1/admin-route",
];

const MESSAGES: &[&[u8]] = &[b"", b"a claim to settle"];

struct SealCase {
    seed: u8,
    randomness: u8,
    domain: &'static str,
    binding: &'static [u8],
    plaintext: &'static [u8],
    salt: u8,
    reply: &'static [u8],
}

const SEAL_CASES: &[SealCase] = &[
    SealCase {
        seed: 0x01,
        randomness: 0x02,
        domain: "umbra/coprocessor/v1/route",
        binding: b"POST /v1/claims 1763337600",
        plaintext: b"a sealed claim",
        salt: 0x03,
        reply: b"accepted",
    },
    SealCase {
        seed: 0x04,
        randomness: 0x05,
        domain: "umbra/guardian/v1/shard",
        binding: b"",
        plaintext: b"",
        salt: 0x06,
        reply: b"",
    },
];

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join("hybrid-crypto.txt")
}

fn hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn unhex(field: &str) -> Vec<u8> {
    hex::decode(field).unwrap_or_else(|_| panic!("a vector field is hex: {field}"))
}

fn array<const N: usize>(field: &str) -> [u8; N] {
    unhex(field)
        .try_into()
        .unwrap_or_else(|_| panic!("a vector field is {N} bytes"))
}

fn domain(name: &str) -> Domain {
    Domain::new(name).expect("a vector domain is printable ASCII")
}

fn pattern(length: usize, step: u8) -> Vec<u8> {
    (0..length)
        .map(|index| (index as u8).wrapping_mul(step).wrapping_add(step))
        .collect()
}

fn sign_line<S: Scheme>(step: u8, domain_name: &str, message: &[u8]) -> String {
    let seed = pattern(S::SEED_BYTES, step);
    let key = SigningKey::<S>::derive(&seed).expect("a full seed derives");
    let signature = key.sign(&domain(domain_name), message).expect("signs");
    format!(
        "sign|{}|{}|{domain_name}|{}|{}|{}",
        S::NAME,
        hex(&seed),
        hex(message),
        hex(key.verifying_key().as_bytes()),
        hex(&Keccak256::digest(signature.as_bytes())),
    )
}

fn bound_line<S: Scheme>(step: u8, domain_name: &str, message: &[u8]) -> String {
    let key = SigningKey::<S>::derive(&pattern(S::SEED_BYTES, step)).expect("a full seed derives");
    let bound = bound_message::<S>(&domain(domain_name), key.verifying_key(), message);
    format!(
        "bound|{}|{}|{domain_name}|{}|{}",
        S::NAME,
        hex(key.verifying_key().as_bytes()),
        hex(message),
        hex(&bound)
    )
}

fn signing_lines() -> Vec<String> {
    let mut lines = Vec::new();
    for domain_name in DOMAINS {
        for message in MESSAGES {
            lines.push(bound_line::<Pair>(0x0b, domain_name, message));
            lines.push(bound_line::<Triplet>(0x0d, domain_name, message));
        }
    }
    lines.push(sign_line::<Pair>(0x13, DOMAINS[0], MESSAGES[1]));
    lines.push(sign_line::<Pair>(0x29, DOMAINS[1], MESSAGES[0]));
    lines.push(sign_line::<Triplet>(0x37, DOMAINS[0], MESSAGES[1]));
    lines.push(sign_line::<Triplet>(0x4b, DOMAINS[1], MESSAGES[0]));
    lines
}

fn schedule_lines() -> Vec<String> {
    let recipient = RecipientKeypair::derive(&[0x41; RECIPIENT_SEED_BYTES]);
    let ml_kem_secret = SecretBytes::new(vec![0x42; 32]);
    let hqc_secret = SecretBytes::new(vec![0x43; 32]);
    let p521_secret = SecretBytes::new(vec![0x47; 66]);
    let ml_kem_ciphertext = [0x44; ML_KEM_CIPHERTEXT_BYTES];
    let hqc_ciphertext = [0x48; HQC_CIPHERTEXT_BYTES];
    let ephemeral = [0x45; P521_POINT_BYTES];
    let shared = combine(
        &ml_kem_secret,
        &hqc_secret,
        &p521_secret,
        &ml_kem_ciphertext,
        &hqc_ciphertext,
        &ephemeral,
        recipient.public_key(),
    );
    let mut lines = vec![format!(
        "combine|{}|{}|{}|{}|{}|{}|{}|{}",
        hex(ml_kem_secret.expose()),
        hex(hqc_secret.expose()),
        hex(p521_secret.expose()),
        hex(&ml_kem_ciphertext),
        hex(&hqc_ciphertext),
        hex(&ephemeral),
        hex(&recipient.public_key().to_bytes()),
        hex(shared.expose()),
    )];
    for domain_name in DOMAINS {
        let key = sealed_key(&shared, &domain(domain_name));
        lines.push(format!(
            "sealed_key|{}|{domain_name}|{}|{}",
            hex(shared.expose()),
            hex(key.key().expose()),
            hex(key.nonce()),
        ));
        let salt = [0x46; SALT_BYTES];
        let key = reply_key(&shared, &domain(domain_name), &salt);
        lines.push(format!(
            "reply_key|{}|{domain_name}|{}|{}|{}",
            hex(shared.expose()),
            hex(&salt),
            hex(key.key().expose()),
            hex(key.nonce()),
        ));
    }
    lines
}

fn seal_line(case: &SealCase) -> String {
    let seed = [case.seed; RECIPIENT_SEED_BYTES];
    let randomness = [case.randomness; ENCAPSULATION_RANDOMNESS_BYTES];
    let salt = [case.salt; SALT_BYTES];
    let recipient = RecipientKeypair::derive(&seed);
    let (sealed, _) = seal(
        recipient.public_key(),
        &domain(case.domain),
        case.binding,
        case.plaintext,
        &randomness,
    )
    .expect("seals");
    let (_, receiver) =
        open(&recipient, &domain(case.domain), case.binding, &sealed).expect("opens");
    let reply = receiver.seal_reply(&salt, case.reply).expect("seals");
    format!(
        "seal|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        hex(&seed),
        hex(&randomness),
        case.domain,
        hex(case.binding),
        hex(case.plaintext),
        hex(&salt),
        hex(case.reply),
        hex(&sealed.to_bytes()),
        hex(&reply.to_bytes()),
    )
}

fn body() -> String {
    let mut lines = signing_lines();
    lines.extend(schedule_lines());
    lines.extend(SEAL_CASES.iter().map(seal_line));
    lines.join("\n")
}

fn check_sign<S: Scheme>(fields: &[&str]) {
    let [seed, domain_name, message, verifying_key, signature_digest] = fields else {
        panic!("a sign line has six fields");
    };
    let key = SigningKey::<S>::derive(&unhex(seed)).expect("a full seed derives");
    assert_eq!(
        hex(key.verifying_key().as_bytes()),
        *verifying_key,
        "{} key derivation changed",
        S::NAME
    );
    let parsed = VerifyingKey::<S>::from_bytes(&unhex(verifying_key)).expect("the key parses");
    let signature = key
        .sign(&domain(domain_name), &unhex(message))
        .expect("signs");
    assert_eq!(
        hex(&Keccak256::digest(signature.as_bytes())),
        *signature_digest,
        "{} signing changed",
        S::NAME
    );
    let reparsed = Signature::<S>::from_bytes(signature.as_bytes()).expect("the length holds");
    assert_eq!(
        parsed.verify(&domain(domain_name), &unhex(message), &reparsed),
        Ok(()),
        "a committed {} signature must verify",
        S::NAME
    );
}

fn check_line(line: &str) {
    let fields: Vec<&str> = line.split('|').collect();
    match fields.as_slice() {
        ["bound", scheme, key, domain_name, message, expected] => {
            let bound = match *scheme {
                name if name == Pair::NAME => bound_message::<Pair>(
                    &domain(domain_name),
                    &VerifyingKey::from_bytes(&unhex(key)).expect("the key parses"),
                    &unhex(message),
                )
                .to_vec(),
                name if name == Triplet::NAME => bound_message::<Triplet>(
                    &domain(domain_name),
                    &VerifyingKey::from_bytes(&unhex(key)).expect("the key parses"),
                    &unhex(message),
                )
                .to_vec(),
                other => panic!("unknown scheme {other}"),
            };
            assert_eq!(hex(&bound), *expected, "the bound message changed");
        }
        ["sign", scheme, rest @ ..] => match *scheme {
            name if name == Pair::NAME => check_sign::<Pair>(rest),
            name if name == Triplet::NAME => check_sign::<Triplet>(rest),
            other => panic!("unknown scheme {other}"),
        },
        [
            "combine",
            ml_kem_secret,
            hqc_secret,
            p521_secret,
            ml_kem_ciphertext,
            hqc_ciphertext,
            ephemeral,
            recipient,
            expected,
        ] => {
            let shared = combine(
                &SecretBytes::new(unhex(ml_kem_secret)),
                &SecretBytes::new(unhex(hqc_secret)),
                &SecretBytes::new(unhex(p521_secret)),
                &array(ml_kem_ciphertext),
                &array(hqc_ciphertext),
                &array(ephemeral),
                &RecipientPublicKey::from_bytes(&unhex(recipient)).expect("the key parses"),
            );
            assert_eq!(hex(shared.expose()), *expected, "the combiner changed");
        }
        ["sealed_key", shared, domain_name, key, nonce] => {
            let derived = sealed_key(&SecretBytes::new(unhex(shared)), &domain(domain_name));
            assert_eq!(hex(derived.key().expose()), *key, "the sealed key changed");
            assert_eq!(hex(derived.nonce()), *nonce, "the sealed nonce changed");
        }
        ["reply_key", shared, domain_name, salt, key, nonce] => {
            let derived = reply_key(
                &SecretBytes::new(unhex(shared)),
                &domain(domain_name),
                &array(salt),
            );
            assert_eq!(hex(derived.key().expose()), *key, "the reply key changed");
            assert_eq!(hex(derived.nonce()), *nonce, "the reply nonce changed");
        }
        [
            "seal",
            seed,
            randomness,
            domain_name,
            binding,
            plaintext,
            salt,
            reply,
            sealed,
            sealed_reply,
        ] => {
            let recipient = RecipientKeypair::derive(&array(seed));
            let (resealed, sender) = seal(
                recipient.public_key(),
                &domain(domain_name),
                &unhex(binding),
                &unhex(plaintext),
                &array(randomness),
            )
            .expect("seals");
            assert_eq!(hex(&resealed.to_bytes()), *sealed, "sealing changed");

            let received = Sealed::from_bytes(&unhex(sealed)).expect("well formed");
            let (opened, receiver) =
                open(&recipient, &domain(domain_name), &unhex(binding), &received)
                    .expect("the committed body opens");
            assert_eq!(hex(opened.expose()), *plaintext);

            let resealed_reply = receiver
                .seal_reply(&array(salt), &unhex(reply))
                .expect("seals");
            assert_eq!(
                hex(&resealed_reply.to_bytes()),
                *sealed_reply,
                "reply sealing changed"
            );
            let received = SealedReply::from_bytes(&unhex(sealed_reply)).expect("well formed");
            assert_eq!(
                hex(sender
                    .open_reply(&received)
                    .expect("the sender opens")
                    .expose()),
                *reply
            );
        }
        _ => panic!("unrecognised vector line: {line}"),
    }
}

#[test]
fn the_committed_vectors_hold() {
    let contents = std::fs::read_to_string(vectors_path()).expect("the vectors are committed");
    let header = contents
        .lines()
        .take_while(|line| line.starts_with('#'))
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    assert_eq!(header, HEADER, "the header documents the line formats");
    let lines: Vec<&str> = contents
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        body().lines().count(),
        "every emitted case is committed"
    );
    lines.into_iter().for_each(check_line);
}

#[test]
#[ignore = "emitter: rewrites the committed vectors"]
fn emit_hybrid_crypto_vectors() {
    std::fs::write(vectors_path(), format!("{HEADER}{}\n", body())).expect("writing the vectors");
}
