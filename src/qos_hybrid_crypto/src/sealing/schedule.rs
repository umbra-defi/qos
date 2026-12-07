//! The key schedule: the combiner that joins the three shared secrets, the AES-256-GCM key and
//! nonce of each direction, and the associated data each direction authenticates.
//!
//! [`combine`] gives the shared secret `ss`; [`sealed_key`] and [`reply_key`] give each
//! direction's key and nonce; [`sealed_associated_data`] and [`reply_associated_data`] give the
//! bytes each authenticates. Every function is deterministic, so an independent implementation can
//! check each step.
//!
//! # Field encoding
//!
//! A variable-length field `field(x)` is `x`'s length as an 8-byte little-endian `u64`, then `x`.

use crate::domain::Domain;
use crate::hash::kmac256;
use crate::sealing::{
    HQC_CIPHERTEXT_BYTES, ML_KEM_CIPHERTEXT_BYTES, P521_POINT_BYTES, RECIPIENT_PUBLIC_KEY_BYTES,
    RecipientPublicKey, SALT_BYTES,
};
use crate::secret::SecretBytes;

/// The KMAC256 customisation string `S` of [`combine`].
pub const COMBINER_CUSTOMIZATION: &str = "umbra/hybrid-crypto/v2/seal/combine";

/// The KMAC256 customisation string `S` of [`sealed_key`] and [`reply_key`].
pub const SCHEDULE_CUSTOMIZATION: &str = "umbra/hybrid-crypto/v2/seal/schedule";

/// The label that opens every input of the sealed body's direction.
pub const SEALED_LABEL: &[u8] = b"sealed";

/// The label that opens every input of the reply's direction.
pub const REPLY_LABEL: &[u8] = b"reply";

/// Length of the shared secret `ss`.
pub const SHARED_SECRET_BYTES: usize = 32;

/// Length of an AES-256-GCM key.
pub const KEY_BYTES: usize = 32;

/// Length of an AES-256-GCM nonce.
pub const NONCE_BYTES: usize = 12;

/// The AES-256-GCM key and nonce of one direction of one exchange: the first [`KEY_BYTES`] and the
/// last [`NONCE_BYTES`] of one KMAC256 output.
///
/// Each key seals exactly one body, so its nonce is never reused.
#[derive(Clone, Debug)]
pub struct MessageKey {
    key: SecretBytes,
    nonce: [u8; NONCE_BYTES],
}

impl MessageKey {
    /// Returns the AES-256-GCM key.
    #[must_use]
    pub fn key(&self) -> &SecretBytes {
        &self.key
    }

    /// Returns the AES-256-GCM nonce.
    #[must_use]
    pub fn nonce(&self) -> &[u8; NONCE_BYTES] {
        &self.nonce
    }
}

/// Joins the ML-KEM-1024, HQC-5 and ECDH P-521 shared secrets into `ss`, binding all three
/// ciphertexts and all three parts of the recipient key.
///
/// `ss = KMAC256(K, X, 256, S)` with `K = ml_kem_secret ‖ hqc_secret ‖ p521_secret`,
/// `X = ml_kem_ciphertext ‖ hqc_ciphertext ‖ p521_ephemeral ‖ recipient.ml_kem ‖ recipient.hqc ‖
/// recipient.p521` and `S` [`COMBINER_CUSTOMIZATION`]. The P-521 secret is the shared point's
/// x-coordinate, 66 bytes big-endian. Every part of `K` and `X` is fixed-length, so plain
/// concatenation is unambiguous. As in X-Wing, learning `ss` takes all three secrets.
#[must_use]
pub fn combine(
    ml_kem_secret: &SecretBytes,
    hqc_secret: &SecretBytes,
    p521_secret: &SecretBytes,
    ml_kem_ciphertext: &[u8; ML_KEM_CIPHERTEXT_BYTES],
    hqc_ciphertext: &[u8; HQC_CIPHERTEXT_BYTES],
    p521_ephemeral: &[u8; P521_POINT_BYTES],
    recipient: &RecipientPublicKey,
) -> SecretBytes {
    let mut keying_material = SecretBytes::new(
        [
            ml_kem_secret.expose(),
            hqc_secret.expose(),
            p521_secret.expose(),
        ]
        .concat(),
    );
    let mut transcript = Vec::with_capacity(
        ML_KEM_CIPHERTEXT_BYTES
            + HQC_CIPHERTEXT_BYTES
            + P521_POINT_BYTES
            + RECIPIENT_PUBLIC_KEY_BYTES,
    );
    transcript.extend_from_slice(ml_kem_ciphertext);
    transcript.extend_from_slice(hqc_ciphertext);
    transcript.extend_from_slice(p521_ephemeral);
    transcript.extend_from_slice(recipient.ml_kem());
    transcript.extend_from_slice(recipient.hqc());
    transcript.extend_from_slice(recipient.p521());

    let mut shared_secret = SecretBytes::zeroed(SHARED_SECRET_BYTES);
    kmac256(
        keying_material.expose(),
        &transcript,
        COMBINER_CUSTOMIZATION,
        shared_secret.expose_mut(),
    );
    keying_material.expose_mut().fill(0);
    shared_secret
}

/// Derives the sealed body's key and nonce:
/// `KMAC256(ss, field("sealed") ‖ field(domain), 352, S)`, with `S` [`SCHEDULE_CUSTOMIZATION`],
/// split as on [`MessageKey`].
#[must_use]
pub fn sealed_key(shared_secret: &SecretBytes, domain: &Domain) -> MessageKey {
    let mut input = Vec::new();
    push_field(&mut input, SEALED_LABEL);
    push_field(&mut input, domain.as_bytes());
    expand(shared_secret, &input)
}

/// Derives the reply's key and nonce under the salt σ:
/// `KMAC256(ss, field("reply") ‖ field(domain) ‖ σ, 352, S)`, with `S` [`SCHEDULE_CUSTOMIZATION`],
/// split as on [`MessageKey`].
///
/// A replayed sealed body gives the same `ss`, so only a fresh σ per reply keeps two replies from
/// sharing a key and nonce.
#[must_use]
pub fn reply_key(
    shared_secret: &SecretBytes,
    domain: &Domain,
    salt: &[u8; SALT_BYTES],
) -> MessageKey {
    let mut input = Vec::new();
    push_field(&mut input, REPLY_LABEL);
    push_field(&mut input, domain.as_bytes());
    input.extend_from_slice(salt);
    expand(shared_secret, &input)
}

/// Returns what the sealed body authenticates: `field("sealed") ‖ field(domain) ‖ field(binding)`.
#[must_use]
pub fn sealed_associated_data(domain: &Domain, binding: &[u8]) -> Vec<u8> {
    let mut associated = Vec::new();
    push_field(&mut associated, SEALED_LABEL);
    push_field(&mut associated, domain.as_bytes());
    push_field(&mut associated, binding);
    associated
}

/// Returns what a reply authenticates:
/// `field("reply") ‖ field(domain) ‖ field(binding) ‖ σ`.
#[must_use]
pub fn reply_associated_data(domain: &Domain, binding: &[u8], salt: &[u8; SALT_BYTES]) -> Vec<u8> {
    let mut associated = Vec::new();
    push_field(&mut associated, REPLY_LABEL);
    push_field(&mut associated, domain.as_bytes());
    push_field(&mut associated, binding);
    associated.extend_from_slice(salt);
    associated
}

fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn expand(shared_secret: &SecretBytes, input: &[u8]) -> MessageKey {
    let mut output = SecretBytes::zeroed(KEY_BYTES + NONCE_BYTES);
    kmac256(
        shared_secret.expose(),
        input,
        SCHEDULE_CUSTOMIZATION,
        output.expose_mut(),
    );
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&output.expose()[KEY_BYTES..]);
    MessageKey {
        key: SecretBytes::new(output.expose()[..KEY_BYTES].to_vec()),
        nonce,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealing::{RECIPIENT_SEED_BYTES, RecipientKeypair};

    fn domain(name: &str) -> Domain {
        Domain::new(name).expect("a test domain is printable ASCII")
    }

    fn secret(byte: u8) -> SecretBytes {
        SecretBytes::new(vec![byte; SHARED_SECRET_BYTES])
    }

    #[test]
    fn the_associated_data_matches_its_documented_layout() {
        let mut expected = Vec::new();
        expected.extend_from_slice(&6u64.to_le_bytes());
        expected.extend_from_slice(b"sealed");
        expected.extend_from_slice(&3u64.to_le_bytes());
        expected.extend_from_slice(b"a/b");
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.extend_from_slice(b"xy");
        assert_eq!(sealed_associated_data(&domain("a/b"), b"xy"), expected);

        let mut expected = Vec::new();
        expected.extend_from_slice(&5u64.to_le_bytes());
        expected.extend_from_slice(b"reply");
        expected.extend_from_slice(&3u64.to_le_bytes());
        expected.extend_from_slice(b"a/b");
        expected.extend_from_slice(&0u64.to_le_bytes());
        expected.extend_from_slice(&[7; SALT_BYTES]);
        assert_eq!(
            reply_associated_data(&domain("a/b"), b"", &[7; SALT_BYTES]),
            expected
        );
    }

    #[test]
    fn field_lengths_keep_the_domain_and_binding_apart() {
        assert_ne!(
            sealed_associated_data(&domain("a/bc"), b"d"),
            sealed_associated_data(&domain("a/b"), b"cd"),
            "moving bytes across the domain and binding boundary must change the associated data"
        );
    }

    #[test]
    fn the_domain_reaches_both_keys() {
        let first = sealed_key(&secret(1), &domain("umbra/a/v1/x"));
        let second = sealed_key(&secret(1), &domain("umbra/b/v1/x"));
        assert_ne!(first.key().expose(), second.key().expose());
        assert_ne!(first.nonce(), second.nonce());
        let first = reply_key(&secret(1), &domain("umbra/a/v1/x"), &[0; SALT_BYTES]);
        let second = reply_key(&secret(1), &domain("umbra/b/v1/x"), &[0; SALT_BYTES]);
        assert_ne!(first.key().expose(), second.key().expose());
    }

    #[test]
    fn the_two_directions_never_share_a_key_or_nonce() {
        let sealed = sealed_key(&secret(2), &domain("umbra/a/v1/x"));
        let reply = reply_key(&secret(2), &domain("umbra/a/v1/x"), &[0; SALT_BYTES]);
        assert_ne!(sealed.key().expose(), reply.key().expose());
        assert_ne!(sealed.nonce(), reply.nonce());
    }

    #[test]
    fn the_salt_reaches_the_reply_key_and_nonce() {
        let first = reply_key(&secret(3), &domain("umbra/a/v1/x"), &[0; SALT_BYTES]);
        let second = reply_key(&secret(3), &domain("umbra/a/v1/x"), &[1; SALT_BYTES]);
        assert_ne!(first.key().expose(), second.key().expose());
        assert_ne!(first.nonce(), second.nonce());
    }

    #[test]
    fn the_combiner_needs_all_three_secrets_and_binds_the_transcript() {
        let recipient = RecipientKeypair::derive(&[6u8; RECIPIENT_SEED_BYTES])
            .public_key()
            .clone();
        let other_recipient = RecipientKeypair::derive(&[7u8; RECIPIENT_SEED_BYTES])
            .public_key()
            .clone();
        let ml_kem_ciphertext = [7u8; ML_KEM_CIPHERTEXT_BYTES];
        let hqc_ciphertext = [8u8; HQC_CIPHERTEXT_BYTES];
        let ephemeral = [9u8; P521_POINT_BYTES];
        let p521_secret = SecretBytes::new(vec![12; 66]);
        let baseline = combine(
            &secret(10),
            &secret(11),
            &p521_secret,
            &ml_kem_ciphertext,
            &hqc_ciphertext,
            &ephemeral,
            &recipient,
        );
        let flip = |mut bytes: Vec<u8>| {
            bytes[0] ^= 1;
            bytes
        };
        let mut altered_ml_kem = ml_kem_ciphertext;
        altered_ml_kem[0] ^= 1;
        let mut altered_hqc = hqc_ciphertext;
        altered_hqc[0] ^= 1;
        let mut altered_ephemeral = ephemeral;
        altered_ephemeral[0] ^= 1;
        let variants = [
            (
                "ML-KEM secret",
                combine(
                    &secret(13),
                    &secret(11),
                    &p521_secret,
                    &ml_kem_ciphertext,
                    &hqc_ciphertext,
                    &ephemeral,
                    &recipient,
                ),
            ),
            (
                "HQC secret",
                combine(
                    &secret(10),
                    &secret(13),
                    &p521_secret,
                    &ml_kem_ciphertext,
                    &hqc_ciphertext,
                    &ephemeral,
                    &recipient,
                ),
            ),
            (
                "P-521 secret",
                combine(
                    &secret(10),
                    &secret(11),
                    &SecretBytes::new(flip(p521_secret.expose().to_vec())),
                    &ml_kem_ciphertext,
                    &hqc_ciphertext,
                    &ephemeral,
                    &recipient,
                ),
            ),
            (
                "ML-KEM ciphertext",
                combine(
                    &secret(10),
                    &secret(11),
                    &p521_secret,
                    &altered_ml_kem,
                    &hqc_ciphertext,
                    &ephemeral,
                    &recipient,
                ),
            ),
            (
                "HQC ciphertext",
                combine(
                    &secret(10),
                    &secret(11),
                    &p521_secret,
                    &ml_kem_ciphertext,
                    &altered_hqc,
                    &ephemeral,
                    &recipient,
                ),
            ),
            (
                "P-521 ephemeral",
                combine(
                    &secret(10),
                    &secret(11),
                    &p521_secret,
                    &ml_kem_ciphertext,
                    &hqc_ciphertext,
                    &altered_ephemeral,
                    &recipient,
                ),
            ),
            (
                "recipient key",
                combine(
                    &secret(10),
                    &secret(11),
                    &p521_secret,
                    &ml_kem_ciphertext,
                    &hqc_ciphertext,
                    &ephemeral,
                    &other_recipient,
                ),
            ),
        ];
        for (input, variant) in variants {
            assert_ne!(
                baseline, variant,
                "the {input} must reach the shared secret"
            );
        }
    }
}
