use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, SerDes};
use p521::elliptic_curve::ecdh::diffie_hellman;
use p521::elliptic_curve::sec1::ToEncodedPoint;
use p521::{NonZeroScalar, PublicKey};
use zeroize::Zeroize;

use crate::domain::Domain;
use crate::error::{Error, Result};
use crate::members::p521_scalar;
use crate::sealing::keys::p521_point;
use crate::sealing::schedule::{self, MessageKey};
use crate::sealing::{
    ENCAPSULATION_RANDOMNESS_BYTES, HQC_CIPHERTEXT_BYTES, P521_POINT_BYTES, RecipientKeypair,
    RecipientPublicKey, SALT_BYTES, Sealed, SealedReply,
};

/// The KMAC256 customisation a sealing's ephemeral P-521 scalar is sampled under.
const EPHEMERAL_SCALAR_CUSTOMIZATION: &str = "umbra/hybrid-crypto/v2/seal/p521-ephemeral";

const ML_KEM_RANDOMNESS_BYTES: usize = 32;
const HQC_MESSAGE_BYTES: usize = hqc5::params::MSG_BYTES;
const HQC_SALT_BYTES: usize = hqc5::params::SALT_BYTES;

fn p521_secret(scalar: &NonZeroScalar, point: &PublicKey) -> SecretBytes {
    SecretBytes::new(
        diffie_hellman(scalar, point.as_affine())
            .raw_secret_bytes()
            .to_vec(),
    )
}
use crate::secret::SecretBytes;

/// One exchange's shared secret, domain and binding, which both ends hold after a body is sealed
/// and opened. It seals or opens one reply and is then spent.
///
/// The shared secret is zeroed on drop, and `Debug` output shows it redacted.
#[derive(Debug)]
pub struct Session {
    shared_secret: SecretBytes,
    domain: Domain,
    binding: Vec<u8>,
}

impl Session {
    /// Returns the domain the body was sealed under.
    #[must_use]
    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    /// Returns the binding the body was sealed under.
    #[must_use]
    pub fn binding(&self) -> &[u8] {
        &self.binding
    }

    /// Seals the reply to the body this session opened, under the salt σ.
    ///
    /// σ must be fresh for every reply, from a uniform source: a replayed body gives the same
    /// shared secret, and two replies under one σ would share a key and nonce.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooLong`] when `plaintext` is longer than AES-256-GCM seals.
    pub fn seal_reply(self, salt: &[u8; SALT_BYTES], plaintext: &[u8]) -> Result<SealedReply> {
        let message_key = schedule::reply_key(&self.shared_secret, &self.domain, salt);
        let associated = schedule::reply_associated_data(&self.domain, &self.binding, salt);
        Ok(SealedReply::new(
            *salt,
            seal_body(&message_key, &associated, plaintext)?,
        ))
    }

    /// Opens the reply to the body this session sealed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Refused`] when the reply does not authenticate under this session's
    /// shared secret, domain and binding and its salt.
    pub fn open_reply(self, reply: &SealedReply) -> Result<SecretBytes> {
        let message_key = schedule::reply_key(&self.shared_secret, &self.domain, reply.salt());
        let associated = schedule::reply_associated_data(&self.domain, &self.binding, reply.salt());
        open_body(&message_key, &associated, reply.body())
    }
}

/// Seals `plaintext` to `recipient` under `domain` and `binding`, and returns the sealed body and
/// the sender's [`Session`] for its reply.
///
/// `randomness` is ML-KEM-1024's encapsulation seed `m` (32 bytes), HQC-5's `m` (32 bytes) and
/// salt (16 bytes), then 64 bytes from which the ephemeral P-521 scalar is sampled: the first of
/// `KMAC256(those bytes, counter, 528, S)`, counter a byte from zero and `S`
/// `umbra/hybrid-crypto/v2/seal/p521-ephemeral`, that lies in `[1, n)` once its top seven bits are
/// cleared. It must be fresh for every body, from a uniform source.
///
/// # Errors
///
/// - [`Error::InvalidRecipientKey`] when an ML-KEM-1024 or HQC-5 part of `recipient` no longer
///   parses, which a key from [`RecipientPublicKey::from_bytes`] does not cause.
/// - [`Error::TooLong`] when `plaintext` is longer than AES-256-GCM seals.
pub fn seal(
    recipient: &RecipientPublicKey,
    domain: &Domain,
    binding: &[u8],
    plaintext: &[u8],
    randomness: &[u8; ENCAPSULATION_RANDOMNESS_BYTES],
) -> Result<(Sealed, Session)> {
    let (ml_kem_randomness, rest) = randomness.split_at(ML_KEM_RANDOMNESS_BYTES);
    let (hqc_message, rest) = rest.split_at(HQC_MESSAGE_BYTES);
    let (hqc_salt, p521_seed) = rest.split_at(HQC_SALT_BYTES);

    let mut encapsulation_seed = [0u8; ML_KEM_RANDOMNESS_BYTES];
    encapsulation_seed.copy_from_slice(ml_kem_randomness);
    let encapsulation_key = ml_kem_1024::EncapsKey::try_from_bytes(*recipient.ml_kem())
        .map_err(|_| Error::InvalidRecipientKey)?;
    let (ml_kem_shared, ml_kem_ciphertext) =
        encapsulation_key.encaps_from_seed(&encapsulation_seed);
    encapsulation_seed.fill(0);
    let ml_kem_secret = SecretBytes::new(ml_kem_shared.into_bytes().to_vec());
    let ml_kem_ciphertext = ml_kem_ciphertext.into_bytes();

    let hqc_key = hqc5::EncapsulationKey::from_bytes(recipient.hqc())
        .map_err(|_| Error::InvalidRecipientKey)?;
    let mut message = [0u8; HQC_MESSAGE_BYTES];
    message.copy_from_slice(hqc_message);
    let mut salt = [0u8; HQC_SALT_BYTES];
    salt.copy_from_slice(hqc_salt);
    let (hqc_shared, hqc_ciphertext) = hqc5::encaps_derand(&hqc_key, &message, &salt);
    message.fill(0);
    let hqc_secret = SecretBytes::new(hqc_shared.as_bytes().to_vec());
    let mut hqc_ciphertext_bytes = Box::new([0u8; HQC_CIPHERTEXT_BYTES]);
    hqc_ciphertext_bytes.copy_from_slice(hqc_ciphertext.as_bytes());

    let recipient_point = p521_point(recipient.p521()).ok_or(Error::InvalidRecipientKey)?;
    let mut ephemeral_scalar = p521_scalar::sample(p521_seed, &[], EPHEMERAL_SCALAR_CUSTOMIZATION);
    let mut p521_ephemeral = [0u8; P521_POINT_BYTES];
    p521_ephemeral.copy_from_slice(
        PublicKey::from_secret_scalar(&ephemeral_scalar)
            .to_encoded_point(false)
            .as_bytes(),
    );
    let p521_secret = p521_secret(&ephemeral_scalar, &recipient_point);
    ephemeral_scalar.zeroize();

    let shared_secret = schedule::combine(
        &ml_kem_secret,
        &hqc_secret,
        &p521_secret,
        &ml_kem_ciphertext,
        &hqc_ciphertext_bytes,
        &p521_ephemeral,
        recipient,
    );
    let message_key = schedule::sealed_key(&shared_secret, domain);
    let associated = schedule::sealed_associated_data(domain, binding);
    let body = seal_body(&message_key, &associated, plaintext)?;

    Ok((
        Sealed::new(
            ml_kem_ciphertext,
            hqc_ciphertext_bytes,
            p521_ephemeral,
            body,
        ),
        Session {
            shared_secret,
            domain: domain.clone(),
            binding: binding.to_vec(),
        },
    ))
}

/// Opens a body sealed to `recipient` under `domain` and `binding`, and returns the plaintext and
/// the recipient's [`Session`] for the reply.
///
/// # Errors
///
/// Returns [`Error::Refused`] for every failure, as described on that variant, so a refusal
/// does not say which part or which binding failed.
pub fn open(
    recipient: &RecipientKeypair,
    domain: &Domain,
    binding: &[u8],
    sealed: &Sealed,
) -> Result<(SecretBytes, Session)> {
    let mut decapsulation_bytes = [0u8; ml_kem_1024::DK_LEN];
    decapsulation_bytes.copy_from_slice(recipient.ml_kem_decapsulation_key().expose());
    let decapsulation_key = ml_kem_1024::DecapsKey::try_from_bytes(decapsulation_bytes);
    decapsulation_bytes.fill(0);
    let ciphertext = ml_kem_1024::CipherText::try_from_bytes(*sealed.ml_kem_ciphertext())
        .map_err(|_| Error::Refused)?;
    let ml_kem_shared = decapsulation_key
        .and_then(|key| key.try_decaps(&ciphertext))
        .map_err(|_| Error::Refused)?;
    let ml_kem_secret = SecretBytes::new(ml_kem_shared.into_bytes().to_vec());

    let hqc_ciphertext = hqc5::Ciphertext::from_bytes(sealed.hqc_ciphertext().as_slice())
        .map_err(|_| Error::Refused)?;
    let hqc_shared = hqc5::decaps(&recipient.hqc_decapsulation_key(), &hqc_ciphertext);
    let hqc_secret = SecretBytes::new(hqc_shared.as_bytes().to_vec());

    let ephemeral_point = p521_point(sealed.p521_ephemeral()).ok_or(Error::Refused)?;
    let mut recipient_scalar = recipient.p521_scalar();
    let p521_secret = p521_secret(&recipient_scalar, &ephemeral_point);
    recipient_scalar.zeroize();

    let shared_secret = schedule::combine(
        &ml_kem_secret,
        &hqc_secret,
        &p521_secret,
        sealed.ml_kem_ciphertext(),
        sealed.hqc_ciphertext(),
        sealed.p521_ephemeral(),
        recipient.public_key(),
    );
    let message_key = schedule::sealed_key(&shared_secret, domain);
    let associated = schedule::sealed_associated_data(domain, binding);
    let plaintext = open_body(&message_key, &associated, sealed.body())?;

    Ok((
        plaintext,
        Session {
            shared_secret,
            domain: domain.clone(),
            binding: binding.to_vec(),
        },
    ))
}

fn cipher(message_key: &MessageKey) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(message_key.key().expose())
        .expect("the key schedule yields an AES-256 key's width")
}

fn seal_body(message_key: &MessageKey, associated: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    cipher(message_key)
        .encrypt(
            &Nonce::from(*message_key.nonce()),
            Payload {
                msg: plaintext,
                aad: associated,
            },
        )
        .map_err(|_| Error::TooLong)
}

fn open_body(message_key: &MessageKey, associated: &[u8], body: &[u8]) -> Result<SecretBytes> {
    cipher(message_key)
        .decrypt(
            &Nonce::from(*message_key.nonce()),
            Payload {
                msg: body,
                aad: associated,
            },
        )
        .map(SecretBytes::new)
        .map_err(|_| Error::Refused)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealing::{RECIPIENT_SEED_BYTES, TAG_BYTES};

    const BODY: &[u8] = b"a sealed claim";
    const BINDING: &[u8] = b"POST /v1/claims 1763337600";

    fn recipient() -> RecipientKeypair {
        RecipientKeypair::derive(&[0x11; RECIPIENT_SEED_BYTES])
    }

    fn domain(name: &str) -> Domain {
        Domain::new(name).expect("a test domain is printable ASCII")
    }

    fn sealed() -> (Sealed, Session) {
        seal(
            recipient().public_key(),
            &domain("umbra/test/v1/route"),
            BINDING,
            BODY,
            &[0x22; ENCAPSULATION_RANDOMNESS_BYTES],
        )
        .expect("a valid recipient key seals")
    }

    fn opened(sealed: &Sealed, domain_name: &str, binding: &[u8]) -> Result<Vec<u8>> {
        open(&recipient(), &domain(domain_name), binding, sealed)
            .map(|(body, _)| body.expose().to_vec())
    }

    fn edited(sealed: &Sealed, edit: impl FnOnce(&mut Vec<u8>)) -> Sealed {
        let mut bytes = sealed.to_bytes();
        edit(&mut bytes);
        Sealed::from_bytes(&bytes).expect("the edit keeps the length")
    }

    #[test]
    fn a_body_and_its_reply_round_trip() {
        let (envelope, sender) = sealed();
        let received = Sealed::from_bytes(&envelope.to_bytes()).expect("well formed");
        let (body, receiver) = open(
            &recipient(),
            &domain("umbra/test/v1/route"),
            BINDING,
            &received,
        )
        .expect("the recipient opens");
        assert_eq!(body.expose(), BODY);
        assert_eq!(receiver.domain(), sender.domain());
        assert_eq!(receiver.binding(), sender.binding());

        let reply = receiver
            .seal_reply(&[0x33; SALT_BYTES], b"accepted")
            .expect("seals");
        let received = SealedReply::from_bytes(&reply.to_bytes()).expect("well formed");
        assert_eq!(
            sender.open_reply(&received).expect("opens").expose(),
            b"accepted"
        );
    }

    #[test]
    fn an_empty_body_is_its_tag_alone() {
        let (envelope, _) = seal(
            recipient().public_key(),
            &domain("umbra/test/v1/route"),
            b"",
            b"",
            &[0x44; ENCAPSULATION_RANDOMNESS_BYTES],
        )
        .expect("seals");
        assert_eq!(envelope.body().len(), TAG_BYTES);
        assert_eq!(
            opened(&envelope, "umbra/test/v1/route", b""),
            Ok(Vec::new())
        );
    }

    #[test]
    fn a_body_moved_to_another_domain_or_binding_is_refused() {
        let (envelope, _) = sealed();
        assert_eq!(
            opened(&envelope, "umbra/other/v1/route", BINDING),
            Err(Error::Refused),
            "the domain is in the key schedule and the associated data"
        );
        assert_eq!(
            opened(
                &envelope,
                "umbra/test/v1/route",
                b"POST /v1/claims 1763337601"
            ),
            Err(Error::Refused),
            "the binding is in the associated data"
        );
    }

    #[test]
    fn a_body_sealed_to_another_key_is_refused() {
        let (envelope, _) = sealed();
        let stranger = RecipientKeypair::derive(&[0x55; RECIPIENT_SEED_BYTES]);
        assert_eq!(
            open(
                &stranger,
                &domain("umbra/test/v1/route"),
                BINDING,
                &envelope
            )
            .map(|_| ()),
            Err(Error::Refused)
        );
    }

    #[test]
    fn every_altered_byte_class_is_refused() {
        let (envelope, _) = sealed();
        let hqc_start = crate::sealing::ML_KEM_CIPHERTEXT_BYTES;
        let ephemeral_start = hqc_start + HQC_CIPHERTEXT_BYTES;
        let body_start = ephemeral_start + P521_POINT_BYTES;
        for (part, position) in [
            ("ML-KEM ciphertext", 0),
            ("HQC ciphertext", hqc_start),
            ("HQC salt", ephemeral_start - 1),
            ("P-521 ephemeral", ephemeral_start + 1),
            ("ciphertext", body_start),
            ("tag", body_start + BODY.len() + TAG_BYTES - 1),
        ] {
            let altered = edited(&envelope, |bytes| bytes[position] ^= 1);
            assert_eq!(
                opened(&altered, "umbra/test/v1/route", BINDING),
                Err(Error::Refused),
                "a flipped bit in the {part} must be refused"
            );
        }
    }

    #[test]
    fn an_ephemeral_point_that_is_no_uncompressed_curve_point_is_refused() {
        let (envelope, _) = sealed();
        let ephemeral_start = crate::sealing::ML_KEM_CIPHERTEXT_BYTES + HQC_CIPHERTEXT_BYTES;
        let compressed = edited(&envelope, |bytes| bytes[ephemeral_start] = 0x02);
        let zeroed = edited(&envelope, |bytes| {
            bytes[ephemeral_start + 1..ephemeral_start + P521_POINT_BYTES].fill(0);
        });
        for (case, altered) in [("compressed", compressed), ("(0, 0)", zeroed)] {
            assert_eq!(
                opened(&altered, "umbra/test/v1/route", BINDING),
                Err(Error::Refused),
                "a {case} ephemeral is refused before any scalar multiplication"
            );
        }
    }

    #[test]
    fn p521_key_agreement_agrees_with_every_wycheproof_case() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("vectors")
            .join("ecdh-p521-wycheproof.txt");
        let text = std::fs::read_to_string(path).expect("the vendored vector file is present");
        let mut agreed = 0;
        let mut refused = 0;
        for line in text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let fields: Vec<&str> = line.split('|').collect();
            let [identifier, result, flags, public, private, shared] = fields[..] else {
                panic!("a case has six fields: {line}");
            };
            let public = hex::decode(public).expect("hex");
            let private = hex::decode(private).expect("hex");
            let significant = &private[private.iter().take_while(|byte| **byte == 0).count()..];
            let mut representation = p521::FieldBytes::default();
            representation[66 - significant.len()..].copy_from_slice(significant);
            let scalar = NonZeroScalar::from_repr(representation)
                .into_option()
                .expect("every Wycheproof private key is a scalar in [1, n)");
            let ours =
                p521_point(&public).map(|point| hex::encode(p521_secret(&scalar, &point).expose()));
            let uncompressed = public.len() == P521_POINT_BYTES && public[0] == 0x04;
            if result == "valid" && uncompressed {
                assert_eq!(ours.as_deref(), Some(shared), "tcId {identifier} ({flags})");
                agreed += 1;
            } else {
                assert_eq!(
                    ours, None,
                    "tcId {identifier} ({result}, {flags}): an invalid point and any form but the \
                     uncompressed one are refused"
                );
                refused += 1;
            }
        }
        assert!(
            agreed > 0 && refused > 0,
            "the cases must exercise both outcomes"
        );
    }

    #[test]
    fn a_reply_under_another_salt_or_binding_is_refused() {
        let (envelope, sender) = sealed();
        let (_, receiver) = open(
            &recipient(),
            &domain("umbra/test/v1/route"),
            BINDING,
            &envelope,
        )
        .expect("opens");
        let reply = receiver
            .seal_reply(&[0x33; SALT_BYTES], b"accepted")
            .expect("seals");
        let mut resalted = reply.to_bytes();
        resalted[0] ^= 1;
        assert_eq!(
            sender
                .open_reply(&SealedReply::from_bytes(&resalted).expect("same length"))
                .map(|_| ()),
            Err(Error::Refused),
            "the salt is in the reply key and its associated data"
        );

        let (envelope, _) = sealed();
        let (_, receiver) = open(
            &recipient(),
            &domain("umbra/test/v1/route"),
            BINDING,
            &envelope,
        )
        .expect("opens");
        let reply = receiver
            .seal_reply(&[0x33; SALT_BYTES], b"accepted")
            .expect("seals");
        let (_, other_sender) = seal(
            recipient().public_key(),
            &domain("umbra/test/v1/route"),
            b"another binding",
            BODY,
            &[0x22; ENCAPSULATION_RANDOMNESS_BYTES],
        )
        .expect("seals");
        assert_eq!(
            other_sender.open_reply(&reply).map(|_| ()),
            Err(Error::Refused),
            "a reply is bound to the binding of the body it answers"
        );
    }
}
