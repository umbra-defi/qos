//! Verification of NimbusOS set signatures, byte-compatible with `nimbus-warden-formats`: the set
//! description and set ID (NimbusOS spec S1 to S3) and the set signature (spec H1 to H3).
//!
//! A committee member signs on a NimbusOS device with a signing set of exactly one ML-DSA-87, one
//! SLH-DSA-SHAKE-256s and one Ed25519 key. [`SetDescription`] reads that set and computes its
//! [`SetDescription::set_id`]; [`SetSignature::verify`] accepts a signature only when the set ID
//! matches, the message digest matches and all three members' signatures verify over
//! [`SetSignature::signed_bytes`]. A set of any other algorithms is refused, even one NimbusOS
//! itself would accept.
//!
//! # Examples
//!
//! ```
//! use umbra_hybrid_crypto::nimbus_set::{SetDescription, SetSignature};
//!
//! fn approved(description: &[u8], signature: &[u8], intent_digest: &[u8]) -> bool {
//!     let (Ok(set), Ok(signature)) =
//!         (SetDescription::decode(description), SetSignature::decode(signature))
//!     else {
//!         return false;
//!     };
//!     signature.verify(&set, intent_digest).is_ok()
//! }
//!
//! assert!(!approved(&[0xa0], &[0xa0], b"intent"));
//! ```

use core::fmt;
use std::collections::BTreeMap;

use sha2::Sha256;
use sha3::{Digest, Sha3_256};

use crate::members::{ed25519, ml_dsa, slh_dsa_shake_256s};

/// The version every NimbusOS transfer format carries in field 0.
pub const TRANSFER_VERSION: u64 = 1;

/// The domain every member's signature is framed under (NimbusOS spec H1).
pub const SET_SIGNATURE_DOMAIN: &str = "umbra/nimbus-warden/v1/set-signature";

/// The domain a set's identity is framed under before it is hashed into its ID (spec S2).
pub const SET_ID_DOMAIN: &str = "umbra/nimbus-warden/v1/set-id";

/// The NimbusOS lane code of a signing set.
const SIGNING_LANE: u64 = 1;

/// The fewest and most members, and so signatures, any NimbusOS set has.
const MIN_SET_MEMBERS: usize = 2;
const MAX_SET_MEMBERS: usize = 8;

/// The deepest map nesting NimbusOS's CBOR reader accepts.
const MAX_DEPTH: usize = 3;

/// Why a set description or set signature was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetSignatureError {
    /// The bytes are not the deterministic CBOR the format defines: truncated, trailing bytes,
    /// a non-shortest head, keys out of order, an unsupported type, or a field missing, extra,
    /// of the wrong type or of the wrong length.
    Malformed,
    /// Field 0 names a version other than [`TRANSFER_VERSION`].
    UnsupportedVersion,
    /// The set is not a signing set of exactly one ML-DSA-87, one SLH-DSA-SHAKE-256s and one
    /// Ed25519 key, a key is not its algorithm's length, or a key appears twice.
    UnsupportedSet,
    /// The signature names another set ID, which includes the same keys in another order.
    OtherSet,
    /// The signature carries more or fewer signatures than the set has members.
    SignatureCount,
    /// The signature's message digest is not the SHA-256 of the message.
    OtherMessage,
    /// The message is 4 GiB or longer, which NimbusOS cannot frame.
    MessageTooLong,
    /// The member at `position`, in set order, did not sign the message.
    MemberRefused {
        /// The member's position in the set, from zero.
        position: usize,
    },
}

impl fmt::Display for SetSignatureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => formatter.write_str("malformed NimbusOS encoding"),
            Self::UnsupportedVersion => formatter.write_str("unsupported NimbusOS format version"),
            Self::UnsupportedSet => {
                formatter.write_str("set is not exactly ML-DSA-87, SLH-DSA-SHAKE-256s and Ed25519")
            }
            Self::OtherSet => formatter.write_str("signature names another set"),
            Self::SignatureCount => formatter.write_str("signature count is not the member count"),
            Self::OtherMessage => formatter.write_str("signature is of another message"),
            Self::MessageTooLong => formatter.write_str("message too long to frame"),
            Self::MemberRefused { position } => {
                write!(formatter, "member {position} did not sign the message")
            }
        }
    }
}

impl core::error::Error for SetSignatureError {}

/// A member algorithm this verifier accepts, with its NimbusOS algorithm ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberAlgorithm {
    /// Ed25519 (RFC 8032), verified strictly: canonical, not small-order keys.
    Ed25519,
    /// ML-DSA-87 (FIPS 204), pure, with an empty context.
    MlDsa87,
    /// SLH-DSA-SHAKE-256s (FIPS 205), pure, with an empty context.
    SlhDsaShake256s,
}

impl MemberAlgorithm {
    /// Returns the algorithm ID NimbusOS writes in field 0 of a member.
    pub const fn id(self) -> u64 {
        match self {
            Self::Ed25519 => 1,
            Self::MlDsa87 => 3,
            Self::SlhDsaShake256s => 4,
        }
    }

    /// Returns the length of the algorithm's public key, as NimbusOS encodes it.
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::Ed25519 => ed25519::VERIFYING_KEY_BYTES,
            Self::MlDsa87 => ml_dsa::VERIFYING_KEY_BYTES,
            Self::SlhDsaShake256s => slh_dsa_shake_256s::VERIFYING_KEY_BYTES,
        }
    }

    fn from_id(id: u64) -> Option<Self> {
        [Self::Ed25519, Self::MlDsa87, Self::SlhDsaShake256s]
            .into_iter()
            .find(|algorithm| algorithm.id() == id)
    }

    fn verifies(self, public_key: &[u8], signed: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Ed25519 => ed25519::verifies(public_key, signed, signature),
            Self::MlDsa87 => ml_dsa::verifies(public_key, signed, &[], signature),
            Self::SlhDsaShake256s => {
                slh_dsa_shake_256s::verifies(public_key, signed, &[], signature)
            }
        }
    }
}

/// One member of a set: its algorithm and public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetMember {
    /// The member's algorithm.
    pub algorithm: MemberAlgorithm,
    /// The member's public key, [`MemberAlgorithm::public_key_bytes`] long.
    pub public_key: Vec<u8>,
}

/// A NimbusOS signing set of exactly one ML-DSA-87, one SLH-DSA-SHAKE-256s and one Ed25519 key,
/// in the order its owner made it. The order is part of the set's ID and fixes which signature
/// each member makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetDescription {
    members: Vec<SetMember>,
}

impl SetDescription {
    /// Builds a set from its members, in set order.
    ///
    /// # Errors
    ///
    /// Returns [`SetSignatureError::UnsupportedSet`] unless the members are exactly one of each
    /// [`MemberAlgorithm`], in any order, each key is its algorithm's length, and no key appears
    /// twice.
    pub fn new(members: Vec<SetMember>) -> Result<Self, SetSignatureError> {
        let each_once = [
            MemberAlgorithm::Ed25519,
            MemberAlgorithm::MlDsa87,
            MemberAlgorithm::SlhDsaShake256s,
        ]
        .iter()
        .all(|algorithm| {
            members
                .iter()
                .filter(|member| member.algorithm == *algorithm)
                .count()
                == 1
        });
        let lengths_match = members
            .iter()
            .all(|member| member.public_key.len() == member.algorithm.public_key_bytes());
        let distinct = members.iter().enumerate().all(|(position, member)| {
            members[..position]
                .iter()
                .all(|earlier| earlier.public_key != member.public_key)
        });
        if members.len() != 3 || !each_once || !lengths_match || !distinct {
            return Err(SetSignatureError::UnsupportedSet);
        }
        Ok(Self { members })
    }

    /// Decodes a set description as NimbusOS encodes it (spec S3): deterministic CBOR
    /// `{0: version, 2: lane, 3: {0: {0: algorithm ID, 1: public key}, …}}`.
    ///
    /// # Errors
    ///
    /// - [`SetSignatureError::Malformed`] for anything that is not that encoding.
    /// - [`SetSignatureError::UnsupportedVersion`] for a version other than
    ///   [`TRANSFER_VERSION`].
    /// - [`SetSignatureError::UnsupportedSet`] for an encryption set, an algorithm other than
    ///   the three, or whatever [`SetDescription::new`] refuses.
    pub fn decode(bytes: &[u8]) -> Result<Self, SetSignatureError> {
        let mut fields = open(bytes)?;
        let lane = fields.unsigned(2)?;
        let mut entries = fields.map(3)?;
        let mut members = Vec::new();
        while entries.contains(members.len() as u64) {
            if members.len() == MAX_SET_MEMBERS {
                return Err(SetSignatureError::Malformed);
            }
            let mut member = entries.map(members.len() as u64)?;
            let algorithm = member.unsigned(0)?;
            let public_key = member.byte_string(1)?;
            member.finish()?;
            let algorithm =
                MemberAlgorithm::from_id(algorithm).ok_or(SetSignatureError::UnsupportedSet)?;
            members.push(SetMember {
                algorithm,
                public_key,
            });
        }
        entries.finish()?;
        fields.finish()?;
        if lane != SIGNING_LANE {
            return Err(SetSignatureError::UnsupportedSet);
        }
        Self::new(members)
    }

    /// Returns the description as NimbusOS encodes it, which [`SetDescription::decode`] reads.
    pub fn encode(&self) -> Vec<u8> {
        encode(&Value::Map(BTreeMap::from([
            (0, Value::Unsigned(TRANSFER_VERSION)),
            (2, Value::Unsigned(SIGNING_LANE)),
            (3, self.members_value()),
        ])))
    }

    /// Returns the set ID as NimbusOS computes it (spec S2): SHA3-256 of the deterministic CBOR
    /// `{1: lane, 2: members}` framed under [`SET_ID_DOMAIN`].
    pub fn set_id(&self) -> [u8; 32] {
        let identity = encode(&Value::Map(BTreeMap::from([
            (1, Value::Unsigned(SIGNING_LANE)),
            (2, self.members_value()),
        ])));
        let framed = frame(SET_ID_DOMAIN, &identity).expect("a set identity is a few kilobytes");
        Sha3_256::digest(framed).into()
    }

    /// Returns the members, in set order.
    pub fn members(&self) -> &[SetMember] {
        &self.members
    }

    fn members_value(&self) -> Value {
        Value::Map(
            self.members
                .iter()
                .enumerate()
                .map(|(position, member)| {
                    let fields = BTreeMap::from([
                        (0, Value::Unsigned(member.algorithm.id())),
                        (1, Value::Bytes(member.public_key.clone())),
                    ]);
                    (position as u64, Value::Map(fields))
                })
                .collect(),
        )
    }
}

/// A NimbusOS set signature (spec H2): one signature by each member, in set order, over
/// [`SetSignature::signed_bytes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetSignature {
    /// The ID of the set whose members signed.
    pub set_id: [u8; 32],
    /// SHA-256 of the message signed.
    pub message_digest: [u8; 32],
    /// Each member's signature, in set order.
    pub signatures: Vec<Vec<u8>>,
}

impl SetSignature {
    /// Returns what every member of the set `set_id` signs to sign `message` (spec H1):
    /// `set ID ‖ message` framed under [`SET_SIGNATURE_DOMAIN`] as NimbusOS frames it, a
    /// big-endian `u16` tag length, the tag, a big-endian `u32` message length, the message.
    ///
    /// # Errors
    ///
    /// Returns [`SetSignatureError::MessageTooLong`] when `set ID ‖ message` is 4 GiB or longer.
    pub fn signed_bytes(set_id: &[u8; 32], message: &[u8]) -> Result<Vec<u8>, SetSignatureError> {
        frame(SET_SIGNATURE_DOMAIN, &[set_id.as_slice(), message].concat())
    }

    /// Decodes a set signature as NimbusOS encodes it: deterministic CBOR
    /// `{0: version, 1: set ID, 2: SHA-256 of the message, 3: {0: signature, 1: signature, …}}`.
    /// Nothing is verified; [`SetSignature::verify`] does that.
    ///
    /// # Errors
    ///
    /// - [`SetSignatureError::Malformed`] for anything that is not that encoding, including a set
    ///   ID or digest that is not 32 bytes, a gap in the signatures' keys, and fewer than 2 or
    ///   more than 8 signatures, the bounds on any NimbusOS set.
    /// - [`SetSignatureError::UnsupportedVersion`] for a version other than
    ///   [`TRANSFER_VERSION`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SetSignatureError> {
        let mut fields = open(bytes)?;
        let set_id = fields.array(1)?;
        let message_digest = fields.array(2)?;
        let mut entries = fields.map(3)?;
        let mut signatures = Vec::new();
        while entries.contains(signatures.len() as u64) {
            if signatures.len() == MAX_SET_MEMBERS {
                return Err(SetSignatureError::Malformed);
            }
            signatures.push(entries.byte_string(signatures.len() as u64)?);
        }
        entries.finish()?;
        fields.finish()?;
        if signatures.len() < MIN_SET_MEMBERS {
            return Err(SetSignatureError::Malformed);
        }
        Ok(Self {
            set_id,
            message_digest,
            signatures,
        })
    }

    /// Returns the signature as NimbusOS encodes it, which [`SetSignature::decode`] reads.
    pub fn encode(&self) -> Vec<u8> {
        encode(&Value::Map(BTreeMap::from([
            (0, Value::Unsigned(TRANSFER_VERSION)),
            (1, Value::Bytes(self.set_id.to_vec())),
            (2, Value::Bytes(self.message_digest.to_vec())),
            (
                3,
                Value::Map(
                    self.signatures
                        .iter()
                        .enumerate()
                        .map(|(position, signature)| {
                            (position as u64, Value::Bytes(signature.clone()))
                        })
                        .collect(),
                ),
            ),
        ])))
    }

    /// Verifies this as a signature of `message` by `set` (spec H3) and returns the set's ID.
    ///
    /// It verifies only if `set`'s ID is the signature's, there is one signature per member, the
    /// digest is `message`'s SHA-256, and every member's signature verifies over
    /// [`SetSignature::signed_bytes`]. A set that verifies a signature is not thereby trusted: the
    /// caller checks that its ID is a member it expects.
    ///
    /// # Errors
    ///
    /// Each refusal is checked in this order, and the first that applies is returned:
    /// [`SetSignatureError::OtherSet`], [`SetSignatureError::SignatureCount`],
    /// [`SetSignatureError::OtherMessage`], [`SetSignatureError::MessageTooLong`], then
    /// [`SetSignatureError::MemberRefused`] for the first member whose signature does not verify.
    pub fn verify(
        &self,
        set: &SetDescription,
        message: &[u8],
    ) -> Result<[u8; 32], SetSignatureError> {
        let set_id = set.set_id();
        if set_id != self.set_id {
            return Err(SetSignatureError::OtherSet);
        }
        if self.signatures.len() != set.members.len() {
            return Err(SetSignatureError::SignatureCount);
        }
        if <[u8; 32]>::from(Sha256::digest(message)) != self.message_digest {
            return Err(SetSignatureError::OtherMessage);
        }
        let signed = Self::signed_bytes(&set_id, message)?;
        for (position, (member, signature)) in set.members.iter().zip(&self.signatures).enumerate()
        {
            if !member
                .algorithm
                .verifies(&member.public_key, &signed, signature)
            {
                return Err(SetSignatureError::MemberRefused { position });
            }
        }
        Ok(set_id)
    }
}

/// Frames `message` under `domain` as NimbusOS's `frame` does.
fn frame(domain: &str, message: &[u8]) -> Result<Vec<u8>, SetSignatureError> {
    let tag = domain.as_bytes();
    let message_length =
        u32::try_from(message.len()).map_err(|_| SetSignatureError::MessageTooLong)?;
    let tag_length = u16::try_from(tag.len()).expect("the domains here are short constants");
    let mut framed = Vec::with_capacity(2 + tag.len() + 4 + message.len());
    framed.extend_from_slice(&tag_length.to_be_bytes());
    framed.extend_from_slice(tag);
    framed.extend_from_slice(&message_length.to_be_bytes());
    framed.extend_from_slice(message);
    Ok(framed)
}

/// A value in NimbusOS's deterministic CBOR subset: unsigned integers, byte strings, and maps
/// keyed by unsigned integers.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Unsigned(u64),
    Bytes(Vec<u8>),
    Map(BTreeMap<u64, Value>),
}

fn encode(value: &Value) -> Vec<u8> {
    let mut output = Vec::new();
    write(value, &mut output);
    output
}

fn write(value: &Value, output: &mut Vec<u8>) {
    match value {
        Value::Unsigned(number) => write_head(0, *number, output),
        Value::Bytes(bytes) => {
            write_head(2, bytes.len() as u64, output);
            output.extend_from_slice(bytes);
        }
        Value::Map(entries) => {
            write_head(5, entries.len() as u64, output);
            for (key, entry) in entries {
                write_head(0, *key, output);
                write(entry, output);
            }
        }
    }
}

fn write_head(major: u8, argument: u64, output: &mut Vec<u8>) {
    let major = major << 5;
    if argument < 24 {
        output.push(major | argument as u8);
    } else if let Ok(byte) = u8::try_from(argument) {
        output.extend_from_slice(&[major | 24, byte]);
    } else if let Ok(short) = u16::try_from(argument) {
        output.push(major | 25);
        output.extend_from_slice(&short.to_be_bytes());
    } else if let Ok(word) = u32::try_from(argument) {
        output.push(major | 26);
        output.extend_from_slice(&word.to_be_bytes());
    } else {
        output.push(major | 27);
        output.extend_from_slice(&argument.to_be_bytes());
    }
}

/// Decodes exactly one value occupying all of `bytes`, accepting only the RFC 8949 section
/// 4.2.1 deterministic encoding NimbusOS writes, so every accepted input re-encodes to itself.
fn decode(bytes: &[u8]) -> Result<Value, SetSignatureError> {
    let mut reader = Reader { bytes, position: 0 };
    let value = reader.value(0)?;
    if reader.position != bytes.len() {
        return Err(SetSignatureError::Malformed);
    }
    Ok(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: u64) -> Result<&'a [u8], SetSignatureError> {
        let remaining = self.bytes.len() - self.position;
        let length = usize::try_from(length)
            .ok()
            .filter(|length| *length <= remaining)
            .ok_or(SetSignatureError::Malformed)?;
        let taken = &self.bytes[self.position..self.position + length];
        self.position += length;
        Ok(taken)
    }

    fn head(&mut self) -> Result<(u8, u64), SetSignatureError> {
        let initial = self.take(1)?[0];
        let argument = match initial & 0x1f {
            additional @ 0..=23 => u64::from(additional),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(
                self.take(2)?.try_into().expect("2 bytes"),
            )),
            26 => u64::from(u32::from_be_bytes(
                self.take(4)?.try_into().expect("4 bytes"),
            )),
            27 => u64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes")),
            _ => return Err(SetSignatureError::Malformed),
        };
        let shortest = match initial & 0x1f {
            24 => argument >= 24,
            25 => argument > 0xff,
            26 => argument > 0xffff,
            27 => argument > 0xffff_ffff,
            _ => true,
        };
        if !shortest {
            return Err(SetSignatureError::Malformed);
        }
        Ok((initial >> 5, argument))
    }

    fn value(&mut self, depth: usize) -> Result<Value, SetSignatureError> {
        let initial = *self
            .bytes
            .get(self.position)
            .ok_or(SetSignatureError::Malformed)?;
        if !matches!(initial >> 5, 0 | 2 | 5) {
            return Err(SetSignatureError::Malformed);
        }
        let (major, argument) = self.head()?;
        match major {
            0 => Ok(Value::Unsigned(argument)),
            2 => Ok(Value::Bytes(self.take(argument)?.to_vec())),
            _ => {
                if depth == MAX_DEPTH {
                    return Err(SetSignatureError::Malformed);
                }
                let mut entries = BTreeMap::new();
                let mut previous = None;
                for _ in 0..argument {
                    let initial = *self
                        .bytes
                        .get(self.position)
                        .ok_or(SetSignatureError::Malformed)?;
                    if initial >> 5 != 0 {
                        return Err(SetSignatureError::Malformed);
                    }
                    let (_, key) = self.head()?;
                    if previous.is_some_and(|previous| key <= previous) {
                        return Err(SetSignatureError::Malformed);
                    }
                    previous = Some(key);
                    entries.insert(key, self.value(depth + 1)?);
                }
                Ok(Value::Map(entries))
            }
        }
    }
}

/// The fields of a decoded map, taken one at a time so that any left over can be refused.
struct Fields(BTreeMap<u64, Value>);

/// Opens a NimbusOS transfer, refusing any version but [`TRANSFER_VERSION`].
fn open(bytes: &[u8]) -> Result<Fields, SetSignatureError> {
    let Value::Map(entries) = decode(bytes)? else {
        return Err(SetSignatureError::Malformed);
    };
    let mut fields = Fields(entries);
    if fields.unsigned(0)? != TRANSFER_VERSION {
        return Err(SetSignatureError::UnsupportedVersion);
    }
    Ok(fields)
}

impl Fields {
    fn contains(&self, key: u64) -> bool {
        self.0.contains_key(&key)
    }

    fn take(&mut self, key: u64) -> Result<Value, SetSignatureError> {
        self.0.remove(&key).ok_or(SetSignatureError::Malformed)
    }

    fn unsigned(&mut self, key: u64) -> Result<u64, SetSignatureError> {
        match self.take(key)? {
            Value::Unsigned(number) => Ok(number),
            _ => Err(SetSignatureError::Malformed),
        }
    }

    fn byte_string(&mut self, key: u64) -> Result<Vec<u8>, SetSignatureError> {
        match self.take(key)? {
            Value::Bytes(bytes) => Ok(bytes),
            _ => Err(SetSignatureError::Malformed),
        }
    }

    fn array<const N: usize>(&mut self, key: u64) -> Result<[u8; N], SetSignatureError> {
        self.byte_string(key)?
            .try_into()
            .map_err(|_| SetSignatureError::Malformed)
    }

    fn map(&mut self, key: u64) -> Result<Fields, SetSignatureError> {
        match self.take(key)? {
            Value::Map(entries) => Ok(Self(entries)),
            _ => Err(SetSignatureError::Malformed),
        }
    }

    fn finish(self) -> Result<(), SetSignatureError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(SetSignatureError::Malformed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_bytes_match_nimbus_os_pinned_framing() {
        let mut expected = vec![0x00, 0x24];
        expected.extend_from_slice(b"umbra/nimbus-warden/v1/set-signature");
        expected.extend_from_slice(&[0, 0, 0, 34]);
        expected.extend_from_slice(&[9; 32]);
        expected.extend_from_slice(b"hi");
        assert_eq!(
            SetSignature::signed_bytes(&[9; 32], b"hi"),
            Ok(expected),
            "NimbusOS pins these bytes in its own set_signature tests"
        );
    }

    #[test]
    fn the_signature_encoding_matches_nimbus_os_pinned_bytes() {
        let signature = SetSignature {
            set_id: [1; 32],
            message_digest: [2; 32],
            signatures: vec![vec![3; 2], vec![4; 3]],
        };
        let mut expected = vec![0xa4, 0x00, 0x01, 0x01, 0x58, 0x20];
        expected.extend_from_slice(&[1; 32]);
        expected.extend_from_slice(&[0x02, 0x58, 0x20]);
        expected.extend_from_slice(&[2; 32]);
        expected.extend_from_slice(&[0x03, 0xa2, 0x00, 0x42, 3, 3, 0x01, 0x43, 4, 4, 4]);
        assert_eq!(
            signature.encode(),
            expected,
            "NimbusOS pins these bytes in its own set_signature tests"
        );
        assert_eq!(SetSignature::decode(&expected), Ok(signature));
    }

    #[test]
    fn decoding_refuses_non_deterministic_cbor() {
        assert_eq!(
            decode(&[0x18, 0x17]),
            Err(SetSignatureError::Malformed),
            "a head that is not in its shortest form has a second encoding"
        );
        assert_eq!(
            decode(&[0xa2, 0x01, 0x00, 0x00, 0x00]),
            Err(SetSignatureError::Malformed),
            "map keys must be strictly ascending"
        );
        assert_eq!(
            decode(&[0x00, 0x00]),
            Err(SetSignatureError::Malformed),
            "trailing bytes are not part of the value"
        );
        assert_eq!(
            decode(&[0x61, 0x61]),
            Err(SetSignatureError::Malformed),
            "NimbusOS formats carry no text strings"
        );
        assert_eq!(
            decode(&[0xa1, 0x00, 0xa1, 0x00, 0xa1, 0x00, 0xa0]),
            Err(SetSignatureError::Malformed),
            "NimbusOS nests maps at most three deep"
        );
    }

    #[test]
    fn decoding_refuses_another_version_or_an_extra_field() {
        let signature = SetSignature {
            set_id: [1; 32],
            message_digest: [2; 32],
            signatures: vec![vec![3; 2], vec![4; 3]],
        };
        let mut other_version = signature.encode();
        other_version[2] = 0x02;
        assert_eq!(
            SetSignature::decode(&other_version),
            Err(SetSignatureError::UnsupportedVersion),
            "only version 1 is defined"
        );
        let Value::Map(mut fields) = decode(&signature.encode()).expect("decodes") else {
            panic!("a set signature is a map");
        };
        fields.insert(4, Value::Unsigned(0));
        assert_eq!(
            SetSignature::decode(&encode(&Value::Map(fields))),
            Err(SetSignatureError::Malformed),
            "a field the format does not define is refused, not ignored"
        );
    }

    #[test]
    fn a_set_without_exactly_the_three_algorithms_is_refused() {
        let member = |algorithm: MemberAlgorithm, fill: u8| SetMember {
            algorithm,
            public_key: vec![fill; algorithm.public_key_bytes()],
        };
        assert_eq!(
            SetDescription::new(vec![
                member(MemberAlgorithm::MlDsa87, 1),
                member(MemberAlgorithm::Ed25519, 2),
            ]),
            Err(SetSignatureError::UnsupportedSet),
            "without SLH-DSA a lattice break and an elliptic-curve break together forge it"
        );
        assert_eq!(
            SetDescription::new(vec![
                member(MemberAlgorithm::MlDsa87, 1),
                member(MemberAlgorithm::Ed25519, 2),
                member(MemberAlgorithm::Ed25519, 3),
            ]),
            Err(SetSignatureError::UnsupportedSet),
            "a second Ed25519 key does not stand in for SLH-DSA"
        );
        let mut short = member(MemberAlgorithm::SlhDsaShake256s, 3);
        short.public_key.pop();
        assert_eq!(
            SetDescription::new(vec![
                member(MemberAlgorithm::MlDsa87, 1),
                member(MemberAlgorithm::Ed25519, 2),
                short,
            ]),
            Err(SetSignatureError::UnsupportedSet),
            "a key of the wrong length for its algorithm is refused"
        );
    }
}
