use core::fmt;

/// Why a key, signature or sealed body was refused, or an operation could not run.
///
/// Every failure to open a sealed body is the one variant [`Error::Refused`], and every failed
/// verification is [`Error::SignatureRefused`], so neither says which binding or which member
/// failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A domain is empty, longer than [`crate::MAX_DOMAIN_BYTES`], or holds a byte outside
    /// printable ASCII without the space (`0x21` to `0x7E`).
    DomainRefused,
    /// A seed, verifying key or signature is not the length its scheme fixes.
    LengthMismatch,
    /// A verifying key's member fails its standard's key check: an ML-DSA-87 or SLH-DSA key that
    /// does not decode, an ECDSA P-521 key that is not an uncompressed point on the curve other than
    /// the identity, or a NimbusOS set's Ed25519 key that is not a canonical encoding of a point
    /// outside the small-order subgroup.
    InvalidVerifyingKey,
    /// A signature did not verify: at least one member's signature failed over the domain and
    /// message.
    SignatureRefused,
    /// A member's signing routine failed.
    SigningFailed,
    /// The bytes end before the format's fixed fields and the AES-256-GCM tag do.
    Truncated,
    /// A recipient key's ML-KEM-1024 part fails FIPS 203's encapsulation key check, its HQC-5 part
    /// has a padding bit set, or its P-521 part is not an uncompressed point on the curve other
    /// than the identity.
    InvalidRecipientKey,
    /// A plaintext is longer than AES-256-GCM can seal under one nonce.
    TooLong,
    /// A sealed body did not open: a wrong key, an ephemeral P-521 part that is no uncompressed
    /// curve point, another domain, binding or salt, or altered bytes.
    Refused,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::DomainRefused => "domain is empty, too long or not printable ASCII",
            Self::LengthMismatch => "length is not the scheme's",
            Self::InvalidVerifyingKey => "verifying key fails a member's key check",
            Self::SignatureRefused => "signature refused",
            Self::SigningFailed => "signing failed",
            Self::Truncated => "sealed bytes end early",
            Self::InvalidRecipientKey => "invalid recipient public key",
            Self::TooLong => "plaintext too long to seal",
            Self::Refused => "sealed body refused",
        })
    }
}

impl core::error::Error for Error {}

/// The result of every fallible operation in this crate.
pub type Result<T> = core::result::Result<T, Error>;
