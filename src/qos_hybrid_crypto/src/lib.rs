//! Umbra's fixed hybrid suites, every one under a [`Domain`] the calling app names.
//!
//! - [`signing`] has exactly two schemes. [`signing::Pair`] is ML-DSA-87 + ECDSA P-521, for the
//!   routes any user calls. [`signing::Triplet`] is ML-DSA-87 + SLH-DSA-SHA2-256s + ECDSA P-521,
//!   for everything an administrator, committee or holder signs. Every member must verify.
//! - [`committee`] is ML-DSA-87 + ECDSA P-521 over a bare 32-byte digest, for committee
//!   signatures a chain verifies.
//! - [`nimbus_set`] verifies the NimbusOS set signatures a committee member's Warden device makes:
//!   ML-DSA-87, SLH-DSA-SHA2-256s and Ed25519, in the device's own fixed format.
//! - [`sealing`] has exactly one scheme: ML-KEM-1024 + HQC-5 + ECDH P-521, joined by KMAC256,
//!   under AES-256-GCM.
//!
//! Nothing is negotiated: a key, signature or sealed body names no algorithm, and the scheme is
//! fixed by the type the caller parses it as. [`hash`] holds the KMAC256 and framed Keccak-512 both
//! are built from, for callers whose own key schedules use them.
//!
//! The randomness every operation takes comes from the caller: this crate draws none.

pub mod committee;
mod domain;
mod error;
pub mod hash;
mod members;
pub mod nimbus_set;
pub mod sealing;
mod secret;
pub mod sha2_256s;
pub mod signing;

pub use domain::{Domain, MAX_DOMAIN_BYTES};
pub use error::{Error, Result};
pub use secret::SecretBytes;
