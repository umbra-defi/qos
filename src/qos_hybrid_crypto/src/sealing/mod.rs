//! The one sealing scheme: ML-KEM-1024 + HQC-5 + ECDH P-521, joined by KMAC256, under
//! AES-256-GCM.
//!
//! A sender seals a body with [`seal`] to a [`RecipientPublicKey`] under a [`Domain`](crate::Domain) and a
//! binding, and sends the [`Sealed`] bytes. The recipient opens them with [`open`] under the same
//! domain and binding. Both ends then hold one [`Session`], through which the recipient seals one
//! [`SealedReply`] for the sender alone.
//!
//! The binding is whatever the body must not be moved away from, such as a route's method, path,
//! timestamp and key id; the caller encodes it, and this module authenticates it without sending
//! it. Opened under any other domain or binding, a body is refused. The key schedule is public in
//! [`schedule`] so an independent implementation can check each step.
//!
//! This module checks no freshness, signature or authority, and it does not say who sealed a
//! body: anyone holding the recipient's public key can seal to it.
//!
//! # Examples
//!
//! ```
//! use umbra_hybrid_crypto::Domain;
//! use umbra_hybrid_crypto::sealing::{
//!     ENCAPSULATION_RANDOMNESS_BYTES, RECIPIENT_SEED_BYTES, RecipientKeypair, SALT_BYTES, Sealed,
//!     SealedReply, open, seal,
//! };
//!
//! let recipient = RecipientKeypair::derive(&[7u8; RECIPIENT_SEED_BYTES]);
//! let domain = Domain::new("umbra/example/v1/route")?;
//!
//! let (sealed, sender) = seal(
//!     recipient.public_key(),
//!     &domain,
//!     b"POST /v1/claims",
//!     b"claim",
//!     &[9u8; ENCAPSULATION_RANDOMNESS_BYTES],
//! )?;
//!
//! let received = Sealed::from_bytes(&sealed.to_bytes())?;
//! let (body, receiver) = open(&recipient, &domain, b"POST /v1/claims", &received)?;
//! assert_eq!(body.expose(), b"claim");
//!
//! let reply = receiver.seal_reply(&[3u8; SALT_BYTES], b"accepted")?;
//! let answer = sender.open_reply(&SealedReply::from_bytes(&reply.to_bytes())?)?;
//! assert_eq!(answer.expose(), b"accepted");
//! # Ok::<(), umbra_hybrid_crypto::Error>(())
//! ```

mod envelope;
mod keys;
pub mod schedule;
mod seal;

pub use envelope::{Sealed, SealedReply};
pub use keys::{RecipientKeypair, RecipientPublicKey};
pub use seal::{Session, open, seal};

/// Length of an ML-KEM-1024 encapsulation key, the first part of a [`RecipientPublicKey`].
pub const ML_KEM_PUBLIC_KEY_BYTES: usize = fips203::ml_kem_1024::EK_LEN;

/// Length of an ML-KEM-1024 ciphertext as a [`Sealed`] carries it.
pub const ML_KEM_CIPHERTEXT_BYTES: usize = fips203::ml_kem_1024::CT_LEN;

/// Length of an HQC-5 encapsulation key, the second part of a [`RecipientPublicKey`].
pub const HQC_PUBLIC_KEY_BYTES: usize = hqc5::params::EK_BYTES;

/// Length of an HQC-5 ciphertext as a [`Sealed`] carries it.
pub const HQC_CIPHERTEXT_BYTES: usize = hqc5::params::CT_BYTES;

/// Length of an uncompressed SEC1 P-521 point, `0x04 ‖ x ‖ y`: the third part of a
/// [`RecipientPublicKey`], and the ephemeral key a [`Sealed`] carries.
pub const P521_POINT_BYTES: usize = 133;

/// Length of an encoded [`RecipientPublicKey`].
pub const RECIPIENT_PUBLIC_KEY_BYTES: usize =
    ML_KEM_PUBLIC_KEY_BYTES + HQC_PUBLIC_KEY_BYTES + P521_POINT_BYTES;

/// Length of the seed [`RecipientKeypair::derive`] takes: ML-KEM-1024's `d` and `z`, HQC-5's
/// `seed_kem`, then the 64 bytes the P-521 scalar is sampled from.
pub const RECIPIENT_SEED_BYTES: usize = 64 + hqc5::params::SEED_BYTES + 64;

/// Length of the randomness [`seal`] takes for one encapsulation: ML-KEM-1024's `m`, HQC-5's `m`
/// and salt, then the 64 bytes the P-521 ephemeral scalar is sampled from.
pub const ENCAPSULATION_RANDOMNESS_BYTES: usize =
    32 + hqc5::params::MSG_BYTES + hqc5::params::SALT_BYTES + 64;

/// Length of the salt [`Session::seal_reply`] takes and a [`SealedReply`] carries in the clear.
pub const SALT_BYTES: usize = 32;

/// Length of the AES-256-GCM tag that ends every sealed body.
pub const TAG_BYTES: usize = 16;
