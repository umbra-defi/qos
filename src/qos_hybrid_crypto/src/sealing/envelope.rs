use crate::error::{Error, Result};
use crate::sealing::{
    HQC_CIPHERTEXT_BYTES, ML_KEM_CIPHERTEXT_BYTES, P521_POINT_BYTES, SALT_BYTES, TAG_BYTES,
};

/// A body sealed to a recipient key, as [`crate::sealing::seal`] makes it.
///
/// # Encoding
///
/// The ML-KEM-1024 ciphertext ([`ML_KEM_CIPHERTEXT_BYTES`]), the HQC-5 ciphertext
/// ([`HQC_CIPHERTEXT_BYTES`]), the P-521 ephemeral point in uncompressed SEC1 form
/// ([`P521_POINT_BYTES`]), then the AES-256-GCM ciphertext and its [`TAG_BYTES`] tag, which run to
/// the end. A format that carries a [`Sealed`] among other fields frames its length itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    ml_kem_ciphertext: [u8; ML_KEM_CIPHERTEXT_BYTES],
    hqc_ciphertext: Box<[u8; HQC_CIPHERTEXT_BYTES]>,
    p521_ephemeral: [u8; P521_POINT_BYTES],
    body: Vec<u8>,
}

impl Sealed {
    pub(crate) fn new(
        ml_kem_ciphertext: [u8; ML_KEM_CIPHERTEXT_BYTES],
        hqc_ciphertext: Box<[u8; HQC_CIPHERTEXT_BYTES]>,
        p521_ephemeral: [u8; P521_POINT_BYTES],
        body: Vec<u8>,
    ) -> Self {
        Self {
            ml_kem_ciphertext,
            hqc_ciphertext,
            p521_ephemeral,
            body,
        }
    }

    /// Parses a sealed body from its encoding, described on [`Sealed`]. Nothing is
    /// authenticated; [`crate::sealing::open`] does that.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when `bytes` is shorter than the three key-exchange parts and
    /// the tag together.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let fixed = ML_KEM_CIPHERTEXT_BYTES + HQC_CIPHERTEXT_BYTES + P521_POINT_BYTES;
        if bytes.len() < fixed + TAG_BYTES {
            return Err(Error::Truncated);
        }
        let (ml_kem_bytes, rest) = bytes.split_at(ML_KEM_CIPHERTEXT_BYTES);
        let (hqc_bytes, rest) = rest.split_at(HQC_CIPHERTEXT_BYTES);
        let (p521_bytes, body) = rest.split_at(P521_POINT_BYTES);
        let mut ml_kem_ciphertext = [0u8; ML_KEM_CIPHERTEXT_BYTES];
        ml_kem_ciphertext.copy_from_slice(ml_kem_bytes);
        let mut hqc_ciphertext = Box::new([0u8; HQC_CIPHERTEXT_BYTES]);
        hqc_ciphertext.copy_from_slice(hqc_bytes);
        let mut p521_ephemeral = [0u8; P521_POINT_BYTES];
        p521_ephemeral.copy_from_slice(p521_bytes);
        Ok(Self::new(
            ml_kem_ciphertext,
            hqc_ciphertext,
            p521_ephemeral,
            body.to_vec(),
        ))
    }

    /// Returns the encoding, described on [`Sealed`].
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.ml_kem_ciphertext.as_slice(),
            self.hqc_ciphertext.as_slice(),
            &self.p521_ephemeral,
            &self.body,
        ]
        .concat()
    }

    /// Returns the ML-KEM-1024 ciphertext.
    #[must_use]
    pub fn ml_kem_ciphertext(&self) -> &[u8; ML_KEM_CIPHERTEXT_BYTES] {
        &self.ml_kem_ciphertext
    }

    /// Returns the HQC-5 ciphertext.
    #[must_use]
    pub fn hqc_ciphertext(&self) -> &[u8; HQC_CIPHERTEXT_BYTES] {
        &self.hqc_ciphertext
    }

    /// Returns the P-521 ephemeral point in uncompressed SEC1 form.
    #[must_use]
    pub fn p521_ephemeral(&self) -> &[u8; P521_POINT_BYTES] {
        &self.p521_ephemeral
    }

    /// Returns the AES-256-GCM ciphertext followed by its tag.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// A reply sealed back to the sender of a [`Sealed`], as
/// [`crate::sealing::Session::seal_reply`] makes it.
///
/// # Encoding
///
/// The salt σ ([`SALT_BYTES`]), then the AES-256-GCM ciphertext and its [`TAG_BYTES`] tag, which
/// run to the end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedReply {
    salt: [u8; SALT_BYTES],
    body: Vec<u8>,
}

impl SealedReply {
    pub(crate) fn new(salt: [u8; SALT_BYTES], body: Vec<u8>) -> Self {
        Self { salt, body }
    }

    /// Parses a sealed reply from its encoding, described on [`SealedReply`]. Nothing is
    /// authenticated; [`crate::sealing::Session::open_reply`] does that.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when `bytes` is shorter than the salt and the tag together.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < SALT_BYTES + TAG_BYTES {
            return Err(Error::Truncated);
        }
        let mut salt = [0u8; SALT_BYTES];
        salt.copy_from_slice(&bytes[..SALT_BYTES]);
        Ok(Self::new(salt, bytes[SALT_BYTES..].to_vec()))
    }

    /// Returns the encoding, described on [`SealedReply`].
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [self.salt.as_slice(), &self.body].concat()
    }

    /// Returns the salt σ.
    #[must_use]
    pub fn salt(&self) -> &[u8; SALT_BYTES] {
        &self.salt
    }

    /// Returns the AES-256-GCM ciphertext followed by its tag.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_body_round_trips_and_refuses_a_missing_tag() {
        let fixed = ML_KEM_CIPHERTEXT_BYTES + HQC_CIPHERTEXT_BYTES + P521_POINT_BYTES;
        let bytes: Vec<u8> = (0..fixed + TAG_BYTES + 3)
            .map(|index| index as u8)
            .collect();
        let sealed = Sealed::from_bytes(&bytes).expect("long enough");
        assert_eq!(sealed.to_bytes(), bytes);
        assert_eq!(sealed.body().len(), TAG_BYTES + 3);
        assert_eq!(
            Sealed::from_bytes(&bytes[..fixed + TAG_BYTES - 1]),
            Err(Error::Truncated),
            "a body shorter than its tag cannot authenticate"
        );
    }

    #[test]
    fn a_sealed_reply_round_trips_and_refuses_a_missing_tag() {
        let bytes: Vec<u8> = (0..SALT_BYTES + TAG_BYTES)
            .map(|index| index as u8)
            .collect();
        let reply = SealedReply::from_bytes(&bytes).expect("long enough");
        assert_eq!(reply.to_bytes(), bytes);
        assert_eq!(
            SealedReply::from_bytes(&bytes[..bytes.len() - 1]),
            Err(Error::Truncated)
        );
    }
}
