use crate::error::{Error, Result};

/// The most bytes a [`Domain`] holds: the longest context FIPS 204 and FIPS 205 accept.
pub const MAX_DOMAIN_BYTES: usize = 255;

/// The name an app signs or seals under, such as `umbra/coprocessor/v1/receipt`.
///
/// A signature or sealed body made under one domain is refused under every other, so each use of
/// a key gets its own. The domain is bound into every signature member and every sealing key, and
/// it holds 1 to [`MAX_DOMAIN_BYTES`] bytes of printable ASCII without the space.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Domain(String);

impl Domain {
    /// Checks `value` and wraps it as a domain.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DomainRefused`] when `value` is empty, longer than [`MAX_DOMAIN_BYTES`],
    /// or holds a byte outside `0x21` to `0x7E`.
    ///
    /// # Examples
    ///
    /// ```
    /// use umbra_hybrid_crypto::{Domain, Error};
    ///
    /// assert!(Domain::new("umbra/coprocessor/v1/receipt").is_ok());
    /// assert_eq!(Domain::new("two words"), Err(Error::DomainRefused));
    /// ```
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        let printable = value.bytes().all(|byte| (0x21..=0x7E).contains(&byte));
        if value.is_empty() || value.len() > MAX_DOMAIN_BYTES || !printable {
            return Err(Error::DomainRefused);
        }
        Ok(Self(value))
    }

    /// Returns the domain as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the domain's ASCII bytes, as every signature and sealing key binds them.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bounds_are_inclusive() {
        assert!(Domain::new("a").is_ok(), "one byte is the shortest domain");
        assert!(
            Domain::new("a".repeat(MAX_DOMAIN_BYTES)).is_ok(),
            "the FIPS 204 context limit is itself allowed"
        );
        assert_eq!(
            Domain::new("a".repeat(MAX_DOMAIN_BYTES + 1)),
            Err(Error::DomainRefused),
            "a domain past the FIPS 204 context limit cannot be a member context"
        );
        assert_eq!(
            Domain::new(""),
            Err(Error::DomainRefused),
            "an empty domain separates nothing"
        );
    }

    #[test]
    fn only_printable_ascii_without_the_space_is_allowed() {
        for refused in ["a b", "a\nb", "a\u{7f}", "é", "a\0"] {
            assert_eq!(
                Domain::new(refused),
                Err(Error::DomainRefused),
                "{refused:?} would let two spellings look alike"
            );
        }
        assert!(Domain::new("!~/._-0Az").is_ok());
    }
}
