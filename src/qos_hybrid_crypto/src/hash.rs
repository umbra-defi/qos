//! KMAC256 (NIST SP 800-185), which every key schedule here is built from, and length-framed
//! Keccak-512, which every signature binding is.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{CShake256, CShake256Core, Digest, Keccak512};
use zeroize::Zeroizing;

/// Length of a [`keccak512_fields`] digest.
pub const KECCAK512_BYTES: usize = 64;

const CSHAKE256_RATE_BYTES: usize = 136;

fn left_encode(value: u64) -> Vec<u8> {
    let significant = significant_bytes(value);
    let mut encoded = Vec::with_capacity(significant.len() + 1);
    encoded.push(significant.len() as u8);
    encoded.extend_from_slice(&significant);
    encoded
}

fn right_encode(value: u64) -> Vec<u8> {
    let significant = significant_bytes(value);
    let mut encoded = Vec::with_capacity(significant.len() + 1);
    encoded.extend_from_slice(&significant);
    encoded.push(significant.len() as u8);
    encoded
}

fn significant_bytes(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let leading = value.leading_zeros() as usize / 8;
    value.to_be_bytes()[leading..].to_vec()
}

/// Allocated once at its final size, so a key it carries is never left behind in a buffer a
/// reallocation abandoned.
fn encode_string(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let prefix = left_encode((bytes.len() as u64) * 8);
    let mut encoded = Zeroizing::new(Vec::with_capacity(prefix.len() + bytes.len()));
    encoded.extend_from_slice(&prefix);
    encoded.extend_from_slice(bytes);
    encoded
}

/// Allocated once at its final size, as [`encode_string`] is.
fn bytepad(input: &[u8], rate: usize) -> Zeroizing<Vec<u8>> {
    let prefix = left_encode(rate as u64);
    let length = (prefix.len() + input.len()).next_multiple_of(rate);
    let mut padded = Zeroizing::new(Vec::with_capacity(length));
    padded.extend_from_slice(&prefix);
    padded.extend_from_slice(input);
    padded.resize(length, 0);
    padded
}

/// Fills `out` with `KMAC256(key, data, 8 · out.len(), customization)` (SP 800-185 section 4).
///
/// The output length is an input, so a 32-byte output is not a prefix of a 64-byte one.
pub fn kmac256(key: &[u8], data: &[u8], customization: &str, out: &mut [u8]) {
    let core = CShake256Core::new_with_function_name(b"KMAC", customization.as_bytes());
    let mut hasher = CShake256::from_core(core);
    hasher.update(&bytepad(&encode_string(key), CSHAKE256_RATE_BYTES));
    hasher.update(data);
    hasher.update(&right_encode((out.len() as u64) * 8));
    hasher.finalize_xof().read(out);
}

/// Returns Keccak-512 (the original Keccak padding, as Ethereum's keccak256 uses, not FIPS 202's
/// SHA3-512) over each of `fields` as its length, an 8-byte little-endian integer, then its bytes.
///
/// Each field is length-prefixed, so moving bytes across a field boundary changes the hash.
///
/// # Examples
///
/// ```
/// use umbra_hybrid_crypto::hash::keccak512_fields;
///
/// assert_ne!(
///     keccak512_fields(&[b"foo", b"bar"]),
///     keccak512_fields(&[b"foob", b"ar"])
/// );
/// ```
#[must_use]
pub fn keccak512_fields(fields: &[&[u8]]) -> [u8; KECCAK512_BYTES] {
    let mut hasher = Keccak512::new();
    for field in fields {
        Digest::update(&mut hasher, (field.len() as u64).to_le_bytes());
        Digest::update(&mut hasher, field);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("a known answer is hex")
    }

    #[test]
    fn kmac256_matches_the_sp_800_185_sample() {
        let key: Vec<u8> = (0x40..=0x5F).collect();
        let mut out = [0u8; 64];
        kmac256(
            &key,
            &[0x00, 0x01, 0x02, 0x03],
            "My Tagged Application",
            &mut out,
        );
        assert_eq!(
            out.to_vec(),
            unhex(
                "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7\
                 f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
            ),
            "KMAC256 sample #4 of NIST's SP 800-185 examples"
        );
    }

    #[test]
    fn encodes_zero_with_a_single_zero_byte() {
        assert_eq!(left_encode(0), vec![0x01, 0x00]);
        assert_eq!(right_encode(0), vec![0x00, 0x01]);
    }

    #[test]
    fn encodings_are_big_endian_and_mirror_each_other() {
        assert_eq!(left_encode(136), vec![0x01, 0x88]);
        assert_eq!(right_encode(136), vec![0x88, 0x01]);
        assert_eq!(left_encode(0x0102), vec![0x02, 0x01, 0x02]);
        assert_eq!(right_encode(0x0102), vec![0x01, 0x02, 0x02]);
    }

    #[test]
    fn encode_string_prefixes_the_bit_length() {
        assert_eq!(*encode_string(b""), vec![0x01, 0x00]);
        assert_eq!(*encode_string(b"A"), vec![0x01, 0x08, b'A']);
    }

    #[test]
    fn bytepad_fills_to_a_rate_multiple() {
        let padded = bytepad(&encode_string(b""), CSHAKE256_RATE_BYTES);
        assert_eq!(padded.len(), CSHAKE256_RATE_BYTES);
        assert_eq!(&padded[..4], &[0x01, 0x88, 0x01, 0x00]);
        assert!(padded[4..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn bytepad_spans_more_than_one_block_when_it_must() {
        let padded = bytepad(&[0xAA; 200], CSHAKE256_RATE_BYTES);
        assert_eq!(padded.len(), CSHAKE256_RATE_BYTES * 2);
    }

    #[test]
    fn customization_separates_the_function() {
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        kmac256(b"key", b"data", "purpose/a", &mut first);
        kmac256(b"key", b"data", "purpose/b", &mut second);
        assert_ne!(first, second);
    }

    #[test]
    fn key_separates_the_function() {
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        kmac256(b"key-one", b"data", "purpose", &mut first);
        kmac256(b"key-two", b"data", "purpose", &mut second);
        assert_ne!(first, second);
    }

    #[test]
    fn output_length_is_bound_not_merely_truncated() {
        let mut short = [0u8; 32];
        let mut long = [0u8; 64];
        kmac256(b"key", b"data", "purpose", &mut short);
        kmac256(b"key", b"data", "purpose", &mut long);
        assert_ne!(short[..], long[..32]);
    }

    #[test]
    fn keccak512_is_the_original_keccak_not_sha3() {
        let mut expected = Keccak512::new();
        Digest::update(&mut expected, 0u64.to_le_bytes());
        assert_eq!(
            keccak512_fields(&[b""]).to_vec(),
            expected.finalize().to_vec()
        );
        assert_eq!(
            Keccak512::digest(b"").to_vec(),
            unhex(
                "0eab42de4c3ceb9235fc91acffe746b29c29a8c366b7c60e4e67c466f36a4304\
                 c00fa9caf9d87976ba469bcbe06713b435f091ef2769fb160cdab33d3670680e"
            ),
            "Keccak-512 of the empty string, the pre-FIPS 202 padding"
        );
    }

    #[test]
    fn keccak512_fields_resist_the_concatenation_ambiguity() {
        assert_ne!(
            keccak512_fields(&[b"foo", b"bar"]),
            keccak512_fields(&[b"foob", b"ar"])
        );
        assert_ne!(
            keccak512_fields(&[b"a", b"b"]),
            keccak512_fields(&[b"b", b"a"])
        );
        assert_ne!(keccak512_fields(&[b"a", b""]), keccak512_fields(&[b"a"]));
    }

    #[test]
    fn kmac_is_not_raw_cshake_over_the_same_bytes() {
        let mut keyed = [0u8; 32];
        kmac256(b"key", b"data", "purpose", &mut keyed);

        let mut naive = [0u8; 32];
        let core = CShake256Core::new(b"purpose");
        let mut hasher = CShake256::from_core(core);
        hasher.update(b"key");
        hasher.update(b"data");
        hasher.finalize_xof().read(&mut naive);

        assert_ne!(keyed, naive);
    }
}
