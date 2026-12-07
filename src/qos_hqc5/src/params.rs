//! HQC-5 parameters (HQC specification v5.1, Tables 2, 4, 6, 7, 8, 9).

/// Length of the ambient vector space (smallest primitive prime > n1·n2').
pub const N: usize = 57_637;
/// Number of 64-bit words needed to hold a vector of `N` bits.
pub const N_WORDS: usize = N.div_ceil(64);
/// Number of bytes needed to hold a vector of `N` bits.
pub const N_BYTES: usize = N.div_ceil(8);
/// Mask applied to the last byte of a sampled vector.
pub const MASK_N: u8 = 0x1F;

/// Length of the shortened Reed–Solomon code.
pub const N1: usize = 90;
/// Dimension of the shortened Reed–Solomon code (= message bytes).
pub const K1: usize = 32;
/// Correction capacity of the shortened Reed–Solomon code.
pub const T1: usize = 29;
/// Number of parity symbols, n1 − k1 = 2·t1.
pub const PAR: usize = N1 - K1;

/// Reed–Muller multiplicity.
pub const RM_MULT: usize = 5;
/// RM(1,7) length in bits.
pub const N3: usize = 128;
/// Duplicated RM codeword length in bytes (n2 in the spec).
pub const N2_BYTES: usize = RM_MULT * N3 / 8;

/// Concatenated code length in bits (n1·n2').
pub const N1N2_BITS: usize = N1 * N2_BYTES * 8;
/// Concatenated code length in bytes.
pub const N1N2_BYTES: usize = N1 * N2_BYTES;
/// Concatenated code length in 64-bit words.
pub const N1N2_WORDS: usize = N1N2_BITS / 64;

/// Hamming weight of x and y.
pub const OMEGA: usize = 132;
/// Hamming weight of r1, r2.
pub const OMEGA_R: usize = 150;
/// Hamming weight of e.
pub const OMEGA_E: usize = 150;

/// Rejection threshold used in SampleSupport1 (largest multiple of n below 2^24).
pub const REJECTION_THRESHOLD: u32 = 16_772_367;

/// Security parameter k in bits.
pub const K_BITS: usize = 256;
/// Seed size in bytes.
pub const SEED_BYTES: usize = 32;
/// Salt size in bytes.
pub const SALT_BYTES: usize = 16;
/// Message size in bytes (⌈k/8⌉).
pub const MSG_BYTES: usize = K_BITS / 8;

/// Encapsulation key size in bytes.
pub const EK_BYTES: usize = SEED_BYTES + N_BYTES;
/// Decapsulation key size in bytes.
pub const DK_BYTES: usize = SEED_BYTES;
/// PKE ciphertext size in bytes (u ‖ v).
pub const CT_PKE_BYTES: usize = N_BYTES + N1N2_BYTES;
/// KEM ciphertext size in bytes (u ‖ v ‖ salt).
pub const CT_BYTES: usize = CT_PKE_BYTES + SALT_BYTES;
/// Shared secret size in bytes.
pub const SS_BYTES: usize = 32;

const _: () = assert!(EK_BYTES == 7_237);
const _: () = assert!(CT_BYTES == 14_421);
const _: () = assert!(N % 8 == 5 && MASK_N == 0x1F);
const _: () = assert!(N1N2_BITS == 57_600 && N1N2_WORDS == 900 && N_WORDS == 901);
const _: () = assert!(REJECTION_THRESHOLD as usize == (1 << 24) / N * N);
const _: () = assert!(PAR == 2 * T1);
