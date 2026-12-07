//! Keccak-f[1600], SHA3-256, SHA3-512 and SHAKE256 (FIPS 202), written from scratch.

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offsets along the ρ∘π lane walk starting at lane (1,0).
const ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
/// Destination lanes of the π permutation along that walk.
const PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// `x.rotate_left(r)` for 1 ≤ r ≤ 63 (every offset used here), as plain shifts.
#[inline]
#[allow(clippy::manual_rotate)] // HACK: Aeneas cannot translate `rotate_left`. Remove when it can.
fn rotl(x: u64, r: u32) -> u64 {
    (x << r) | (x >> (64 - r))
}

pub fn keccak_f1600(a: &mut [u64; 25]) {
    for round in 0..24 {
        let rc = RC[round];
        // θ
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ rotl(bc[(i + 1) % 5], 1);
            for r in 0..5 {
                a[5 * r + i] ^= t;
            }
        }
        // ρ and π
        // The walk writes each of the 24 lanes once, reading the lane it visited
        // before (lane 1 first), so reading from a copy of the state is identical.
        let b = *a;
        for i in 0..24 {
            let src = if i == 0 { 1 } else { PILN[i - 1] };
            a[PILN[i]] = rotl(b[src], ROTC[i]);
        }
        // χ
        // Rows are independent, so reading every row from one copy is identical.
        let b = *a;
        for r in 0..5 {
            let j = 5 * r;
            for i in 0..5 {
                a[j + i] = b[j + i] ^ (!b[j + (i + 1) % 5] & b[j + (i + 2) % 5]);
            }
        }
        // ι
        a[0] ^= rc;
    }
}

/// Generic Keccak sponge with byte-granular absorb and squeeze.
#[derive(Clone)]
pub struct Sponge {
    st: [u64; 25],
    rate: usize,
    pos: usize,
    ds: u8,
    squeezing: bool,
}

impl Sponge {
    const fn new(rate: usize, ds: u8) -> Self {
        Self {
            st: [0; 25],
            rate,
            pos: 0,
            ds,
            squeezing: false,
        }
    }

    #[inline]
    fn xor_byte(&mut self, i: usize, b: u8) {
        self.st[i / 8] ^= (b as u64) << (8 * (i % 8));
    }

    pub fn absorb(&mut self, data: &[u8]) {
        assert!(!self.squeezing, "absorb after squeeze");
        for &b in data {
            self.xor_byte(self.pos, b);
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self) {
        self.xor_byte(self.pos, self.ds);
        self.xor_byte(self.rate - 1, 0x80);
        keccak_f1600(&mut self.st);
        self.pos = 0;
        self.squeezing = true;
    }

    /// Squeeze `out.len()` bytes; successive calls continue the same output stream.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.finalize();
        }
        for o in out.iter_mut() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
            *o = (self.st[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
            self.pos += 1;
        }
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        crate::ct::wipe(&mut self.st);
    }
}

/// SHAKE256 extendable-output function (the HQC XOF).
pub struct Shake256(Sponge);

impl Shake256 {
    pub fn new() -> Self {
        Self(Sponge::new(136, 0x1F))
    }
    pub fn absorb(&mut self, data: &[u8]) {
        self.0.absorb(data)
    }
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out)
    }
}

/// Incremental SHA3-256: `new`, any number of `absorb`s, then `finish`.
pub struct Sha3_256(Sponge);

impl Sha3_256 {
    pub fn new() -> Self {
        Self(Sponge::new(136, 0x06))
    }
    pub fn absorb(&mut self, data: &[u8]) {
        self.0.absorb(data)
    }
    pub fn finish(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.0.squeeze(&mut out);
        out
    }
}

/// Incremental SHA3-512: `new`, any number of `absorb`s, then `finish`.
pub struct Sha3_512(Sponge);

impl Sha3_512 {
    pub fn new() -> Self {
        Self(Sponge::new(72, 0x06))
    }
    pub fn absorb(&mut self, data: &[u8]) {
        self.0.absorb(data)
    }
    pub fn finish(&mut self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.0.squeeze(&mut out);
        out
    }
}

/// SHA3-256 of the concatenation of `parts` (test convenience).
#[cfg(test)]
pub fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Sha3_256::new();
    for p in parts {
        s.absorb(p);
    }
    s.finish()
}

/// SHA3-512 of the concatenation of `parts` (test convenience).
#[cfg(test)]
pub fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut s = Sha3_512::new();
    for p in parts {
        s.absorb(p);
    }
    s.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    #[test]
    fn sha3_vectors() {
        assert_eq!(
            sha3_256(&[]).to_vec(),
            hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        );
        assert_eq!(
            sha3_512(&[b"abc"]).to_vec(),
            hex("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")
        );
        // multi-block input split across parts
        let d: [u8; 256] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            sha3_256(&[&d, &d[..100], &d[100..], &d]).to_vec(),
            hex("c043b2b15d405c9f4cd92fdaef420eba6201d328fb34ec0e2c16e4981b9e4b39")
        );
    }

    #[test]
    fn shake256_streaming() {
        let d: [u8; 200] = core::array::from_fn(|i| i as u8);
        let want = hex("4ee1ca03272b05d3bfb1e1c79a967f823b9fc5e4bb3987b1ba9e9cb5afb07a5ee3a07fbd457a94364964a841e7f466e5a022e21ab7f673c18ba98cdb1d5aecfae62268b068f1e4bf9ee9853bcce08dcd491c629aa218b60d3d453e83a554eb176cfef9729e99ff3a8127c49e3c3cf19ad26018ed796fedce98c5f867ec2bacbdb8012cc52b76e6d24a80fa3692d02a03634b34b2fb336232e4c027dca0cc4bd03a01f1cec8c35ad0e51687fad4e18ebc23a75851d466979d59db7391b61702a7fc85a1162bdbaaeab699499162f551da8b0c839f88ff96b8dd79015606526ab78fd1c101660de85653340f3d1dac2a22bcf1a2bef88d742de9006c2d5b6d8acd586b6bee76f85cccbf94e387c53c23e716c670c4db23c67901358ae64f3f0ccedfa05b29e84e1a11a635bfe7");
        for chunk in [1usize, 3, 7, 136, 300] {
            let mut x = Shake256::new();
            x.absorb(&d[..77]);
            x.absorb(&d[77..]);
            let mut got = vec![0u8; 300];
            for c in got.chunks_mut(chunk) {
                x.squeeze(c);
            }
            assert_eq!(got, want, "chunk {chunk}");
        }
    }
}
