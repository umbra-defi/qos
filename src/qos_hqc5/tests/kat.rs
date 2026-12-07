//! All 100 official HQC-5 Known Answer Tests (PQCkemKAT_32.rsp, spec v5.1).
//!
//! The KAT generator draws randomness from NIST's AES-256 CTR_DRBG, so a minimal
//! AES-256 and CTR_DRBG are implemented here, for tests only and not constant time.

mod aes {
    fn xtime(x: u8) -> u8 {
        (x << 1) ^ if x & 0x80 != 0 { 0x1B } else { 0 }
    }
    fn gmul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0;
        while b != 0 {
            if b & 1 != 0 {
                r ^= a;
            }
            a = xtime(a);
            b >>= 1;
        }
        r
    }
    fn sbox() -> [u8; 256] {
        let mut s = [0u8; 256];
        for (x, out) in s.iter_mut().enumerate() {
            let inv = if x == 0 {
                0
            } else {
                (1..=255u8).find(|&y| gmul(x as u8, y) == 1).unwrap()
            };
            let mut b = inv;
            let mut r = inv;
            for _ in 0..4 {
                b = b.rotate_left(1);
                r ^= b;
            }
            *out = r ^ 0x63;
        }
        s
    }

    pub struct Aes256 {
        rk: [[u8; 16]; 15],
        sbox: [u8; 256],
    }

    impl Aes256 {
        pub fn new(key: &[u8; 32]) -> Self {
            let sbox = sbox();
            let mut w = [[0u8; 4]; 60];
            for i in 0..8 {
                w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
            }
            let mut rcon = 1u8;
            for i in 8..60 {
                let mut t = w[i - 1];
                if i % 8 == 0 {
                    t = [
                        sbox[t[1] as usize] ^ rcon,
                        sbox[t[2] as usize],
                        sbox[t[3] as usize],
                        sbox[t[0] as usize],
                    ];
                    rcon = xtime(rcon);
                } else if i % 8 == 4 {
                    t = t.map(|b| sbox[b as usize]);
                }
                for j in 0..4 {
                    w[i][j] = w[i - 8][j] ^ t[j];
                }
            }
            let mut rk = [[0u8; 16]; 15];
            for r in 0..15 {
                for c in 0..4 {
                    rk[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
                }
            }
            Self { rk, sbox }
        }

        pub fn encrypt(&self, block: &[u8; 16]) -> [u8; 16] {
            let mut s = *block;
            let ark =
                |s: &mut [u8; 16], k: &[u8; 16]| s.iter_mut().zip(k).for_each(|(a, b)| *a ^= b);
            ark(&mut s, &self.rk[0]);
            for round in 1..15 {
                for b in s.iter_mut() {
                    *b = self.sbox[*b as usize];
                }
                // ShiftRows (column-major state: s[4c + r])
                let t = s;
                for c in 0..4 {
                    for r in 0..4 {
                        s[4 * c + r] = t[4 * ((c + r) % 4) + r];
                    }
                }
                if round != 14 {
                    for c in 0..4 {
                        let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                        s[4 * c] = gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3];
                        s[4 * c + 1] = a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3];
                        s[4 * c + 2] = a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3);
                        s[4 * c + 3] = gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2);
                    }
                }
                ark(&mut s, &self.rk[round]);
            }
            s
        }
    }
}

/// NIST SP 800-90A CTR_DRBG with AES-256, no derivation function, as in NIST's `rng.c`.
struct CtrDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl CtrDrbg {
    fn inc(v: &mut [u8; 16]) {
        for b in v.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }
    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let aes = aes::Aes256::new(&self.key);
        let mut t = [0u8; 48];
        for i in 0..3 {
            Self::inc(&mut self.v);
            t[16 * i..16 * i + 16].copy_from_slice(&aes.encrypt(&self.v));
        }
        if let Some(p) = provided {
            t.iter_mut().zip(p).for_each(|(a, b)| *a ^= b);
        }
        self.key.copy_from_slice(&t[..32]);
        self.v.copy_from_slice(&t[32..]);
    }
    fn new(entropy: &[u8; 48]) -> Self {
        let mut d = Self {
            key: [0; 32],
            v: [0; 16],
        };
        d.update(Some(entropy));
        d
    }
    fn fill(&mut self, out: &mut [u8]) {
        let aes = aes::Aes256::new(&self.key);
        for chunk in out.chunks_mut(16) {
            Self::inc(&mut self.v);
            chunk.copy_from_slice(&aes.encrypt(&self.v)[..chunk.len()]);
        }
        self.update(None);
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn aes256_fips197_vector() {
    let key: [u8; 32] = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        .try_into()
        .unwrap();
    let pt: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
    assert_eq!(
        aes::Aes256::new(&key).encrypt(&pt).to_vec(),
        hex("8ea2b7ca516745bfeafc49904b496089")
    );
}

#[test]
fn official_kats() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/hqc-5/PQCkemKAT_32.rsp"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let mut count = 0;
    for block in text.split("\n\n").filter(|b| b.contains("count =")) {
        let f: std::collections::HashMap<&str, Vec<u8>> = block
            .lines()
            .filter_map(|l| l.split_once(" = "))
            .filter(|(k, _)| *k != "count")
            .map(|(k, v)| (k, hex(v.trim())))
            .collect();
        let mut drbg = CtrDrbg::new(f["seed"].as_slice().try_into().unwrap());
        let mut rng = |b: &mut [u8]| drbg.fill(b);

        let (ek, dk) = hqc5::keygen(&mut rng);
        assert_eq!(ek.as_bytes().as_slice(), f["pk"].as_slice(), "pk #{count}");
        assert_eq!(dk.as_bytes().as_slice(), f["sk"].as_slice(), "sk #{count}");

        let (ss, ct) = hqc5::encaps(&ek, &mut rng);
        assert_eq!(ct.as_bytes().as_slice(), f["ct"].as_slice(), "ct #{count}");
        assert_eq!(ss.as_bytes().as_slice(), f["ss"].as_slice(), "ss #{count}");

        let ss2 = hqc5::decaps(
            &hqc5::DecapsulationKey::from_bytes(&f["sk"]).unwrap(),
            &hqc5::Ciphertext::from_bytes(&f["ct"]).unwrap(),
        );
        assert_eq!(
            ss2.as_bytes().as_slice(),
            f["ss"].as_slice(),
            "decaps #{count}"
        );
        count += 1;
    }
    assert_eq!(count, 100);
}
