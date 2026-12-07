//! cargo run --release --example bench
use std::time::Instant;

fn main() {
    let iters = 200;
    let (mut tk, mut te, mut td) = (0u128, 0u128, 0u128);
    for _ in 0..iters {
        let t = Instant::now();
        let (ek, dk) = hqc5::keygen_os();
        tk += t.elapsed().as_micros();
        let t = Instant::now();
        let (ss, ct) = hqc5::encaps_os(&ek);
        te += t.elapsed().as_micros();
        let t = Instant::now();
        let ss2 = hqc5::decaps(&dk, &ct);
        td += t.elapsed().as_micros();
        assert!(ss.ct_eq(&ss2));
    }
    let n = iters as u128;
    println!(
        "HQC-5  keygen {} us  encaps {} us  decaps {} us",
        tk / n,
        te / n,
        td / n
    );
    println!(
        "sizes  ek {} B  dk {} B  ct {} B  ss {} B",
        hqc5::params::EK_BYTES,
        hqc5::params::DK_BYTES,
        hqc5::params::CT_BYTES,
        hqc5::params::SS_BYTES
    );
}
