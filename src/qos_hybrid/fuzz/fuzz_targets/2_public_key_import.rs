#![no_main]

use libfuzzer_sys::fuzz_target;
use qos_hybrid::TripletPublic;

// the enclave parses host-supplied public keys: decoding must never panic, a
// decoded key re-encodes to the same bytes, and nothing verifies against it
// without its private key
fuzz_target!(|data: &[u8]| {
	let Ok(public) = TripletPublic::from_bytes(data) else {
		return;
	};

	assert_eq!(public.to_bytes(), data);
	assert!(
		public
			.verify(
				b"a message",
				&[0; qos_hybrid::signature_len::<qos_hybrid::Triplet>()]
			)
			.is_err()
	);
});
