# `qos_hybrid`

Post-quantum hybrid keys for `QuorumOS`: the quorum key, the ephemeral keys,
the app key and the quorum members' keys, on Umbra's `hybrid-crypto` suite
(`qos_hybrid_crypto`).

One 32-byte master seed derives, through KMAC256, a sealing key, a signing key
and an AES-256-GCM secret.

- **Encryption** seals to ML-KEM-1024, HQC-5 and ECDH P-521 at once, joins the
  three shared secrets with KMAC256 and seals the message with AES-256-GCM. A
  message stays confidential while any one of the three holds.
- **Signing** takes its scheme from the key's role, as a type parameter:
  [`Pair`] (ML-DSA-87 + ECDSA P-521) for the ephemeral and app keys, which sign
  on every request, and [`Triplet`] (ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA
  P-521) for everything an operator, member or quorum key signs. Every member
  must verify, and a key or signature of one scheme never parses as the other.
- **Attestation** binds a key by its 64-byte Keccak-512 binding digest
  ([`HybridPublic::attestation_binding`]), since an 11 KB public key does not
  fit in a Nitro attestation document's `public_key` field.

Shamir sharding of the master seed is unchanged from upstream `QuorumOS`'s
P-256 key set: shares are still shares of a 32-byte seed. See
[SPEC.md](SPEC.md) for the byte-level specification.
