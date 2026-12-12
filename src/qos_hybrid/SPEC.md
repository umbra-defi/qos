# QOS Hybrid Key Set Specification

This document specifies the key schemes of `qos_hybrid`, the post-quantum key
set this fork of QuorumOS uses for the quorum key, the ephemeral keys, the app
key and the quorum members' keys. The canonical implementation is this crate;
the pinned vectors in `tests/compat_vectors.rs` are normative.

Every primitive comes from `qos_hybrid_crypto`, a verbatim copy of Umbra's
`hybrid-crypto` suite, whose module documentation specifies each scheme byte
by byte. This crate fixes how one 32-byte master seed becomes a key set, which
domain each operation runs under, and how a key is encoded and attested.

1. **Sealing**: ML-KEM-1024 (FIPS 203), HQC-5 (spec v5.1) and ECDH over P-521,
   joined by KMAC256, under AES-256-GCM. A message stays confidential while
   any one of the three holds.
2. **Signing**, in one of two schemes fixed by the key's role:
   - **Pair**: ML-DSA-87 (FIPS 204) and ECDSA P-521 (FIPS 186-5). The
     ephemeral keys and the app key, which sign on every request, use it.
   - **Triplet**: ML-DSA-87, SLH-DSA-SHAKE-256s (FIPS 205) and ECDSA P-521.
     The quorum key, the members' keys, the disaster recovery key and the app
     key minter use it.
   Every member of a scheme must verify. Both sign deterministically.
3. **Symmetric**: AES-256-GCM.

`||` is byte concatenation. Every length is in bytes.

## 1. Master seed and key derivation

A key set derives from one 32-byte master seed. Shamir sharding of the quorum
key shares this seed.

```text
DERIVE(seed, S, L) = KMAC256(key = seed, data = "", L, customization = S)
```

| Secret | Customization `S` | `L` | Use |
| --- | --- | --- | --- |
| Sealing seed | `qos_hybrid/v2/sealing-seed` | 160 | `RecipientKeypair::derive` |
| Pair signing seed | `qos_hybrid/v2/signing-seed/ML-DSA-87+ECDSA-P521` | 96 | `SigningKey::<Pair>::derive` |
| Triplet signing seed | `qos_hybrid/v2/signing-seed/ML-DSA-87+SLH-DSA-SHAKE-256s+ECDSA-P521` | 192 | `SigningKey::<Triplet>::derive` |
| AES-256-GCM key | `qos_hybrid/v2/aes-gcm-256` | 32 | the symmetric scheme |

The scheme's name ends the signing customization, so one master seed gives
unrelated signing keys under the two schemes; its sealing key and AES key are
the same under both.

## 2. Public key

```text
public_key = sealing_public                (8938)
               = ml_kem_1024_encapsulation_key (1568)
              || hqc_5_encapsulation_key       (7237)
              || p521_point, uncompressed SEC1 (133)
          || verifying_key
               Pair:    ml_dsa_87 (2592) || p521 (133)                    = 2725
               Triplet: ml_dsa_87 (2592) || slh_dsa_shake_256s (64)
                        || p521 (133)                                     = 2789

Pair public key    = 11663 bytes
Triplet public key = 11727 bytes
```

A decoder takes the scheme from the caller and refuses any other length, so a
Pair key never parses where a Triplet key is required. The suite's decoders
refuse a malformed ML-KEM-1024 or HQC-5 key and a P-521 point off the curve or
at infinity.

### Attestation binding

An 11 KB key does not fit in a Nitro attestation document's `public_key`
field (the NSM request is capped at 4096 bytes). Wherever a key is attested,
the document and the manifest PCR commitments carry its binding instead:

```text
attestation_binding = keccak512_fields("qos_hybrid/v2/attestation-binding",
                                       scheme name,
                                       public_key)                     (64)
```

`keccak512_fields` frames each field by its length. A verifier receives the
full key beside the document and checks it against the binding before using
it.

## 3. Signing

```text
SIGN(purpose, message)        = SigningKey<S>::sign(domain = DOMAIN(purpose), message)
VERIFY(purpose, message, sig) = VerifyingKey<S>::verify(domain = DOMAIN(purpose), message, sig)

DOMAIN(Message)          = "qos_hybrid/v2/signature"
DOMAIN(ManifestApproval) = "qos_hybrid/v2/signature/manifest-approval"
DOMAIN(ShareSetApproval) = "qos_hybrid/v2/signature/share-set-approval"
DOMAIN(AppKeyMintOrder)  = "qos_hybrid/v2/signature/app-key-mint-order"
DOMAIN(QuorumKeyForward) = "qos_hybrid/v2/signature/quorum-key-forward"

Pair signature    = ml_dsa_87 (4627) || ecdsa_p521 (132)                       = 4759
Triplet signature = ml_dsa_87 (4627) || slh_dsa_shake_256s (29792)
                    || ecdsa_p521 (132)                                        = 34551
```

Every member signs the suite's 64-byte bound message, a Keccak-512 over the
suite's customization, the scheme's name, the domain, the whole verifying key
and the message, so no member verifies on its own, under another scheme or
another key. A signature of the wrong length is refused before any member is
checked.

Each protocol statement signs under its own purpose's domain, so a signature
made for one purpose verifies for no other, whatever bytes it covers. `sign`
and `verify` use `Message`, the purpose of anything a caller hands a key to
sign: the raw `hybrid-sign` and `yubikey-sign` commands, the genesis test
message and application payloads. None of those can become a manifest
approval, a share set approval, a mint order or a forwarded quorum key.

## 4. Public key encryption

```text
ENCRYPT(receiver_public, message):
  randomness   = 32 + 32 + 16 + 64 fresh random bytes
  (sealed, _)  = seal(receiver.sealing_public,
                      domain  = "qos_hybrid/v2/encryption",
                      binding = "",
                      message, randomness)
  return sealed.to_bytes()
       = ml_kem_ciphertext (1568) || hqc_ciphertext (14421) || p521_ephemeral (133)
         || AES-256-GCM(message) || tag (16)          overhead = 16138
```

Decryption opens the sealed body under the same domain and binding. Every
failure is one refusal, so the error does not say which part failed.

## 5. Symmetric encryption

```text
ENCRYPT(message):
  nonce = 12 fresh random bytes
  c     = AES-256-GCM(aes_key, nonce, message, aad = "qos_hybrid_aes_gcm_256_symmetric")
  return borsh(SymmetricEnvelope { nonce[12], c: Vec<u8> })
```

## 6. YubiKey member keys

A member key held on a YubiKey is not stored; `qos_client` derives its master
seed from OTP slot 2 (HMAC-SHA1 challenge-response) and a passphrase, and
builds a Triplet key from it:

```text
pk_key = Argon2id(passphrase, salt, m = 65536 KiB, t = 3, p = 1, L = 32)
seed   = HKDF-SHA512(salt = salt,
                     ikm  = response || pk_key,
                     info = "qos_hybrid_yubikey_otp_passphrase_member_seed_v1", L = 32)
```

`salt` is a public 32-byte value stored beside the member's public key, and
`response` is the device's 20-byte answer to the challenge `salt`. See
`docs/provision_yubikey.md` for the operator flow.
