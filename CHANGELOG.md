# Changelog

Notable changes to cryptolib. Format follows [Keep a Changelog](https://keepachangelog.com/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

`0.1.0-dev`, no tag: consumers — ssllib among them, which reaches the network
through this crate's AEADs, hashes and constant-time primitives — pin it **by
path**, so the commit is the version.

This file starts where it was written rather than reconstructing two hundred
commits; each of those says what it changed.

## [Unreleased]

### Added

- `CryptoLib.PKCS12` gives a bundle's RSA key: `RSA_Modulus`,
  `RSA_Exponent`, `RSA_Private_Exponent`, the primes and the CRT values, as
  `CryptoLib.PKCS8` does for a key on its own, so a bundle's RSA key can sign.
- `CryptoLib.CMS`, CMS SignedData (RFC 5652) in DER or BER, with signer
  verification from the content's digest, and `CryptoLib.Timestamps`, RFC 3161
  time-stamp tokens. For PDF signatures and document time stamps. An Ed25519
  signer must name SHA-512 as its digest (RFC 8419 3.1); another digest is
  refused as `Algorithm_Mismatch`.
- `CryptoLib.RSA.Verify_PKCS1_V1_5_Digest`, `CryptoLib.ECDSA.Verify_Digest`
  and `CryptoLib.X509.Signatures.Verify_Digest_With_Key`: verification from a
  digest the caller took, SHA-1 included for legacy signatures.
- The time-stamping purpose: `Extended_Key_Usage.Time_Stamping` and
  `Certificate_Purpose'(Time_Stamping)`, and the CMS, RFC 3161 and legacy
  SHA-1 signature OIDs in `CryptoLib.ASN1.OIDs`.
- `CryptoLib.RC4`, the RC4 cipher, for decrypting legacy formats such as PDF's
  standard security handler revisions 2 to 4. Broken and not constant-time;
  never for new data.
- Argon2: `Verify`, so the recommended password hash can be checked without a
  caller writing its own comparison, and the PHC string encoding beside it.
- The ECDSA DER signature encoder and decoder.
- Tests for the ML-KEM and Argon2 entry points that nothing executed.

### Changed

- AES and GHASH run on the processor's AES-NI and PCLMULQDQ instructions where
  CPUID reports both (x86-64), in data-independent time as the bitsliced code
  does, and several hundred times faster: a TLS download through ssllib went
  from 1.2 MB/s at a full core to the link's speed at a tenth of one. The
  bitsliced AES and bitwise GHASH remain the portable path, and the one used
  elsewhere. The expanded key is kept also as round-key blocks
  (`Round_Blocks`), the form the instructions take.
- SHA-256 runs on the processor's SHA extensions where CPUID reports them
  (x86-64), and `Update` hashes whole blocks where they lie instead of copying
  and counting each byte: 66 to 312 MB/s, the digest unchanged. Every hub
  download is hashed as it arrives.
- SHA-1 likewise, on the SHA extensions' SHA-1 rounds and with whole blocks
  hashed in place: 854 MB/s. Every git object id is one.
- SHA-3 and SHAKE: Keccak-f[1600] written out round by round, every lane
  index and rotation a literal, and whole 8-byte lanes absorbed: 112 to 410
  MB/s, digests matching hashlib across the rate boundaries. SHA-512/384's
  `Update` copies a block's worth at a time and the hashes are built at -O2:
  295 to 310 MB/s, about what software SHA-512 reaches.
- ChaCha20 computes eight blocks at once, each state word a row of eight lanes
  the compiler turns into vector instructions (built at -O3, validity checks
  off for that unit), and Poly1305 takes whole blocks in one copy: 62 to 325
  MB/s, output matching pyca/cryptography at lengths on both sides of the
  eight-block boundary.

## Releasing

No procedure yet.

### Fixed

- The `relocatable` library links on Windows: `-lbcrypt` is given to the link of
  the shared library, which the `Linker_Options` pragma of the entropy source
  does not reach.
- The constant-time gate failed on `ghash_multiply`: the PCLMULQDQ dispatch
  added with the hardware path is a second conditional jump, over the
  routine's budget of one. The portable multiply is now its own out-of-line
  routine, `GHASH_Multiply_Portable`, held to the one jump of its loop; the
  dispatch branches on a processor capability fixed at elaboration, not on a
  secret.
