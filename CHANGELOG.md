# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/) while the specification is a draft.

## [Unreleased]

### Added
- Interoperability tests: signatures of derived keys checked by OpenSSL, PQClean and pycryptodome.
- docs/related-work.md: comparison with published constructions.
- paper/: working paper, draft 3, updated to specification Draft 0.5.
- Examples: watch-only wallet with an offline signer, stealth payments.
- Logo, banner and social preview image; README rewritten.
- Security policy, contributing guide, citation file, issue and pull request templates.

## [0.2.0] - 2026-12-19

Implements specification Draft 0.5. Keys, encodings and vectors of Draft 0.4 are unchanged.

### Added
- Signature budget per child key and per base (§9.5): `SignatureBudget`, `BudgetExceeded`.
- Wallet layer (Annex E): account and MPK fingerprints, `hdmldsa(...)` descriptors with a BIP-380
  checksum, PSBT records.
- Stealth profiles `-pd4s` and `-pdn4s` with ML-KEM-768/1024 (Annex F).
- Share-level derivation for threshold custody (Annex D).
- Test vectors for §13.8–13.10 and the rejection cases of §13.10.

## [0.1.0] - 2026-12-18

Implements specification Draft 0.4.

### Added
- Seed trees v2 and v1, hardened ML-DSA and SLH-DSA leaves.
- Public derivation profiles `-pd4` (signing mode T4) and `-pdn4`, MPK encoding, matrix contexts.
- Fault checks before every signature, key pools v3.
- Tests for every vector and rejection case of §13.1–13.7.
