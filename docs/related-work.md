# Related work

How HD-ML-DSA relates to published work on key derivation, rerandomization and key blinding for
Dilithium and ML-DSA. Works that the specification cites are marked *(spec)*; the others are not
yet cited in Draft 0.5 and are listed here so that reviewers can compare.

## The problem

[BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) public derivation is one
group operation: child = P + f(P, c, i)·G. An ML-DSA public key holds only the high bits t1 of t = A·s1 + s2, and rounding does not commute with
addition, so a finished public key cannot be shifted. This is why wallet specifications for ML-DSA
define hardened derivation only.

## Closest constructions

| Work | What it does | Difference from HD-ML-DSA |
| --- | --- | --- |
| Zakharov, Kudinov, Balatska, Chopa, *Lattice-based Signature Schemes for Bitcoin*, [ePrint 2026/1628](https://eprint.iacr.org/2026/1628) *(spec)* | DilithiumRKS: an uncompressed master key stays off-chain, a public update is added, only the derived key is rounded; the network sees ordinary ML-DSA-65 keys | halves the range of the master secret so that the derived secret stays in range; one parameter set, one level of derivation. HD-ML-DSA keeps a standard master secret and moves the cost to the signer (mode T4) or narrows the base (-pdn4) |
| Dragone, Faller, Lehmann, Lyubashevsky, Merino-Gallardo, Polig, *Don't Prove ML-DSA, Rerandomize It*, [ePrint 2026/3219](https://eprint.iacr.org/2026/3219) *(spec)* | rML-DSA: rerandomizable ML-DSA keys for device binding, with proofs of unforgeability and unlinkability | the -pd4 profile matches rML-DSA with a hash-derived rerandomizer; Annex A adapts its proofs |
| Seck, Roux-Langlois, *Towards Post-Quantum Bitcoin Blockchain using Dilithium Signature*, [IACR CiC 2025](https://doi.org/10.62056/ak5wom2hd) *(spec)* | DilithiumRK: randomizable keys on Dilithium with an uncompressed public key, and a compressed variant | shared matrix; the verifier is not the standard one |
| Deegan, Fitzwater, Gur, Nugent, *Lattice HD Wallets*, [ePrint 2026/380](https://eprint.iacr.org/2026/380) *(spec)* | hardened derivation for ML-DSA; public derivation on Raccoon-G with uncompressed keys | Raccoon-G is not a standard; the authors consider public derivation for ML-DSA impossible because of rounding |

## Related techniques, not yet cited in the specification

| Work | What it does | Difference from HD-ML-DSA |
| --- | --- | --- |
| Eaton, Lamontagne, Matsakis, *Provably Secure Butterfly Key Expansion from the CRYSTALS Post-Quantum Schemes*, [ePrint 2024/946](https://eprint.iacr.org/2024/946) | adds the high bits of a fresh MLWE sample to a compressed Dilithium key; the owner shifts s1 and s2 and compensates the mismatch when signing; a proof with a Q² loss | its own parameter set and a fixed matrix, so the keys are not FIPS 204 keys |
| Eaton, Stebila, Stracovsky, *Post-Quantum Key-Blinding for Authentication in Anonymity Networks*, [ePrint 2021/963](https://eprint.iacr.org/2021/963) | key blinding for Dilithium-QROM: rounded keys are added and both secrets are shifted | changes the verifier and the parameters (d from 15 to 7, beta from 322 to 644) |
| Frymann, Gardham, Manulis, *Asynchronous Remote Key Generation for Post-Quantum Cryptosystems from Lattices*, [ePrint 2023/419](https://eprint.iacr.org/2023/419) | a general construction P = B + A·K + E' for remote key generation | gives no formulas for Dilithium and does not treat rounding |
| Pellet-Mary, Seck, *On the Properties of HighBits and LowBits Functions and their Applications*, [ePrint 2026/895](https://eprint.iacr.org/2026/895) | proves that the high bits of a sum differ from the sum of high bits by one of at most seven values; gives a variant on top of ML-DSA | the signature carries an extra component and the verifier is not the standard one |

## Wallet formats

| Work | Relation |
| --- | --- |
| O'Neil, *Post-quantum descriptors and PSBT fields for BIP-360*, [bitcoin/bips PR 2409](https://mirror.b10c.me/bitcoin-bips/2409/) *(spec)* | descriptors and PSBT fields for hardened ML-DSA and SLH-DSA keys; states that ML-DSA has no public derivation. Annex E of the specification is the counterpart for public derivation |
| [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md), [SLIP-0021](https://github.com/satoshilabs/slips/blob/master/slip-0021.md) *(spec)* | the seed tree of HD-ML-DSA (tree v2) is a SLIP-21 construction |

## Linkability

Children of one base are linkable by anyone who holds the MPK, as with a BIP-32 extended public
key; the MPK is therefore confidential (spec §5). Without the MPK, children of bases that share a
matrix context are argued to be indistinguishable from other keys of that context under Module-LWE (§12.7,
Annex A.2, following 2026/3219). DilithiumRKS reaches the same goal with one matrix for the whole network;
matrix contexts (§3.4) let a deployment choose how many keys share one matrix. None of these
arguments has been independently verified.

Corrections and additions are welcome: open an issue with the "Specification question" template.
