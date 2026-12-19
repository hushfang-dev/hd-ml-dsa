# Hierarchical Deterministic ML-DSA Keys with Non-Hardened Derivation — Draft 0.5

Research draft · 19 December 2026

- [1. Status and scope](#1-status-and-scope)
- [2. Conformance and roles](#2-conformance-and-roles)
- [3. Notation and identifiers](#3-notation-and-identifiers)
  - [3.1 Path layout](#31-path-layout)
  - [3.2 Account record](#32-account-record)
  - [3.3 Algorithm identifiers](#33-algorithm-identifiers)
  - [3.4 Matrix context](#34-matrix-context)
- [4. Seed tree and hardened derivation](#4-seed-tree-and-hardened-derivation)
  - [4.1 Seed](#41-seed)
  - [4.2 Seed tree version 2](#42-seed-tree-version-2)
  - [4.3 Seed tree version 1](#43-seed-tree-version-1)
  - [4.4 Leaf key (hardened path)](#44-leaf-key-hardened-path)
- [5. Public derivation for ML-DSA: common elements](#5-public-derivation-for-ml-dsa-common-elements)
  - [5.1 Idea](#51-idea)
  - [5.2 Base](#52-base)
  - [5.3 MPK encoding](#53-mpk-encoding)
  - [5.4 Narrow sampler](#54-narrow-sampler)
  - [5.5 Public step](#55-public-step)
  - [5.6 Child secret key](#56-child-secret-key)
  - [5.7 Rules for the Signer](#57-rules-for-the-signer)
  - [5.8 What an MPK is](#58-what-an-mpk-is)
- [6. Profile -pd4: standard base, full-width shift, mode T4](#6-profile--pd4-standard-base-full-width-shift-mode-t4)
  - [6.1 Base](#61-base)
  - [6.2 Public step](#62-public-step)
  - [6.3 Child secret and the bound beta4](#63-child-secret-and-the-bound-beta4)
- [7. Profile -pdn4: narrowed base, ternary shift, unmodified signer](#7-profile--pdn4-narrowed-base-ternary-shift-unmodified-signer)
  - [7.1 Base](#71-base)
  - [7.2 Public step](#72-public-step)
  - [7.3 Child secret key](#73-child-secret-key)
- [8. Profiles of earlier drafts](#8-profiles-of-earlier-drafts)
  - [8.1 Draft 0.3 profiles: -pd3, -pdn2, -pd2](#81-draft-03-profiles--pd3--pdn2--pd2)
  - [8.2 Draft 0.2 profiles: -pd, -pdn](#82-draft-02-profiles--pd--pdn)
- [9. Signing and verification](#9-signing-and-verification)
  - [9.1 Message representative](#91-message-representative)
  - [9.2 Signing mode](#92-signing-mode)
  - [9.3 Mode T4](#93-mode-t4)
  - [9.4 Common requirements and fault checks](#94-common-requirements-and-fault-checks)
  - [9.5 Signature budget](#95-signature-budget)
  - [9.6 Verification](#96-verification)
- [10. Key pool, version 3 (optional)](#10-key-pool-version-3-optional)
  - [10.1 Derivation](#101-derivation)
  - [10.2 Validation by the Client](#102-validation-by-the-client)
  - [10.3 Configuration and recovery](#103-configuration-and-recovery)
- [11. Algorithms without public derivation and related specifications](#11-algorithms-without-public-derivation-and-related-specifications)
- [12. Security considerations](#12-security-considerations)
  - [12.1 Status and related work](#121-status-and-related-work)
  - [12.2 Security claims](#122-security-claims)
  - [12.3 Forgery and related keys](#123-forgery-and-related-keys)
  - [12.4 What the MPK reveals and leaks of child secrets](#124-what-the-mpk-reveals-and-leaks-of-child-secrets)
  - [12.5 Several leaked children](#125-several-leaked-children)
  - [12.6 Key recovery estimates](#126-key-recovery-estimates)
  - [12.7 Linkability and recognisability](#127-linkability-and-recognisability)
  - [12.8 The low part t0' and the signature budget](#128-the-low-part-t0-and-the-signature-budget)
  - [12.9 Implementation](#129-implementation)
- [13. Test vectors](#13-test-vectors)
  - [13.1 Tree and matrix](#131-tree-and-matrix)
  - [13.2 Hardened leaves](#132-hardened-leaves)
  - [13.3 Profile -pd4](#133-profile--pd4)
  - [13.4 Profile -pdn4](#134-profile--pdn4)
  - [13.5 Mode T4: test of both bounds](#135-mode-t4-test-of-both-bounds)
  - [13.6 Pool version 3](#136-pool-version-3)
  - [13.7 Rejection cases](#137-rejection-cases)
  - [13.8 Wallet layer](#138-wallet-layer)
  - [13.9 Stealth profiles](#139-stealth-profiles)
  - [13.10 Share-level derivation and rejection cases of Draft 0.5](#1310-share-level-derivation-and-rejection-cases-of-draft-05)
- [14. References](#14-references)
- [Annex A (informative). Security claims and proof sketches](#annex-a-informative-security-claims-and-proof-sketches)
  - [A.1 Claim 1: unforgeability against an MPK holder](#a1-claim-1-unforgeability-against-an-mpk-holder)
  - [A.2 Claim 2: unlinkability against parties without the MPK](#a2-claim-2-unlinkability-against-parties-without-the-mpk)
  - [A.3 Assumptions](#a3-assumptions)
  - [A.4 Open problems](#a4-open-problems)
  - [A.5 Route to the quantum random oracle model (sketch, not carried out)](#a5-route-to-the-quantum-random-oracle-model-sketch-not-carried-out)
- [Annex B (informative). Changes](#annex-b-informative-changes)
  - [B.1 Changes from Draft 0.4](#b1-changes-from-draft-04)
  - [B.2 Changes from Draft 0.3](#b2-changes-from-draft-03)
- [Annex C (informative). Design rationale](#annex-c-informative-design-rationale)
- [Annex D (informative). Threshold custody](#annex-d-informative-threshold-custody)
  - [D.1 Scope](#d1-scope)
  - [D.2 Share-level derivation](#d2-share-level-derivation)
  - [D.3 Key generation](#d3-key-generation)
  - [D.4 Profiles, checks and budgets](#d4-profiles-checks-and-budgets)
  - [D.5 Fault model](#d5-fault-model)
- [Annex E (normative). Wallet layer](#annex-e-normative-wallet-layer)
  - [E.1 Fingerprints](#e1-fingerprints)
  - [E.2 Descriptor](#e2-descriptor)
  - [E.3 PSBT records](#e3-psbt-records)
  - [E.4 Relation to PQDESC](#e4-relation-to-pqdesc)
- [Annex F (normative). Stealth profiles -pd4s and -pdn4s](#annex-f-normative-stealth-profiles--pd4s-and--pdn4s)
  - [F.1 Idea](#f1-idea)
  - [F.2 Base and scan key](#f2-base-and-scan-key)
  - [F.3 Stealth address](#f3-stealth-address)
  - [F.4 Sending and receiving](#f4-sending-and-receiving)
  - [F.5 Security (informative)](#f5-security-informative)
  - [F.6 Encoding](#f6-encoding)

## 1. Status and scope

**Status.** Research draft 0.5, normative English text. It supersedes Draft 0.4. Every key, encoding and test vector of Draft 0.4 is unchanged, so accounts created under Draft 0.4 are accounts of this draft. Draft 0.3 stays valid for existing accounts. The public derivation profiles of this draft have a security argument adapted from published proofs (Annex A); that argument has not been checked by an independent cryptographer. Use with real funds MUST await that check and external review.

HD-ML-DSA defines how one seed deterministically produces signature keys for post-quantum algorithms, in two modes:

- **Hardened derivation** (section 4). The Signer computes every key from secret material. Leaf keys are defined for ML-DSA \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\] and SLH-DSA \[[FIPS205](https://csrc.nist.gov/pubs/fips/205/final)\].
- **Public derivation** (sections 5 to 8). A Client that holds only a base public key (MPK) computes child public keys; the Signer computes the matching child secret keys. Child public keys are ordinary ML-DSA public keys, and signatures pass the unmodified ML-DSA verifier.

Draft 0.5 adds, without changing any key of Draft 0.4:

1. **Signature accounting per base** (9.5, 12.9). A holder of the MPK combines side-channel leakage from the signatures of every child of a base, so budgets are kept per base as well as per child.
2. **Concrete loss of the reductions** (12.6). The unlinkability bound loses the number of children and the unforgeability bound the number of bases; the estimates now include that loss, and -pdn4 on mldsa65 gets a limit of 2^24 children per base.
3. **Threshold custody** (Annex D, informative). The shift is public and linear, so a base held in shares derives children share by share; -pdn4 works with an unmodified threshold ML-DSA signer.
4. **Wallet layer** (Annex E). Account fingerprint, MPK fingerprint, an output descriptor with the checksum of \[[BIP380](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki)\], and PSBT records \[[BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)\] for watch-only Clients.
5. **Stealth profiles -pd4s and -pdn4s** (Annex F). The shift comes from an ML-KEM shared secret \[[FIPS203](https://csrc.nist.gov/pubs/fips/203/final)\] instead of the MPK: the receiver publishes one address, senders derive one-time keys, and no MPK is shared.
6. **A route to the quantum random oracle model** (A.5) and a fault model for threshold signers (D.5).

The changes of Draft 0.4 from Draft 0.3 are listed in Annex B.2.

The profiles of drafts 0.2 and 0.3 keep their formulas, encodings and vectors, by reference to those drafts (section 8).

HD-ML-DSA adopts the roles of KRS-1 and a path layout derived from it. Network identifiers, addresses and transaction validation belong to the network profile. A key derivation identifier alone does not establish that a network can verify its signatures.

## 2. Conformance and roles

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in \[[RFC2119](https://www.rfc-editor.org/rfc/rfc2119)\].

| Role | Holds | Does |
| --- | --- | --- |
| Signer | seed, derivation configuration, derived secrets | derives keys, signs, exports an MPK for public derivation |
| Client | MPK of one base and its matrix context | derives child public keys, never signs |
| Verifier | child public key | runs the unmodified verification of the algorithm |

A conformance claim MUST name the role, each supported identifier from 3.3, the seed tree versions supported (4.2) and, for public derivation, the supported matrix contexts. Support for pools (section 10), for each identifier of an earlier draft (section 8), for the stealth profiles (Annex F), for the wallet layer (Annex E) and for threshold custody (Annex D) MUST be declared separately. A Signer or Client MUST reject a requested identifier, tree version, context or capability that it does not support. A Verifier needs only the verification algorithm for the declared key type.

A Signer MUST NOT create a new account under an identifier of an earlier draft unless its configuration names that identifier for interoperability with an existing deployment.

## 3. Notation and identifiers

a || b is byte concatenation. ser32(i) is the 4-byte big-endian encoding of i. byte(j) is j as one unsigned 8-bit value. x\[a:b\] is bytes a to b-1 of x. ASCII strings in quotes are byte strings without a terminator.

HMAC-SHA512(key, data) is defined in \[[RFC2104](https://www.rfc-editor.org/rfc/rfc2104)\] with SHA-512 \[[FIPS180](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)\]. SHAKE256(data, n) returns n bytes \[[FIPS202](https://csrc.nist.gov/pubs/fips/202/final)\]. SHA-256 is defined in \[[FIPS180](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)\].

pset is the parameter set name as an ASCII string: mldsa44, mldsa65 or mldsa87. Symbols q, d, l, eta, tau, beta, gamma1, gamma2, omega and the functions ExpandA, ExpandS, Power2Round, SampleInBall, pkEncode, skEncode and H are those of \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\] for the chosen parameter set. The number of rows of the matrix is written kr (it is k in \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\]).

A\*x means NTT^-1(A\_hat o NTT(x)) with A\_hat = ExpandA(rho). ||v|| is the infinity norm of \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\].

A path component j’ denotes the hardened index j + 2^31 with 0 <= j < 2^31; apply the offset once, before ser32. A plain component i, 0 <= i < 2^31, is a public index and occurs only as the last level of a public derivation path.

### 3.1 Path layout

The levels m / P’ / C’ / A’ are always hardened. The node of m / P’ / C’ / A’ / L’ is the branch node.

| Use | Path | Seed tree | Public steps |
| --- | --- | --- | --- |
| Hardened leaf (4.4) | m / P’ / C’ / A’ / L’ / i’ | v2 (v1 for accounts of drafts <= 0.3) | none |
| Public derivation, draft 0.4 (sections 6, 7) | m / P’ / C’ / A’ / L’ / i | v2 | one, for i |
| Stealth derivation (Annex F) | m / P’ / C’ / A’ / L’, then a ciphertext and an output index j | v2 | one, for (ciphertext, j) |
| Public derivation, draft 0.3 (8.1) | m / P’ / C’ / A’ / L’ / i | v1 | one, for i |
| Public derivation, draft 0.2 (8.2) | m / P’ / C’ / A’ / L / i | v1 | two for -pd, one joint step for -pdn |

In the draft 0.4 profiles each branch has its own base secret. All bases of one matrix context share the matrix (3.4). A Client holding the MPK of one branch cannot derive keys of another branch.

### 3.2 Account record

An account record fixes, at account creation: the seed tree version, the identifier, the account path m/P’/C’/A’, for public derivation the matrix context, and for a pool the size J. The Signer MUST take these values from its own configuration. A Signer MUST NOT derive keys of one account under two tree versions or two contexts.

### 3.3 Algorithm identifiers

| Identifier | Algorithm | Path suffix | Signing mode | Status |
| --- | --- | --- | --- | --- |
| mldsa44, mldsa65, mldsa87 | ML-DSA, hardened leaf (4.4) | L’/i’ | standard | current |
| slhdsa-\<name> | SLH-DSA, hardened leaf (4.4) | L’/i’ | standard | current |
| mldsa65-pd4, mldsa87-pd4 | ML-DSA public derivation, section 6 | L’/i | T4 (9.3) | current, RECOMMENDED |
| mldsa65-pdn4, mldsa87-pdn4 | ML-DSA public derivation, section 7 | L’/i | standard | current |
| mldsa65-pd4s, mldsa87-pd4s | ML-DSA stealth derivation, Annex F | L’ + (ciphertext, j) | T4 (9.3) | current |
| mldsa65-pdn4s, mldsa87-pdn4s | ML-DSA stealth derivation, Annex F | L’ + (ciphertext, j) | standard | current |
| mldsa65-pd3, mldsa87-pd3, mldsa65-pdn2, mldsa87-pdn2, mldsa65-pd2, mldsa87-pd2 | Draft 0.3, sections 6 and 7 there (8.1 here) | L’/i | as in Draft 0.3 | earlier draft |
| mldsa65-pd, mldsa87-pd, mldsa44-pd, mldsa65-pdn, mldsa87-pdn | Draft 0.2 (8.2 here) | L/i | as in Draft 0.2 | legacy |

In slhdsa-\<name>, \<name> is the parameter set name of \[[FIPS205](https://csrc.nist.gov/pubs/fips/205/final)\] without the prefix SLH-DSA-, in lower case: slhdsa-sha2-128s, slhdsa-shake-256f and so on (12 identifiers). FN-DSA, LMS and XMSS are reserved (section 11). The Verifier is the unmodified verifier of the algorithm for every identifier.

For new accounts with public derivation, -pd4 is RECOMMENDED. -pdn4 is for Signers whose signing module cannot change its loop; it gives up 8 bits (mldsa65) or 20 bits (mldsa87) of base margin and has weaker unlinkability (12.6). With mldsa65, a Signer SHOULD NOT issue more than 2^24 children of one -pdn4 base (12.6); a pool (section 10) raises the number per branch. mldsa87 is preferred where sizes allow \[[CIRG26](https://cirg.org/statements/1/)\]. No public or stealth derivation profile is defined for mldsa44, and a request for one MUST be rejected.

### 3.4 Matrix context

A matrix context ctxA is a byte string of 1 to 255 bytes that names a set of accounts sharing one matrix: a network, a deployment or an application. The default context is “HD-ML-DSA default” (17 bytes). The matrix seed of a context is

```text
rhoA(pset, ctxA) = SHAKE256("HDMLDSA/matrix" || pset || 0x00 || byte(len(ctxA)) || ctxA, 32)
```

Every base of the draft 0.4 profiles in context ctxA uses rho = rhoA(pset, ctxA). A context of length 0 or above 255 MUST be rejected. Keys of different contexts are on different matrices and are linkable as such (12.7). A deployment SHOULD use one context for all accounts whose keys should be indistinguishable from each other.

The matrix context is unrelated to the signing context ctx of \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\] (9.1).

## 4. Seed tree and hardened derivation

### 4.1 Seed

A Signer creating a new raw seed S MUST generate at least 32 bytes with a cryptographic random generator initialized for at least 256 bits of security. On import it MUST reject seeds shorter than 32 bytes. The input length cannot establish the entropy of an imported value.

For \[[BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)\], the Signer MUST generate new mnemonics from 256 bits of cryptographic randomness (24 words). On import it MUST validate the wordlist and the checksum, and MUST reject a mnemonic of fewer than 24 words unless its configuration explicitly permits reduced-entropy imports; a permitted import MUST be reported as below the 256-bit level. S is the 64-byte [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) seed with the original passphrase, including the empty passphrase. The fixtures of section 13 use a public seed.

### 4.2 Seed tree version 2

A node N is 64 bytes. N\[0:32\] keys the derivation of its children; Key(N) = N\[32:64\] is the node key. Neither half is used directly as a signature key.

```text
master:  N_m = HMAC-SHA512(key = "HD-ML-DSA tree v2", data = S)
child:   CKD2(N, j) = HMAC-SHA512(key = N[0:32], data = 0x00 || ser32(j)),   2^31 <= j < 2^32
Key(N) = N[32:64]
```

This is the construction of \[[SLIP21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md)\] with ser32(j) as the label, the same construction that \[[SLIP27](https://github.com/satoshilabs/slips/blob/master/slip-0027.md)\] uses for post-quantum keys. The node secret is always the HMAC key, so the tree rests on the PRF property of HMAC-SHA512 in its key. The hardened step of \[[SLIP10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)\], used by tree version 1, puts the secret in the message and needs the dual-PRF assumption analysed in \[[BBGS23](https://eprint.iacr.org/2023/861)\]. Every index of tree version 2 is hardened: an index below 2^31 or at or above 2^32 MUST be rejected. Public indices exist only in the public step of sections 6 and 7.

Tree version 2 is the only tree for new accounts. The string “HD-ML-DSA tree v2” is a public domain separation label, not a secret.

### 4.3 Seed tree version 1

Tree version 1 is the tree of Draft 0.3, sections 4.2 and 4.3: master key string “KRS-2 seed” and the hardened step of \[[SLIP10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)\], with node (k, c) and node key k. A Signer MUST use it, and only it, for accounts whose record (3.2) names a draft 0.3 or 0.2 identifier, or a hardened leaf created under Draft 0.3 or earlier. It MUST NOT be used for new accounts. Accounts on tree version 1 keep every label of Draft 0.3 (prefix “KRS2/”), so their keys do not change; the labels of this draft (prefix “HDMLDSA/”) apply to tree version 2 only.

The two trees derive unrelated keys from the same seed. A recovery tool MUST know the tree version of each account.

### 4.4 Leaf key (hardened path)

For a path m/P’/C’/A’/L’/i’ and an algorithm with seed length n:

```text
xi = SHAKE256("HDMLDSA/leaf" || alg || 0x00 || Key(N), n)
```

where N is the node of the last level in the tree version of the account (for tree version 1, Key(N) = k) and alg is the identifier from 3.3.

- **ML-DSA:** n = 32, key pair = ML-DSA.KeyGen\_internal(xi) (\[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\], Algorithm 6).
- **SLH-DSA** with security parameter n\_s: n = 3\*n\_s, SK.seed || SK.prf || PK.seed = xi, key pair = slh\_keygen\_internal (\[[FIPS205](https://csrc.nist.gov/pubs/fips/205/final)\], Algorithm 18).

The leaf formula is that of Draft 0.3, so tree version 1 reproduces the Draft 0.3 leaves exactly (13.2). Given the identifier, the tree version and the full hardened path, the Signer MAY store S and recompute each leaf secret on demand.

## 5. Public derivation for ML-DSA: common elements

### 5.1 Idea

An ML-DSA public key is (rho, t1), where t = A\*s1 + s2 and t1 is the rounded high part of t. Rounding does not commute with addition, so the profiles shift the unrounded t and round once, at the end:

1. The MPK carries the unrounded t of the base and is shared privately with the Client.
2. A public step computes two short vectors r1, r2 from a hash of the MPK and the index i and sets t’ = t + A\*r1 + r2.
3. The child public key is the ordinary rounding of t’.
4. The Signer adds the same r1 to s1 and r2 to s2.

The two draft 0.4 profiles differ in how the child secret stays within the bounds that signing needs:

| Profile | Base secret | Shift r1, r2 | Child secret | Signer |
| --- | --- | --- | --- | --- |
| -pd4 | ExpandS, \[-eta, eta\] | ExpandS, \[-eta, eta\] | \[-2\*eta, 2\*eta\] | mode T4: beta4 = 2\*beta (9.3) |
| -pdn4 | uniform in \[-(eta-1), eta-1\] | uniform in {-1, 0, 1} | \[-eta, eta\] | unmodified ML-DSA signer |

### 5.2 Base

Let N be the branch node of m/P’/C’/A’/L’ in tree version 2, or a pool member node (section 10). Let prof be “pd4” or “pdn4”. Then

```text
X     = SHAKE256("HDMLDSA/" || prof || "/base" || pset || 0x00 || Key(N), 128)
rho_s = X[0:64],   K = X[64:96],   cc = X[96:128]
rho   = rhoA(pset, ctxA)                         (3.4)
t     = A*s1 + s2                                (kept unrounded)
```

with (s1, s2) defined by the profile (6.1, 7.1). The base secret is (rho, K, s1, s2); the base public key is (rho, t, cc). The base key is never used for signing, and a Client MUST NOT output a public key computed from t without a step.

Labels are concatenated without separators: for mldsa65-pd4 the input of X begins with the 23 bytes “HDMLDSA/pd4/basemldsa65” followed by 0x00.

### 5.3 MPK encoding

PackT(t) encodes the 256\*kr coefficients of t, polynomials in the order t\[0\] .. t\[kr-1\], coefficients 0 to 255, each reduced to \[0, q-1\], packed polynomial by polynomial with SimpleBitPack of \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\] and bit length 23 (each field little-endian, fields in coefficient order). Length: 736\*kr bytes.

```text
body = id || byte(0) || rho || PackT(t) || cc
MPK  = body || SHA-256(body)[0:4]
```

id is the identifier (pset || “-pd4” or pset || “-pdn4”) padded on the right with zero bytes to 16 bytes. The depth byte is 0. The MPK is 85 + 736\*kr bytes: 4501 for mldsa65 and 5973 for mldsa87. The layout is that of Draft 0.3.

A Client MUST check the exact length, the four checksum bytes, the expected identifier and all padding, depth 0, that every 23-bit field is below q, and that rho equals rhoA(pset, ctxA) for the expected matrix context. Any failed check MUST produce an error before the Client returns or stores the object.

The checksum detects accidental corruption only. On provisioning or restoration the Client MUST authenticate the complete MPK together with the identifier, account path, branch L’ and matrix context, through an authenticated channel or a trusted record holding the full SHA-256 digest of the MPK and these fields.

### 5.4 Narrow sampler

Narrow(seed, e, n) returns n polynomials with coefficients uniform in \[-e, e\]. For polynomial j = 0 .. n-1, read the output stream of SHAKE256(seed || byte(j)) byte by byte; skip a byte b with b >= 256 - (256 mod (2e+1)); a kept byte gives the coefficient e - (b mod (2e+1)); the kept bytes, in order, give coefficients 0 to 255. This is the sampler of Draft 0.3, 5.4.

### 5.5 Public step

For a base public key (rho, t, cc) and an index 0 <= i < 2^31:

```text
X       = SHAKE256("HDMLDSA/" || prof || "/ckd" || cc || SHAKE256(rho || PackT(t), 64) || ser32(i), 64)
(r1, r2) as defined by the profile (6.2, 7.2)
t'      = t + A*r1 + r2
(t1', t0') = Power2Round(t')
pk      = pkEncode(rho, t1')
```

pk is an ordinary public key of the parameter set. An index at or above 2^31 MUST be rejected.

### 5.6 Child secret key

The Signer repeats the step from its own base and path and computes

```text
s1' = s1 + r1,   s2' = s2 + r2
(t1', t0') = Power2Round(A*s1' + s2')
tr' = H(pk, 64)
K'  = SHAKE256("HDMLDSA/" || prof || "/K" || K || tr', 32)
```

The child secret key is (rho, K’, tr’, s1', s2', t0'), with t0' in the centred representation that Power2Round of \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\] returns.

### 5.7 Rules for the Signer

The Signer MUST compute every shift itself from the seed, the account record and the path. It MUST NOT accept a shift, a derivation key, a matrix context or an MPK from outside. It MUST refuse to sign with a base key or with any key that did not pass through exactly the steps its profile defines. Before first use and before every signature it MUST run the checks of 9.4. These checks MUST NOT be removable by build or runtime options.

### 5.8 What an MPK is

An MPK links all keys of its base, and together with one child signing secret of that base it yields the base secret (12.4). Under a shared matrix it is also the only thing that links them: without it, children of one base cannot be told from keys of other bases in the same context (12.7). The MPK SHOULD be shared only with its intended Client and stored as confidential data. Delegating a branch means giving a Client the MPK of that branch and its matrix context. An MPK holder can also subtract every shift from the responses of every child and so combine side-channel leakage from all signatures of the base (12.9); the budget of 9.5 is therefore kept per base too. A receiver that needs no delegated Client can use a stealth profile (Annex F), which shares no MPK.

## 6. Profile -pd4: standard base, full-width shift, mode T4

-pd4 is defined for mldsa65 and mldsa87. The base is an ordinary ML-DSA key kept unrounded, the shift is drawn from the same distribution as an ML-DSA secret, and the Signer absorbs the doubled width with beta4 = 2\*beta. This is the construction of rML-DSA \[[DFL+26](https://eprint.iacr.org/2026/3219)\] with a deterministic shift and a hierarchy.

### 6.1 Base

```text
(s1, s2) = ExpandS(rho_s)          ([FIPS204], Algorithm 33; rho_s from 5.2)
```

The MPK uses the identifier pset || “-pd4”. Every base is usable; there is no validity rule.

Here and in 6.2, ExpandS is Algorithm 33 of \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\] unchanged: the eta of the parameter set, nonces 0 to l-1 for the first vector and l to l+kr-1 for the second.

### 6.2 Public step

```text
(r1, r2) = ExpandS(X)              (X from 5.5, 64 bytes)
```

### 6.3 Child secret and the bound beta4

Coefficients of s1' and s2' lie in \[-2\*eta, 2\*eta\]. The key has no standard encoding. A Signer MUST NOT export it, and MUST reject a request to encode it with skEncode. A challenge c has tau coefficients in {-1, +1}, so for every challenge

```text
||c*s1'|| <= tau * 2*eta = 2*beta = beta4,     ||c*s2'|| <= beta4
```

because beta = tau\*eta for mldsa65 and mldsa87. Mode T4 (9.3) uses beta4 where ML-DSA uses beta.

## 7. Profile -pdn4: narrowed base, ternary shift, unmodified signer

-pdn4 is defined for mldsa65 and mldsa87. The base secret is one unit narrower than in ML-DSA and the shift is ternary, so every child secret key is a valid private key of \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\] and an unmodified signing module that imports expanded private keys can sign. It is -pdn2 of Draft 0.3 on the shared matrix, with the inputs of 5.2 and 5.5; the mechanism is that of DilithiumRKS \[[ZKBC26](https://eprint.iacr.org/2026/1628)\].

### 7.1 Base

```text
s1 = Narrow("HDMLDSA/pdn4/s1" || rho_s, eta - 1, l)
s2 = Narrow("HDMLDSA/pdn4/s2" || rho_s, eta - 1, kr)
```

Base coefficients lie in \[-3, 3\] for mldsa65 and in \[-1, 1\] for mldsa87. The MPK uses the identifier pset || “-pdn4”.

### 7.2 Public step

```text
r1 = Narrow("HDMLDSA/pdn4/r1" || X[0:32],  1, l)
r2 = Narrow("HDMLDSA/pdn4/r2" || X[32:64], 1, kr)
```

### 7.3 Child secret key

Coefficients of s1' and s2' lie in \[-eta, eta\], and sk = skEncode(rho, K’, tr’, s1', s2', t0') is a valid private key of \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\]. Its distribution is triangular, not uniform; the response z of an accepted signature does not depend on it. The signing module that receives sk is part of the Signer and MUST be under the same control; 5.7, 9.1 and 9.4 apply to the Signer as a whole.

## 8. Profiles of earlier drafts

The formulas, encodings and test vectors of earlier drafts are retained unchanged by reference, so that existing deployments stay reproducible. Their accounts use seed tree version 1 (4.3) and their own matrix per base. The requirements of 9.4 apply to them in addition to those of their draft.

### 8.1 Draft 0.3 profiles: -pd3, -pdn2, -pd2

Defined in Draft 0.3, sections 5 to 7, signing modes T2 and G2 of its 9.3, and pool version 2 of its section 10.

- New accounts SHOULD use a draft 0.4 profile. An account cannot be converted: the profiles derive different keys.
- New accounts MUST NOT use -pd2.
- The signature budget is 2^16 per child key, SHOULD NOT exceed (9.5).
- Their children are linkable through the per-base rho, and a pool version 2 reduces this only to 1/J.

### 8.2 Draft 0.2 profiles: -pd, -pdn

Defined in Draft 0.2.1 and restated in Draft 0.3, section 8. Only s1 is shifted, and all children of an account share s2.

- **Signature budget.** The Signer MUST NOT release more than 2^10 signatures under one child key (9.5). Draft 0.3 allowed 2^12.
- **Leak of a child secret.** Disclosure of one child signing secret compromises every child of the same account, or of the same pool base, whose t0' becomes known (Draft 0.3, 12.5).
- **mldsa44-pd.** Research only. It MUST NOT be offered as a default and MUST NOT protect funds.
- **Use.** A Signer SHOULD release signatures under these keys only to move funds to a draft 0.4 account.

## 9. Signing and verification

### 9.1 Message representative

Signing is pure ML-DSA: ML-DSA.Sign (\[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\], Algorithm 2), with the internal loop changed only as 9.3 states. The formatted message is M’ = 0x00 || byte(len(ctx)) || ctx || M. The signing context ctx is empty unless the network defines one. HashML-DSA is not used. Inside the loop the child secret key takes the place of the private key; the mask seed is computed from K’.

The Signer MUST compute mu = H(tr’ || M’, 64) itself, from the tr’ of the child key it signs with. It MUST NOT offer an interface that takes mu or a pre-hashed message from outside for keys of public derivation. The hash of the child public key inside mu is what separates the keys of one base (12.3).

### 9.2 Signing mode

The mode is fixed by the identifier.

| Identifier | Mode | Change to ML-DSA.Sign\_internal (Algorithm 7) |
| --- | --- | --- |
| -pd4 | T4 | beta replaced by beta4 = 2\*beta in two tests (9.3) |
| -pdn4 | standard | none |
| draft 0.3 and 0.2 profiles | as in their draft | as in their draft |

The Signer MUST NOT choose the mode, a parameter or a code path per key or per signature from properties of an individual child secret. The only places where a signing run may depend on the secret are the tests of Algorithm 7 and of 9.3.

### 9.3 Mode T4

ML-DSA.Sign\_internal with the constant beta replaced by beta4 = 2\*beta (6.3) in the two tests that use it. An iteration is rejected if

```text
||z|| >= gamma1 - beta4      or      ||LowBits(w - c*s2')|| >= gamma2 - beta4
```

The test ||c\*t0'|| >= gamma2, the hint, the hint weight test and every other step are those of Algorithm 7, unchanged. By 6.3 both ||c\*s1'|| <= beta4 and ||c\*s2'|| <= beta4 hold for every challenge, which is what the two tests assume. A response that passes the tighter bound also satisfies the verifier’s bound ||z|| < gamma1 - beta, so signatures verify with the unmodified verifier. The same bound is used by rML-DSA \[[DFL+26](https://eprint.iacr.org/2026/3219)\].

|  | mldsa65 | mldsa87 |
| --- | --- | --- |
| beta and beta4 | 196 and 392 | 120 and 240 |
| Signing iterations, mean of 400: ML-DSA | 5.40 | 3.82 |
| Signing iterations, mean of 400: mode T4 | 24.66 | 14.99 |
| Largest infinity norm of c·s1' or c·s2' observed in mode T4 | 124 | 77 |

Mode T4 is about 4.6 (mldsa65) and 3.9 (mldsa87) times slower than ML-DSA signing. Its signatures never use the top beta values of the range of z (12.7).

### 9.4 Common requirements and fault checks

Randomness and context:

- In normal operation the Signer MUST generate a fresh 32-byte rnd for each signing invocation and MUST return an error if its random generator fails. A test harness MAY supply fixed rnd values to reproduce section 13.
- The Signer MUST use the exact network context bytes, 0 <= len(ctx) <= 255, and MUST reject a longer context before signing.

Before every signature under a key of public derivation, the Signer MUST:

1. check that every coefficient of s1' and s2' lies within the bound of its profile: 2\*eta for -pd4, eta for -pdn4 and -pdn2, eta + 1 for -pd3 and -pd2, eta + 2 for -pd, eta for -pdn;
2. rederive the child public key through the public step from its own MPK and check that it equals the public key of the key it signs with.

After signing and before release, the Signer MUST verify the signature with the unmodified verifier under the rederived public key, the same message and the same context. If any check fails, the Signer MUST return an error and withhold the signature.

A Signer SHOULD evaluate each rejection test of the loop redundantly, for example once directly and once in complemented form, and abandon the invocation if the two results differ. Faults in these tests are a documented attack on ML-DSA \[[Men26](https://eprint.iacr.org/2026/2567)\]; sign-then-verify does not detect a fault that weakens a test but still yields a valid signature.

### 9.5 Signature budget

Every signature reveals information about the low part t0' of the child key (12.8). The Signer MUST count released signatures per child key.

| Profiles | Limit per child key | Level |
| --- | --- | --- |
| -pd4, -pdn4, and the draft 0.3 profiles | 2^16 | SHOULD NOT exceed |
| -pd, -pdn (draft 0.2) | 2^10 | MUST NOT exceed |

A deployment enforcing a limit MUST account for concurrent requests and restarts across all signers for that key, and arrange a successor key before exhaustion. At the limit the Signer MUST refuse further signature releases under that key. Where the network permits it, each child key SHOULD be used for a single spend.

**Per base.** The Signer MUST also count released signatures per base: over all children of the base, all signers and all restarts. The per-base limit L\_B MUST NOT exceed the number of signatures for which the side-channel evaluation of the implementation holds, and SHOULD NOT exceed 2^24. At L\_B the Signer MUST stop releasing signatures under every child of the base and retire the base from issuance; replacement follows 12.4. For a pool the count is per member. The reason is 12.9: the shifts do not separate the leakage of children from the view of an MPK holder.

### 9.6 Verification

ML-DSA.Verify (\[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\], Algorithm 3) with pk, unchanged.

## 10. Key pool, version 3 (optional)

A pool spreads the children of one branch over J independent bases, 2 <= J <= 65536, all on the matrix of the account’s context. A leaked child secret key then exposes about 1/J of the keys of the branch (12.4). Under the shared matrix a pool no longer serves unlinkability: that comes from the matrix (12.7). Version 3 is defined for -pd4 and -pdn4.

### 10.1 Derivation

Let N be the branch node, all 64 bytes of it (not only Key(N), unlike 5.2), and id the identifier as an ASCII string (not padded).

```text
pre      = id || 0x00 || ser32(J)
ccP      = SHAKE256("HDMLDSA/pool3/cc"   || pre || N, 32)
N_b      = SHAKE256("HDMLDSA/pool3/node" || pre || ser32(b) || N, 64)       for b = 0 .. J-1
member b = the base of 5.2 with Key(N_b) = N_b[32:64]
map(i)   = int_be(SHAKE256("HDMLDSA/pool3/map" || ccP || ser32(i), 8)) mod J
PoolMPK  = body || SHA-256(body)[0:4],   body = "HDMLPOL3" || ser32(J) || ccP || MPK_0 || ... || MPK_(J-1)
```

int\_be is the big-endian integer value. The child key of index i is the public step (5.5) with index i on the base of member map(i). J enters ccP and every member node, so two pool sizes on one branch have unrelated members and child keys. The PoolMPK is 48 + J\*(85 + 736\*kr) bytes: 18,052 bytes for mldsa65 with J = 4.

### 10.2 Validation by the Client

Before using a PoolMPK the Client MUST validate the eight-byte magic, 2 <= J <= 65536, the exact length and the outer checksum, and every member as in 5.3 with the same identifier and matrix context. It MUST reject the whole pool on any failure, including a failure in a member not selected for the current index.

### 10.3 Configuration and recovery

Pool use and J are part of the account record (3.2). At creation the Signer retains a trusted record of the identifier, tree version, branch path, matrix context, J and the full SHA-256 of the PoolMPK, protected independently of the object being restored. Before resuming pooled issuance or signing, the Signer MUST rederive the PoolMPK and compare the full digest. The Client MUST authenticate the same object and binding. A missing record or a mismatch MUST stop pooled operation. Matching a single child key cannot confirm a pool.

## 11. Algorithms without public derivation and related specifications

**SLH-DSA.** Section 4.4 defines hardened leaves for the twelve [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) parameter sets. The Signer can issue public keys to the Client in advance.

**FN-DSA.** The identifier is reserved; no leaf or public derivation is defined. [FIPS 206](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) is not final, and NIST reports that Falcon key generation from a seed is not reproducible across implementations \[[NIST-FALCON](https://csrc.nist.gov/pubs/other/2026/05/16/black-box-validation-of-falcon-key-generation-unde/final)\].

**LMS and XMSS.** Both need persistent signing state, which a seed alone cannot restore. Implementations MUST reject these identifiers under this revision \[[SP800-208](https://csrc.nist.gov/pubs/sp/800/208/final)\].

**Related hardened schemes (informative).** No published specification defines public derivation for ML-DSA. The following define hardened derivation only, and each derives keys different from section 4 for the same seed:

| Specification | What it defines | Relation to HD-ML-DSA |
| --- | --- | --- |
| \[[SLIP27](https://github.com/satoshilabs/slips/blob/master/slip-0027.md)\] | hardened tree on the \[[SLIP21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md)\] construction and the inputs of ML-DSA and SLH-DSA key generation | same tree construction as tree version 2, different labels and leaf inputs |
| \[[SLIP28](https://github.com/satoshilabs/slips/pull/2136)\] (draft) | path layout for post-quantum keys over [SLIP-27](https://github.com/satoshilabs/slips/blob/master/slip-0027.md) | competing path layout |
| \[[ERC8499](https://eips.ethereum.org/EIPS/eip-8499)\] (draft) | Ethereum hash-based keys; moved to [SLIP-28](https://github.com/satoshilabs/slips/pull/2136) in December 2026 | different keys for the same mnemonic |
| \[[SLIP374](https://github.com/satoshilabs/slips/pull/2117)\] (draft) | ML-DSA and SLH-DSA in the [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) tree | hardened step of tree version 1 |
| \[[NEP649](https://raw.githubusercontent.com/near/NEPs/master/neps/nep-0649.md)\] (draft) | NEAR post-quantum keys | hardened only |

A recovery tool must know which specification and tree created an account.

## 12. Security considerations

### 12.1 Status and related work

The draft 0.4 profiles rest on two claims (12.2) whose arguments are adapted in Annex A from the proofs of rML-DSA \[[DFL+26](https://eprint.iacr.org/2026/3219)\]. The adaptation has not been checked by an independent cryptographer, and the claims are stated in the random oracle model only. Production use requires that check.

rML-DSA \[[DFL+26](https://eprint.iacr.org/2026/3219)\] makes ML-DSA key-rerandomizable for device binding of anonymous credentials, building on \[[CFG+26](https://eprint.iacr.org/2026/453)\]. Its base key keeps the unrounded t, a rerandomizer (s1\*, s2\*) drawn from S\_eta shifts both secrets, only the derived key is rounded, the signer uses 2\*beta, the matrix is global or per context, and the verifier is unchanged. Its Theorem 1 bounds linkability by Q\_C times the Module-LWE advantage; its Theorem 2 bounds forgery by Module-LWE plus SelfTargetMSIS(k, l+1, zeta). -pd4 is this construction with the rerandomizer computed by hash from the MPK and the index.

DilithiumRKS (\[[ZKBC26](https://eprint.iacr.org/2026/1628)\], section 4.5.4) uses the mechanism of -pdn4 with one matrix per network, and its authors state its unforgeability as an expectation. \[[DFGN26](https://eprint.iacr.org/2026/380)\] obtain proofs for public derivation by changing the signature scheme.

What HD-ML-DSA adds to these works is the key hierarchy, the deterministic shift bound to the MPK, the MPK format and its checks, matrix contexts, pools, the narrowed variant -pdn4 on a shared matrix, the Signer rules of 5.7 and 9.4, and test vectors.

Evidence for this draft: the vectors of section 13 were produced by the reference implementation that accompanies this draft, and every signature in them verifies with an unmodified verifier; tree version 1 reproduces the hardened leaves of Draft 0.3 (13.2); 15 rejection cases are checked (13.7). A second implementation written from this text alone, without access to the first, reproduced every value of section 13 and the rejection cases in 106 checks; both use the same arithmetic library. Such evidence shows that the text is implementable and the arithmetic consistent; it says nothing about unforgeability.

### 12.2 Security claims

| Claim | Adversary | Bound (Annex A) | Model |
| --- | --- | --- | --- |
| A.1 Unforgeability | holds the MPKs of N bases of one context, asks for signatures under any child index and message | N\*Adv\_MLWE(base) + N\*Adv\_STMSIS(kr, l+1, zeta) + statistical terms of the signature simulation | ROM |
| A.2 Unlinkability | holds no MPK; sees child public keys and signatures | Q\_C\*Adv\_MLWE(shift distribution) + statistical terms | ROM |

Under A.1, a holder of the MPK is in the position of the adversary of plain ML-DSA against every child, with zeta larger by tau\*||r|| (12.6). The factors N and Q\_C are real losses of the reductions; 12.6 states the estimates with them. Under A.2, children of one base cannot be told from keys of other bases of the same profile and context. A.2 does not hold against an MPK holder, and it does not hide the profile (12.7).

### 12.3 Forgery and related keys

ML-DSA hashes the full public key into mu, so a signature for one child does not verify for another child or for the base. This holds only while the Signer computes mu itself: with an external-mu entry point, a holder of the MPK turned one signature of a child into a valid signature of another key on a chosen message in 446 of 450 attempts (Draft 0.3, 12.3). Hence the requirement of 9.1.

### 12.4 What the MPK reveals and leaks of child secrets

The MPK links all children of its base, exposes the low bits of t, and gives its holder every shift. Together with one child signing secret it yields the base secret: s1 = s1' - r1, s2 = s2' - r2. This is inherent in public derivation and is the same in [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki).

Without the MPK, a leaked child secret s’\_a and the full vector t’\_b of a sibling give t’\_b - t’\_a = A\*x1 + x2 with x = r\_b - r\_a, a Module-LWE instance in which s’\_a reveals part of r\_a.

| Adversary holds | -pd4 | -pdn4 | -pd, -pdn (draft 0.2) |
| --- | --- | --- | --- |
| one child secret and the MPK | every child of the base | every child of the base | every child of the base |
| one child secret and t0' of a sibling | Module-LWE no easier than the base (12.6) | Module-LWE, 159 / 240 bits (12.6) | that sibling, by linear algebra |
| several child secrets of one base | the base, from about 79 (mldsa65) or 43 (mldsa87) of them (12.5) | the base, from about 23 of them (12.5) | the base |

On disclosure of any child signing secret the operator MUST treat the signing authority of the whole base as compromised and retire the base from new key issuance. Replacement MUST use a fresh hardened node. For a pool, only children of the same member are affected.

### 12.5 Several leaked children

Each leaked child gives s + r\_a coefficient by coefficient with r\_a unknown to an adversary without the MPK. A coefficient of s is fixed once the leaked values span the full width of the shift, which in one leak happens with probability p = 1/3 for -pdn4, 1/9 for mldsa65-pd4 and 1/5 for mldsa87-pd4. All N = 256\*(l + kr) coefficients are fixed with probability about 3/4 after ln(4N) / ln(1/(1-p)) leaks: about 23 for -pdn4, 79 for mldsa65-pd4 and 43 for mldsa87-pd4. With the base secret known, every child falls. The rule of 12.4 retires a base at its first leak, far below these numbers.

### 12.6 Key recovery estimates

Classical core-SVP estimates of the primal attack (block size b, and log2(sqrt(3/2))\*b bits, rounded), computed with \[[SECEST](https://github.com/pq-crystals/security-estimates)\] by the script estimate04.py. Dual and hybrid attacks are not modelled. Model outputs do not establish the security level of a wallet.

| Instance | mldsa65 | mldsa87 |
| --- | --- | --- |
| Base: plain ML-DSA, -pd4 | 624 (183 bits) | 864 (253 bits) |
| Base: -pdn4 | 599 (175 bits) | 796 (233 bits) |
| Leaked sibling, t0' known: -pd4, r\_a conditioned on the leak | 645 (189 bits) | 891 (261 bits) |
| Leaked sibling, t0' known: -pd4, r\_a fully known (lower bound) | 624 (183 bits) | 864 (253 bits) |
| Leaked sibling, t0' known: -pdn4 | 543 (159 bits) | 820 (240 bits) |
| Unlinkability, A.2: -pd4 (shift from S\_eta) | 624 (183 bits) | 864 (253 bits) |
| Unlinkability, A.2: -pdn4 (ternary shift) | 519 (152 bits) | 796 (233 bits) |

For -pd4 the leaked-sibling instance is at least as hard as the base even if the adversary learns r\_a completely, because the remaining secret r\_b has the distribution of an ML-DSA secret. The ternary rows carry a caveat: \[[ZKBC26](https://eprint.iacr.org/2026/1628)\] report a few bits less than this model for narrow secrets.

The combinatorial attack of \[[Ess26](https://eprint.iacr.org/2026/2997)\] on keys of the Dilithium distribution costs 2^(0.2857n) for secret dimension n, as stated by its author; for n = 256\*l this exceeds 2^360 here and does not change any row. The quantum algorithm for module lattices assessed in \[[CIRG26](https://cirg.org/statements/1/)\] does not apply to the [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) parameter sets; the assessment advises the highest level an application allows.

**Loss in the number of keys.** The rows above are estimates for one instance. A.2 loses a factor Q\_C (children of one base seen by the adversary) and A.1 a factor N (bases of one context held by the adversary). Treating an estimate of b bits as an advantage of 2^-b, the margins become:

| Bound | mldsa65 | mldsa87 |
| --- | --- | --- |
| A.2, -pd4: one instance; Q\_C = 2^20; Q\_C = 2^31 | 183; 163; 152 | 253; 233; 222 |
| A.2, -pdn4: one instance; Q\_C = 2^20; Q\_C = 2^31 | 152; 132; 121 | 233; 213; 202 |
| A.1, -pd4 (base term): N = 1; 2^20; 2^32 | 183; 163; 151 | 253; 233; 221 |
| A.1, -pdn4 (base term): N = 1; 2^20; 2^32 | 175; 155; 143 | 233; 213; 201 |

Only -pdn4 on mldsa65 falls below 128 bits, and only for unlinkability with more than 2^24 children of one base: hence the limit of 3.3. A tight hybrid argument for A.2 is not known (A.4). These rows are arithmetic on the model above, not new estimates.

The SelfTargetMSIS term of A.1 uses the bound below. The shifts are known exactly to the reduction, so the last term is tau·||r||: tau·eta = beta for -pd4 and tau for -pdn4. \[[DFL+26](https://eprint.iacr.org/2026/3219)\] bound an adversarially chosen rerandomizer and add sqrt(tau)·B\_s with B\_s = eta·sqrt(256·(kr+l)) instead. Estimates by zeta04.py:

```text
zeta = max{ gamma1 - beta,  2^(d-1)*tau + 2*gamma2 + 1 } + tau*||r||
```

| zeta | mldsa65 | mldsa87 |
| --- | --- | --- |
| plain ML-DSA | 724,481 | 769,537 |
| -pdn4 | 724,530 | 769,597 |
| -pd4 | 724,677 | 769,657 |
| bound of \[[DFL+26](https://eprint.iacr.org/2026/3219)\] | 725,966 | 770,497 |
| SelfTargetMSIS block size, all rows | 638 (186.6 bits) | 909 (265.9 bits) |

### 12.7 Linkability and recognisability

All bases of one context share the matrix, so child public keys carry no common rho. Without the MPK, children of one base are indistinguishable from keys of other bases of the same profile and context (A.2). Keys of different contexts, of different profiles, or of earlier drafts are distinguishable from each other.

Mode T4 signatures never use the top beta values of the range of z. A plain ML-DSA signature has a coefficient there with probability about 0.38 (mldsa65) or 0.34 (mldsa87), so an observer recognises a -pd4 key after about 10 signatures. The mark reveals the profile and links the key only to the set of -pd4 keys. The hint weight of signatures depends on t0' and can distinguish keys after a few thousand signatures per key \[[B26](https://arxiv.org/abs/2610.10992)\]; it does not link children of one base.

A mode that kept the bound beta and abandoned iterations with ||c\*s’|| > beta would hide the mark, but its abort event depends on the secret, and for -pd4 it occurs with probability about 2^-34 per iteration under a Gaussian approximation, too often to keep A.1 and A.2. It is not specified.

### 12.8 The low part t0' and the signature budget

t0' is public information in the security model of ML-DSA, and every signature gives a noisy linear measurement of it (Draft 0.3, 12.6). In the draft 0.2 profiles its secrecy is the only barrier against sibling-key recovery after a child-key leak. The exact method of \[[AOCG24](https://eprint.iacr.org/2024/1373)\] recovers t0 from 200,000 to 500,000 signatures; soft-decision solvers for the related ILWE problem need up to 62 times fewer signatures than least squares \[[EKK+26](https://eprint.iacr.org/2026/2091)\]. No figure for t0 under such solvers is published. The draft 0.2 limit is therefore lowered from 2^12 to 2^10 as a precaution. For the draft 0.4 profiles security after a leak does not depend on t0', and the limit of 2^16 is a precaution.

### 12.9 Implementation

The additions s + r are repeated for every child with shifts known to an MPK holder. They are targets for power and fault analysis that a plain ML-DSA signer does not have. The implementation MUST be constant-time and SHOULD add shifts on masked shares. A single flipped bit in shared sampling logic recovers ML-DSA keys \[[DLL+26](https://eprint.iacr.org/2026/3328)\], and faults in the rejection tests are a known attack \[[Men26](https://eprint.iacr.org/2026/2567)\]: hence the checks of 9.4. -pdn4 works only with signers that import the expanded private key format.

**Leakage adds up over children.** A child response is z = y + c·s1' = y + c·s1 + c·r1. A holder of the MPK knows c and r1 and computes z - c·r1 = y + c·s1, the response the base itself would give. Attacks that recover s1 from partial leakage of y over many signatures \[[PSMS26](https://eprint.iacr.org/2026/1712)\], \[[DKM+25](https://eprint.iacr.org/2025/820)\] therefore combine the signatures of all children of a base into one attack on the base. Without the MPK the shifts are unknown, but the rule cannot rely on that, because the MPK is meant to be shared with Clients. Hence the per-base count of 9.5. The fresh rnd of 9.4 keeps the mask y different across repeated messages, and masking the additions (above) removes the extra target the shifts add.

With a secret, uniformly generated 256-bit seed, ideal generic quantum search has a work scale of about 2^128 for the seed; a lower-entropy source reduces this estimate.

## 13. Test vectors

Seed S = bytes 00 01 02 ... 3f (64 bytes), seed tree version 2, account m/44'/60'/0', matrix context “HD-ML-DSA default” unless stated. The branch node of L’ is m/44'/60'/0'/L’, and a child key is written L’/i. Values are SHA-256 digests of the complete encoded objects, except nodes, matrix seeds and ccP, which are given in full.

Signature “msg”: message “HD-ML-DSA v0.4”, empty context, rnd = 32 zero bytes. Signature “ctx”: message “context vector”, context “HD-ML-DSA”, rnd = bytes 00 01 ... 1f. Iterations count executions of the loop body of Algorithm 7. The companion file hd-ml-dsa-0.4-vectors.json holds every value of 13.1 to 13.7, which are unchanged from Draft 0.4; hd-ml-dsa-0.5-vectors.json holds 13.8 to 13.10. Rows marked context “test” use the same node as the default rows and differ only in the matrix context.

### 13.1 Tree and matrix

| Value | Hex |
| --- | --- |
| master node N\_m | 34e0830a0b1dd12036aa09e5c77f68ee073be6ac5164ef8121e8f36e7f723e97c4a2a94036a755e836a4aa1052c58642d5eb1bae547b50a105fae9704662dc95 |
| node m/44'/60'/0'/0' | cbcb50ea9287ba162a41f098eeb2486d4747730a17d7a3693eafb3ecd4b619e0d3d2498aff30f336bcd11cf0a894afd32dd78dcbf1c7f2c9f76ea00569fbd80d |
| rhoA, mldsa65 | 7e3bb44051999b0733e7e37745f45f17ad1a934ac24f86e41c02525a854b509d |
| rhoA, mldsa65, context “test” | 0adf28552c36bf08ecacd7f80e4efd0d1cd304dbc26e013fe916993fe38b3b67 |
| rhoA, mldsa87 | 35a361d911974201a03db841842291fef04737e09e09a5302451174ee80dd930 |
| rhoA, mldsa87, context “test” | 64c9b75dec79d2e60a1b9289ddc9c454d5188b4ae3709e94c6e3dfeb204db2a9 |

### 13.2 Hardened leaves

Path m/44'/60'/0'/0'/0'.

| Identifier | Tree | SHA-256 of pk | SHA-256 of sk |
| --- | --- | --- | --- |
| mldsa44 | v2 | 111858941996a6f071cee3a0ad57cd1dbe250f7e9d70cad404079737a7adddd6 | eb9b02c172627203f7217d5e7574045928efe310bd9c9a9ddafaa55f222cc53d |
| mldsa65 | v2 | 5557d06298989f063d3ec58e5803e24b82bbac4068d2001d26fde60357c6cda6 | 48289efc8af96660b43129e212615bf58b0800b51799ebd7a91a87004251fbe2 |
| mldsa87 | v2 | abd90b1d871e8eeb0e6ffbb5393c2beb148a29a33e8090d911fc72c59c7cb995 | dd994a26f6eda0371ac6bcd199c63f26c556dded28d6618a96ed391b05a486d2 |
| slhdsa-sha2-128s | v2 | 793297837ffee15e1b8b5f52a6cdbeabc51726a4279d55ead70dd79a0f8ec7cd |  |
| mldsa65 | v1 | 5b317c757308f0d7224c36f17d5c2d6a1cf61df8c03bd91c663a22fa7de52f3c (Draft 0.3, 13.5) |  |
| slhdsa-sha2-128s | v1 | 060249ab33e71ab5d5dd4399226ea198466b27c5f9aed6e7d432848f98eaf244 (Draft 0.3, 13.5) |  |

### 13.3 Profile -pd4

| Object | mldsa65-pd4 | mldsa87-pd4 |
| --- | --- | --- |
| MPK of branch 0' | 719eb18be8ce545b05b1ea80cabcadd82bbba90523eb9a488e1754ab187c5682 (4501 bytes) | 28c2aa3a19b0f05ba7e16edf2e33475bc75a826197bc84b1ea39447a8dd97dfa (5973 bytes) |
| MPK of branch 1' | e9bc948721e0b4e2210fb0a89b536e2ad6eaf8ce3e758ebb65ec9ae065b16a2e | 9d231afe8164b567754510b62f3740ae5a2b773bb47930d9bdf38d4b98081658 |
| pk 0'/0 | e7c36fef0a7657251f2e423049959e234e104fa728c7d74b0c12a5ebde92c31a | 17850edd6ef1745c068bd5486f81e6881fa45f55316687d263b14811d3584163 |
| pk 0'/1 | f855b75f95121d2269eb81f2dd2d12909dc78e5523aa9e58e1295d08c2014ba0 | 711f71983db0ffb41e91c7afdc7b5678e199c051643378ebc116eeccd7f40c32 |
| pk 0'/2147483647 | ed9681352e4091f15f3a02503da471f2721c6b55319b3f5ba6a00d89fb2de2bd | 5adcee0993de5f57bc01a0c9086a1941426c2c155af976e568bbc3fc6d81deb7 |
| pk 1'/0 | 6bd702dd33f869654e3d907937b220b335a8bb4991084bb46af67108ebad3433 | 3a16a129bc2dcc1df46bbfbe17a7e6cee225338cc1d8c2a87e14d70400694d1a |
| pk 0'/0, context “test” | f3b88b64c3e8238cbd348b211334c18fc9ab310e5fbf42aa456932a4731d58cd | cc455ca9be516ba2c49ce077f886c03275dbfb6683712018c55c1f455370bf9a |
| signature “msg”, 0'/0 | 40b9516dc0ccb674e69fd75af40b597d66bb5192e7a2efdc20d8c47e2176076a (19 iterations) | 2381cd2e07dbbf71c643adb162f0f1b2133b46d0c7da5074f647ba37188cfd05 (5 iterations) |
| signature “ctx”, 0'/0 | 3dc32acd9d2fd9ab7899672c86492b0cde2ea675e19f1ad88504498d9b353c42 (21 iterations) | bcbbb8dfcd309091190e6e3a78fb3bb0e52bad7a11488ce2f1d1419bb8bc1b01 (7 iterations) |

### 13.4 Profile -pdn4

| Object | mldsa65-pdn4 | mldsa87-pdn4 |
| --- | --- | --- |
| MPK of branch 0' | ab945b7b499962e8bc479da1a9bb189b002d942a8c41f1c2d14a61c98cc5516b (4501 bytes) | a3ec09d56ff67d4deb5756da320dc7e88f48846db95cd023fddd245450e530d3 (5973 bytes) |
| MPK of branch 1' | df8eab1c26dbb595064c0a98ff5984b79df2bf56ccf41da5c364b57d14c2c856 | 355c4775997cae664a4ab56bb89adfc7fc152c84761d21cd54fe37359e5d76a2 |
| pk 0'/0 | 891a032eae3ebed82dc31140bf33139738abbba3643b70e333a03484c9da9ce1 | cb7192fee23528bdac5fe00d0a11b058f4b246c39c87a2fa5ac9773c23a2b2a8 |
| pk 0'/1 | 51076c94aae2dbfc74c308b4c8396f79f87f19aaf016f5f3b7f16d53cd559ab4 | cf8eea36649c5eccededef07931b09dac6050233550e15dfd7ed1d0b13059c2a |
| pk 0'/2147483647 | b2815a0599ceda396aa45543911183d035690b0243d845169dd3f06a8586509e | fe7d7060fadc57fddbc29be5a5969461a84b8bb98fed425673dae16c939a07cd |
| pk 1'/0 | 77c89c71f10d75772d3b7878b05f689e2e6200468da59bd0f84eba5fb276baf4 | 68ffca9e0bd32e81d3c50f1c6f7517fff80489177f4ebf4913e886ecbf8d7f0b |
| pk 0'/0, context “test” | 3b5df0387b1fa480333751fb23eb73ab40f0f944f2734eff9ab4933f9593ac0f | a1d9fddb89a535e44664188662d73427ea990997a8d63b111cedc1fa97384f05 |
| sk 0'/0 (skEncode) | 029c2cff025004f55fb42abe71f36e8cc11c78132242125f56298c50bfea4e0c | 8d8dc57e523f9cf2e1c8e51a58534de90ea2f725ba8374bc6ed79b243a1d1450 |
| signature “msg”, 0'/0 | 1ec25d9172bc22d70c8cc966e984de2915b14bd52e276350827e3151d568c519 (1 iteration) | 1552016a349021deb38e3d002948a50e78ccf93db86777c04cd966b6a5eb9042 (7 iterations) |
| signature “ctx”, 0'/0 | e2caa92befde2258433be9783a96caf85c1174747ed04930fed5ae781e12c0f3 (3 iterations) | ddeb3b79f2b2f3dff6e452ac9f07812006912b30c44b540819fbc25a88bd2dce (2 iterations) |

The -pdn4 signatures “msg” equal those of an unmodified ML-DSA signer given sk 0'/0 in deterministic mode.

### 13.5 Mode T4: test of both bounds

Child 0'/0 of -pd4, empty context, rnd = 32 zero bytes. The message is the first of “HD-ML-DSA pd4 0”, “HD-ML-DSA pd4 1”, ... for which the four choices of bounds give four different signatures. Only “T4” is correct; the other columns are what a signer outputs if it uses beta in both tests, beta4 only in the z test, or beta4 only in the low-bits test, in the order of the columns. All four verify.

| Set | Message | Iterations | T4 (correct) | beta in both tests | beta4 in the z test only | beta4 in the low-bits test only |
| --- | --- | --- | --- | --- | --- | --- |
| mldsa65 | HD-ML-DSA pd4 9 | 29 | a8e2e4ae6bfc80b35febd182d649d49193d468206aa9f2a88f05b8524fdda4cf | 5517b217673b15ff81e93b9da23c8a9c5ca7185e4a34fc67fdd835c1731e4711 | 115ffd8c11be37cf4e287a3f4a5787d70962523397c7161305ecb4685b5ee114 | 0b8236eabb2eeb06a40d6aed558fc126aae7b71a56fdabe9920146d631a834d1 |
| mldsa87 | HD-ML-DSA pd4 20 | 22 | 2bdf79919a2e99b84b13ee9f0a269bcb3ea116eff8d98403503c967077e9d693 | b529960bfecba313782ea7a7dd208339099057eb0d15f76d7bdd3d9efbd1055a | 174d7a102a5bc2b9edaf8721f6acd2154b9d9658edd134365937e69ca184c530 | 04ad95964cb837143218d0895da0220e2ec498b38c8079ed06fcefbe0ba13f3c |

### 13.6 Pool version 3

Branch 0'. map(i) is the member index; the pk is the child key of index i.

| Pool | ccP | PoolMPK | map(0); pk | map(77); pk |
| --- | --- | --- | --- | --- |
| mldsa65-pd4, J = 4 | 1780f964e59185016ac1f0f3d3955bd0130179fc9a63ddef108680504549c6ff | 75685dbc8f3aeffbfbfe73d7ef8af41b596e94582e0c8b5a3c98861fb18d43d7 (18052 bytes) | 1; 2ee6c9ee69d109e4ed76d960c2eb4f324af6d0ce9c8d16de07a16bbc90650849 | 2; e5164393e8ccf4d2b987aa269f7a162b084f421bd69f7a379aecbf2142584d23 |
| mldsa65-pd4, J = 2 | 85ecf301ec9fe80bdc0302b874b720bc8f91c9b69268c363f3c0f1e7a031a7a6 | 8165367a9fa2ef7bbdad64a8eb5669b4d404da583baf7eec06ea0be1ecb6cee3 (9050 bytes) | 0; 781f2272e565a103dcad59b1e39db061522463c50299c76b201c6d7da06f9673 | 1; f7016d3f0b6e1abba8fdde413e43369aaf2c3396f452e7e0e8200eea7e69bb44 |
| mldsa65-pdn4, J = 4 | 8bda0706008f854c53842545df0c8a62303e1259c875dd05a367e06a5aff7b31 | e3297526e1acc4fc6c649a11816dcccc86fce03cd7e296a0558d27323f9ed33f (18052 bytes) | 0; a463827a9055baa8c5ebfa218a8c29aa3183c486b73938e28927a4c804bd8add | 0; 5a2bd063ff0e9129de41cea05fccc7c4b78b3d1bd185e46a5d13d9ce61a00540 |
| mldsa87-pd4, J = 4 | ed2aeb114630cc66bfa9839e281ccaaa29960cff2dcd474f4071f137a707b5d4 | 44781d2c080ae64983c5f4b6455f8ffff4d40410170e40458007da38716317e5 (23940 bytes) | 0; bda96f6088362a42177546fba1d0bad095dafdf873deedbd7b3633ebbbcdfbf2 | 1; 7fd3bf26588a24479664e932a50173336847b3855f761e9a90b03a35eaf76d2f |
| mldsa87-pdn4, J = 4 | 070883b974a323838a439b21ff578b5e5635d65a4f43e44165c17c6818634ab4 | 943e3e135d9c28ab57544a14cde92616cac1fa683debd85af78d89ebb9593b2f (23940 bytes) | 1; c273ebc56410eaa9bcd8ace4dabbe1afa82e4a5cb4105bdae85dffbbdc2f4da4 | 0; 7a894ee93bd2237a000694c5a136a15b0a684db662889acb88a00e96f657193d |

### 13.7 Rejection cases

An implementation MUST reject each of the following: a tree version 2 index below 2^31; a seed of 31 bytes; a public index 2^31; an MPK one byte short; an MPK with one checksum bit flipped; an MPK checked against another identifier; a non-zero padding byte in the identifier; depth 1; an MPK checked against another matrix context; a 23-bit field equal to q; an empty matrix context; a matrix context of 256 bytes; public derivation for mldsa44; a signing context of 256 bytes; export of a -pd4 child secret key in the encoding of \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\].

### 13.8 Wallet layer

Account fingerprint (E.1) of the seed: 6b1a6ef0. Branch 0', default context, MPKs of 13.3 and 13.4.

| Identifier | MPK fingerprint | Descriptor (E.2) |
| --- | --- | --- |
| mldsa65-pd4 | 719eb18b | `hdmldsa(mldsa65-pd4,[6b1a6ef0/44h/60h/0h/0h]mpk=719eb18be8ce545b05b1ea80cabcadd82bbba90523eb9a488e1754ab187c5682/*)#mgy0sxpt` |
| mldsa65-pdn4 | ab945b7b | `hdmldsa(mldsa65-pdn4,[6b1a6ef0/44h/60h/0h/0h]mpk=ab945b7b499962e8bc479da1a9bb189b002d942a8c41f1c2d14a61c98cc5516b/*)#0juy3knt` |
| mldsa87-pd4 | 28c2aa3a | `hdmldsa(mldsa87-pd4,[6b1a6ef0/44h/60h/0h/0h]mpk=28c2aa3a19b0f05ba7e16edf2e33475bc75a826197bc84b1ea39447a8dd97dfa/*)#w5jknf60` |
| mldsa87-pdn4 | a3ec09d5 | `hdmldsa(mldsa87-pdn4,[6b1a6ef0/44h/60h/0h/0h]mpk=a3ec09d56ff67d4deb5756da320dc7e88f48846db95cd023fddd245450e530d3/*)#5emvz3ys` |

Descriptor of mldsa65-pd4 branch 0' in context “test”: `hdmldsa(mldsa65-pd4,ctx=74657374,[6b1a6ef0/44h/60h/0h/0h]mpk=6aa7604ecd7264a5e4f206e3a709b66419272bca0fa4884c8ba192f0d601ec6a/*)#9avf336l`. With index 0 instead of \*, the mldsa65-pd4 descriptor is `hdmldsa(mldsa65-pd4,[6b1a6ef0/44h/60h/0h/0h]mpk=719eb18be8ce545b05b1ea80cabcadd82bbba90523eb9a488e1754ab187c5682/0)#legs7upg`.

PSBT record (E.3) for child 0'/0 of mldsa65-pd4: key `fc0768646d6c64736100e7c36fef0a7657251f2e423049959e234e104fa728c7d74b0c12a5ebde92c31a`, value `6b1a6ef02c0000803c000080000000800000008000000000719eb18be8ce545b05b1ea80cabcadd82bbba90523eb9a488e1754ab187c5682`. Global MPK record key: `fc0768646d6c64736101719eb18be8ce545b05b1ea80cabcadd82bbba90523eb9a488e1754ab187c5682`.

### 13.9 Stealth profiles

Stealth base on branch 0' (F.2), default context. The sender encapsulates with m = 32 zero bytes as the randomness of ML-KEM.Encaps\_internal \[[FIPS203](https://csrc.nist.gov/pubs/fips/203/final)\] and pays two outputs, j = 0 and j = 1. Signature “v0.5”: message “HD-ML-DSA v0.5”, empty context, rnd = 32 zero bytes, under the key of j = 0. The -pdn4s signature equals that of an unmodified ML-DSA signer given sk, j = 0, in deterministic mode.

| Object | mldsa65-pd4s | mldsa65-pdn4s | mldsa87-pd4s | mldsa87-pdn4s |
| --- | --- | --- | --- | --- |
| address (SHA-256, length) | 94d17af3ebd70d02e6cefb34daa89f5bc6ce8b3799af48fecf010db75add7693 (5652 bytes) | 0bb5185ccf9bec4afeb7ea713de21472692d29579e7e3bf8919f2e7d19c07e1e (5652 bytes) | 61491983b4420db1fc5e62316202c20ce644add5c440f3281864b05cfd8489c0 (7508 bytes) | 8c47166581c9eefaa6f9b768820ff324a04467cb4acfd6a39b9bc3af6d109adf (7508 bytes) |
| ek | a880f2c7b8af6806382093253783a17b4a8398a44b64b62a3691bd413964ffaa | b5bd9d5fdc785ee69ea16fa75c9a1c98057a635a9ceeb53c5d45d941230b2c8c | 100c82a65b2b309af8fde3b96c0f87d8a491c37e20cbf546dd4b25f24cdde3eb | dbb62c80c764b98c4be2a5faaeb247a2b974060a944fffa346f386b7f04ef0cc |
| ciphertext, m = 32 zero bytes | 347f49200dfd7089f69291bc4d2bb5fc03fd197e814f3dd2595704962374a361 | 6e662fdd2940d015c7396b112b9a6139e24eebf3b206c96d4b06861c5a1d702d | 71c69c9e0c186bfd40d75558cf52cd1794b4393d58832bb4c4861a2d73044deb | d251c6d6e4b03d9808ae5bbf550fc38f8a564a17210d5fedc6920fbe30317e7b |
| view tag | a4 | 72 | c7 | 3c |
| pk, j = 0 | c5b599a314857e85fe9f2766a1cf839a999034d3c4fd45ecdce2ac8c52679f21 | 845c9ae81b02d458f7d42ccdbdee82a1d6ddca9ac3d0879de9c2e4af08bbd832 | 9703abc85a7f6a47b972ed82b9e610a0a963d554f25ff1a52ac193b1d6dd7bff | fef84672644239d2c6781c58555696562cee3c72b390662d071e8b94af36ec5b |
| pk, j = 1 | 2603d555c5b7b33a3b2a6308b4d6ff9ac26d234b1dbe8f376db336b226552bdd | 714fa1899e38a1ab022015b37115928f6d18f2fd97cd2f098a21825a88380ccf | 0fd5c5e55d2445f831b2cee65ca1a468d72aeb8790bd332db7523d4483e34eb3 | c09bc1a2b88b4ebfec222bb205798898db1c304d048281e1f2590a9fabf42854 |
| sk, j = 0 (skEncode) |  | 80710584ad622dc2791922c62f3cda84fa16329fb9b84de222f08401186eed00 |  | 243d8b568fda74a1986e81037786fd54494d2d0d54a30b8f8e888bf188b8f103 |
| signature “v0.5”, j = 0 | 4311d9e320edb261c08cbd2c0185544be8c4e0fc45007d08e1a79446fc397cba (27 iterations) | c13cb2e00371997b2f6e51b4f21f9212c6d0b7fcd7e2314ba72769d3137961a2 (3 iterations) | b77f4af18fca655e43735ce2bbd370f94d46c68915137b2044075d0992cd132f (2 iterations) | 651b41dd8019f7f1a83fcc691f62e2c4a8ad5778060f59e1aab1219b51edb5eb (8 iterations) |

### 13.10 Share-level derivation and rejection cases of Draft 0.5

Share-level derivation (D.2): the base secrets of branch 0' are split by Shamir sharing over Z\_q with fixed test randomness, every party adds the shifts of child 0'/0 to its share, and the listed parties reconstruct. The result equals the child secret of 13.3 and 13.4: for mldsa65-pdn4 2-of-3 (parties 1, 3) skEncode has SHA-256 029c2cff025004f55fb42abe71f36e8cc11c78132242125f56298c50bfea4e0c, for mldsa87-pdn4 3-of-5 (parties 2, 4, 5) 8d8dc57e523f9cf2e1c8e51a58534de90ea2f725ba8374bc6ed79b243a1d1450, the values of 13.4; for mldsa65-pd4 2-of-3 (parties 2, 3) s1' and s2' equal those of 13.3.

An implementation MUST also reject: a descriptor with a changed checksum character; a descriptor whose key origin has a non-hardened step; a descriptor index 2^31; a stealth address one byte short; a stealth address with one checksum bit flipped; a stealth address checked against another identifier; a stealth address checked against another matrix context; a stealth address whose ML-KEM key has a coefficient at or above 3329; a stealth output index 2^31; a stealth profile for mldsa44; a signature beyond the per-base limit of 9.5. A ciphertext with one bit flipped gives a key unrelated to the sender's (implicit rejection of \[[FIPS203](https://csrc.nist.gov/pubs/fips/203/final)\]).

## 14. References

**Normative**

- \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\] NIST, Module-Lattice-Based Digital Signature Standard, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), 2024. [csrc.nist.gov](https://csrc.nist.gov/pubs/fips/204/final)
- \[[FIPS205](https://csrc.nist.gov/pubs/fips/205/final)\] NIST, Stateless Hash-Based Digital Signature Standard, [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), 2024. [csrc.nist.gov](https://csrc.nist.gov/pubs/fips/205/final)
- \[[FIPS202](https://csrc.nist.gov/pubs/fips/202/final)\] NIST, SHA-3 Standard, [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final). [csrc.nist.gov](https://csrc.nist.gov/pubs/fips/202/final)
- \[[FIPS180](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)\] NIST, Secure Hash Standard, [FIPS 180](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)-4. [csrc.nist.gov](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
- \[[RFC2104](https://www.rfc-editor.org/rfc/rfc2104)\] HMAC: Keyed-Hashing for Message Authentication. [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc2104)
- \[[RFC2119](https://www.rfc-editor.org/rfc/rfc2119)\] Key words for use in RFCs to Indicate Requirement Levels. [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc2119)
- \[[BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)\] Mnemonic code for generating deterministic keys. [github.com/bitcoin/bips](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- \[[FIPS203](https://csrc.nist.gov/pubs/fips/203/final)\] NIST, Module-Lattice-Based Key-Encapsulation Mechanism Standard, [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), 2024. [csrc.nist.gov](https://csrc.nist.gov/pubs/fips/203/final)
- \[[BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)\] Partially Signed Bitcoin Transaction Format. [github.com/bitcoin/bips](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)
- \[[BIP380](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki)\] Output Script Descriptors General Operation. [github.com/bitcoin/bips](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki)
- \[Draft 0.4\] Previous draft of this specification: [HD-ML-DSA-draft-0.4.md](HD-ML-DSA-draft-0.4.md).
- \[Draft 0.3\] Earlier draft of this specification (not published in this repository).

**Informative**

- \[[DFL+26](https://eprint.iacr.org/2026/3219)\] S. Dragone, S. Faller, A. Lehmann, V. Lyubashevsky, A. Merino-Gallardo, R. Polig, Don’t Prove ML-DSA, Rerandomize It: Device Binding for Post-Quantum Anonymous Credentials, ePrint 2026/3219. [eprint.iacr.org](https://eprint.iacr.org/2026/3219)
- \[[CFG+26](https://eprint.iacr.org/2026/453)\] Connell, Faller, Günther, Hesse, Lyubashevsky, Schmidt, ePrint 2026/453. [eprint.iacr.org](https://eprint.iacr.org/2026/453)
- \[[ZKBC26](https://eprint.iacr.org/2026/1628)\] D. Zakharov, M. Kudinov, V. Balatska, Y. Chopa, Lattice-based Signature Schemes for Bitcoin, 2026. [eprint.iacr.org](https://eprint.iacr.org/2026/1628)
- \[[DFGN26](https://eprint.iacr.org/2026/380)\] C. Deegan, J. Fitzwater, K. D. Gur, D. Nugent, Lattice HD Wallets, 2026. [eprint.iacr.org](https://eprint.iacr.org/2026/380)
- \[[SRL25](https://doi.org/10.62056/ak5wom2hd)\] M. Seck, A. Roux-Langlois, Towards Post-Quantum Bitcoin Blockchain using Dilithium Signature, 2025. [doi.org](https://doi.org/10.62056/ak5wom2hd)
- \[[SLIP10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)\] Universal private key derivation from master private key. [github.com/satoshilabs](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)
- \[[SLIP21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md)\] Hierarchical derivation of symmetric keys. [github.com/satoshilabs](https://github.com/satoshilabs/slips/blob/master/slip-0021.md)
- \[[SLIP27](https://github.com/satoshilabs/slips/blob/master/slip-0027.md)\] Hierarchical key generation without public derivation. [github.com/satoshilabs](https://github.com/satoshilabs/slips/blob/master/slip-0027.md)
- \[[SLIP28](https://github.com/satoshilabs/slips/pull/2136)\] [SLIP-0028](https://github.com/satoshilabs/slips/pull/2136), draft, pull request 2136. [github.com/satoshilabs](https://github.com/satoshilabs/slips/pull/2136)
- \[[SLIP374](https://github.com/satoshilabs/slips/pull/2117)\] [SLIP-0374](https://github.com/satoshilabs/slips/pull/2117), draft, pull request 2117. [github.com/satoshilabs](https://github.com/satoshilabs/slips/pull/2117)
- \[[ERC8499](https://eips.ethereum.org/EIPS/eip-8499)\] Hash-Based Key Derivation, draft. [eips.ethereum.org](https://eips.ethereum.org/EIPS/eip-8499)
- \[[NEP649](https://raw.githubusercontent.com/near/NEPs/master/neps/nep-0649.md)\] [NEP-649](https://raw.githubusercontent.com/near/NEPs/master/neps/nep-0649.md), draft. [github.com/near](https://raw.githubusercontent.com/near/NEPs/master/neps/nep-0649.md)
- \[[BBGS23](https://eprint.iacr.org/2023/861)\] M. Backendal, M. Bellare, F. Günther, M. Scarlata, When Messages are Keys: Is HMAC a dual-PRF?, CRYPTO 2023. [eprint.iacr.org](https://eprint.iacr.org/2023/861)
- \[[DILITHIUM](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf)\] CRYSTALS-Dilithium, Algorithm Specifications, version 3.1. [pq-crystals.org](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf)
- \[[SECEST](https://github.com/pq-crystals/security-estimates)\] Security estimation scripts for Kyber and Dilithium. [github.com/pq-crystals](https://github.com/pq-crystals/security-estimates)
- \[[Ess26](https://eprint.iacr.org/2026/2997)\] A. [Esser](https://eprint.iacr.org/2026/2997), ePrint 2026/2997. [eprint.iacr.org](https://eprint.iacr.org/2026/2997)
- \[[EKK+26](https://eprint.iacr.org/2026/2091)\] ElGhamrawy et al., ePrint 2026/2091. [eprint.iacr.org](https://eprint.iacr.org/2026/2091)
- \[[AOCG24](https://eprint.iacr.org/2024/1373)\] P. Azevedo Oliveira, A. Calle Viera, B. Cogliati, L. Goubin, Uncompressing Dilithium’s Public Key. [eprint.iacr.org](https://eprint.iacr.org/2024/1373)
- \[[B26](https://arxiv.org/abs/2610.10992)\] D. Blain, The Hint Weight of ML-DSA Signatures Is Key-Dependent, 2026. [arxiv.org](https://arxiv.org/abs/2610.10992)
- \[[KS26](https://eprint.iacr.org/2026/1731)\] Kosuge, Suzuki, ePrint 2026/1731. [eprint.iacr.org](https://eprint.iacr.org/2026/1731)
- \[[Gar26](https://eprint.iacr.org/2026/3113)\] Garg, ePrint 2026/3113. [eprint.iacr.org](https://eprint.iacr.org/2026/3113)
- \[[Men26](https://eprint.iacr.org/2026/2567)\] Meng, ePrint 2026/2567. [eprint.iacr.org](https://eprint.iacr.org/2026/2567)
- \[[DLL+26](https://eprint.iacr.org/2026/3328)\] Du et al., Rowhammer on Kyber and Dilithium, ePrint 2026/3328. [eprint.iacr.org](https://eprint.iacr.org/2026/3328)
- \[[BBD+23](https://eprint.iacr.org/2023/246)\] M. Barbosa et al., Fixing and Mechanizing the Security Proof of Fiat-Shamir with Aborts and Dilithium. [eprint.iacr.org](https://eprint.iacr.org/2023/246)
- \[[DFPS23](https://eprint.iacr.org/2023/245)\] J. Devevey, P. Fallahpour, A. Passelègue, D. Stehlé, A Detailed Analysis of Fiat-Shamir with Aborts. [eprint.iacr.org](https://eprint.iacr.org/2023/245)
- \[[JMW24](https://arxiv.org/abs/2312.16619)\] K. Jackson, C. Miller, D. Wang, Evaluating the Security of CRYSTALS-Dilithium in the QROM. [arxiv.org](https://arxiv.org/abs/2312.16619)
- \[[CIRG26](https://cirg.org/statements/1/)\] [CIRG](https://cirg.org/statements/1/), Initial Assessment of Anthropic’s Findings on Lattice Cryptography, 2026. [cirg.org](https://cirg.org/statements/1/)
- \[[NIST-FALCON](https://csrc.nist.gov/pubs/other/2026/05/16/black-box-validation-of-falcon-key-generation-unde/final)\] NIST, Black-box validation of Falcon key generation, 2026. [csrc.nist.gov](https://csrc.nist.gov/pubs/other/2026/05/16/black-box-validation-of-falcon-key-generation-unde/final)
- \[[SP800-208](https://csrc.nist.gov/pubs/sp/800/208/final)\] NIST, Recommendation for Stateful Hash-Based Signature Schemes. [csrc.nist.gov](https://csrc.nist.gov/pubs/sp/800/208/final)
- \[[PQDESC](https://mirror.b10c.me/bitcoin-bips/2409/)\] P. O'Neil, Post-quantum descriptors and PSBT fields for [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki), draft, bitcoin/bips pull request 2409, 2026. [mirror.b10c.me](https://mirror.b10c.me/bitcoin-bips/2409/)
- \[[IR8214C](https://csrc.nist.gov/pubs/ir/8214/c/final)\] NIST, First Call for Multi-Party Threshold Schemes, [NIST IR 8214C](https://csrc.nist.gov/pubs/ir/8214/c/final), 2026. [csrc.nist.gov](https://csrc.nist.gov/pubs/ir/8214/c/final)
- \[[BCPS26](https://eprint.iacr.org/2026/3044)\] A. Bienstock, L. de Castro, A. Polychroniadou, A. Shah et al., Quorus 2.0: Practical and Scalable Threshold Signature Scheme for NIST-Standardized ML-DSA, ePrint 2026/3044. [eprint.iacr.org](https://eprint.iacr.org/2026/3044)
- \[[KOP26](https://eprint.iacr.org/2026/3023)\] S. Kolby, C. Orlandi, S. Pawlak, Beskar: Efficient Threshold ML-DSA via Preprocessed Rejection Sampling, ePrint 2026/3023. [eprint.iacr.org](https://eprint.iacr.org/2026/3023)
- \[[LLW+26](https://eprint.iacr.org/2026/3084)\] F. Li, H. Liu, X. Wang, K. Yang, Y. Yu, W. Zhang, Triptych: Scalable Threshold ML-DSA with Low Online Communication, ePrint 2026/3084. [eprint.iacr.org](https://eprint.iacr.org/2026/3084)
- \[[CDEN+26](https://eprint.iacr.org/2026/013)\] S. Celi, R. del Pino, T. Espitau, G. Niot et al., Efficient Threshold ML-DSA, ePrint 2026/013. [eprint.iacr.org](https://eprint.iacr.org/2026/013)
- \[[DKLS25](https://eprint.iacr.org/2025/675)\] A. Dufka, S. Kravtšenko, P. Laud, N. Snetkov, Trilithium: Efficient and Universally Composable Distributed ML-DSA Signing, ePrint 2025/675. [eprint.iacr.org](https://eprint.iacr.org/2025/675)
- \[[RRU26](https://eprint.iacr.org/2026/814)\] M. Rambaud, S. Roth, A. Urban, Threshold Signatures as-a-Service: Achieving Threshold ML-DSA in One Online Round, ePrint 2026/814. [eprint.iacr.org](https://eprint.iacr.org/2026/814)
- \[[PPS26](https://eprint.iacr.org/2026/638)\] J. H. Park, A. Passelègue, D. Stehlé, THED: Threshold Dilithium from FHE, ePrint 2026/638. [eprint.iacr.org](https://eprint.iacr.org/2026/638)
- \[[Men26b](https://eprint.iacr.org/2026/2566)\] Y. Meng, Fault-Induced Nonce Repetition in Threshold Lattice Signatures: A Reveal-Structure Criterion, Cross-Scheme Analysis, and Detection Boundaries, ePrint 2026/2566. [eprint.iacr.org](https://eprint.iacr.org/2026/2566)
- \[[Nio26](https://eprint.iacr.org/2026/1386)\] G. Niot, Key-Recovery Attacks on TALUS: A Cryptanalytic Note, ePrint 2026/1386. [eprint.iacr.org](https://eprint.iacr.org/2026/1386)
- \[[PSMS26](https://eprint.iacr.org/2026/1712)\] N. Paskarbeit, C. Schubert, M. Margraf, J.-P. Seifert, Statistical Inference from Noisy Randomness Leakage for ML-DSA Attacks, ePrint 2026/1712. [eprint.iacr.org](https://eprint.iacr.org/2026/1712)
- \[[DKM+25](https://eprint.iacr.org/2025/820)\] S. Damm, N. Kraus, A. May, J. Nowakowski et al., Less Than a Bit to Rule Them All – Key Recovery from Randomness Leakage in ML-DSA, ePrint 2025/820. [eprint.iacr.org](https://eprint.iacr.org/2025/820)
- \[[MSP25](https://eprint.iacr.org/2025/112)\] M. Mikić, M. Srbakoski, S. Praška, Post-Quantum Stealth Address Protocols, ePrint 2025/112. [eprint.iacr.org](https://eprint.iacr.org/2025/112)
- \[[PTDH23](https://eprint.iacr.org/2023/1148)\] S. Pu, S. A. K. Thyagarajan, N. Döttling, L. Hanzlik, Post Quantum Fuzzy Stealth Signatures and Applications, ePrint 2023/1148. [eprint.iacr.org](https://eprint.iacr.org/2023/1148)
- \[[GHHM21](https://eprint.iacr.org/2020/1361)\] A. B. Grilo, K. Hövelmanns, A. Hülsing, C. Majenz, Tight adaptive reprogramming in the QROM, ePrint 2020/1361. [eprint.iacr.org](https://eprint.iacr.org/2020/1361)
- \[[DFMS19](https://eprint.iacr.org/2019/190)\] J. Don, S. Fehr, C. Majenz, C. Schaffner, Security of the Fiat-Shamir Transformation in the Quantum Random-Oracle Model, ePrint 2019/190. [eprint.iacr.org](https://eprint.iacr.org/2019/190)

## Annex A (informative). Security claims and proof sketches

The claims below adapt the proofs of \[[DFL+26](https://eprint.iacr.org/2026/3219)\] (Theorems 1 and 2 and their appendix) to the deterministic shifts, the hierarchy and the two profiles of this draft. The adaptation is the editor’s and has not been checked by an independent cryptographer. SHAKE256 is modelled as a random oracle in every use (base, step, matrix, mu and challenge), and HMAC-SHA512 keyed by the node secret as a PRF, so the node keys Key(N) of distinct branches are independent and uniform.

### A.1 Claim 1: unforgeability against an MPK holder

**Game.** The challenger creates N bases of one profile in one matrix context and gives the adversary all N MPKs. The adversary asks for signatures on (b, i, M, ctx) of its choice, adaptively. It wins if it outputs a valid signature under the child key (b\*, i\*) on (M\*, ctx\*) for a tuple (b\*, i\*, M\*, ctx\*) it never asked.

**Claim.** For -pd4 and -pdn4, with Q\_S signing queries and Q\_H hash queries,

```text
Adv <= N * Adv_MLWE(kr, l, chi_base) + N * Adv_STMSIS(kr, l+1, zeta) + Q_S * eps_sim + Q_H^2 / 2^512
```

where chi\_base is S\_eta for -pd4 and uniform on \[-(eta-1), eta-1\] for -pdn4, zeta is given in 12.6, and eps\_sim is the statistical distance of one simulated signature as in \[[BBD+23](https://eprint.iacr.org/2023/246)\] and \[[DFPS23](https://eprint.iacr.org/2023/245)\].

**Sketch.**

1. **Simulating signatures.** For every challenge, ||c·s1'|| and ||c·s2'|| stay within the bound the mode uses: beta4 in mode T4 (6.3) and beta for -pdn4 (7.3). An accepted response is therefore uniform on ||z|| < gamma1 - beta\_mode, independent of the secret, and a signature is simulated from the child public key by programming the challenge oracle, as for ML-DSA. The low part t0' needed for the hint is known to the simulator, because t’ = t + A·r1 + r2 is computable from the MPK. \[[DFL+26](https://eprint.iacr.org/2026/3219)\] use the same simulator with ||z|| < gamma1 - 2·beta.
2. **Replacing the keys.** By Module-LWE with secret distribution chi\_base, the vector t of each base is replaced by a uniform vector, one base at a time (N hybrids).
3. **Translating a forgery.** A valid signature (c, z, h) under the child key with shifts (r1, r2) satisfies, after substituting 2^d·t1' = t + A·r1 + r2 - t0',

```text
[ I | A | -t ] · ( e', z - c·r1, c ) = 2·gamma2·w1,    e' = c·t0' - c·r2 + (rounding term of the hint)
```

with ||z - c·r1|| <= gamma1 - beta + tau·||r|| and ||e’|| <= 2^(d-1)·tau + 2·gamma2 + 1 + tau·||r||. This is a SelfTargetMSIS solution for \[A | t\] with bound zeta. The reduction knows every shift exactly, so no child needs to be guessed. The hash of the child public key inside mu does not obstruct programming the challenge oracle.

Freshness is per (child key, message): mu\* differs from every queried mu unless H collides. Only the first case of the proof of \[[DFL+26](https://eprint.iacr.org/2026/3219)\] Theorem 2 is needed, in which the adversary does not reuse a signed (mu, w1).

### A.2 Claim 2: unlinkability against parties without the MPK

**Game.** The adversary sees child public keys and signatures on messages of its choice. In one world Q\_C children come from one base; in the other each comes from an independent base of the same profile and context. It must tell the worlds apart.

**Claim.**

```text
Adv <= Q_C * Adv_MLWE(kr, l, chi_r) + Q_S * eps_sim + Q_H / 2^256
```

where chi\_r is S\_eta for -pd4 and uniform on {-1, 0, 1} for -pdn4.

**Sketch.** Without the MPK, the inputs cc and t of the step hash are unknown, so each shift is an independent sample of chi\_r (random oracle). By Module-LWE with secret distribution chi\_r, A·r1 + r2 is replaced by a uniform u\_i, one child at a time; then t’\_i = t + u\_i is uniform and independent of the other children, as in the second world. Signatures are simulated from the public key as in A.1. For -pd4 this is \[[DFL+26](https://eprint.iacr.org/2026/3219)\] Theorem 1 with a hash-derived rerandomizer.

The claim does not cover keys of different profiles or contexts, which are distinguishable (12.7), nor an adversary that holds the MPK.

### A.3 Assumptions

- Module-LWE for chi\_base and chi\_r on the parameter sets of \[[FIPS204](https://csrc.nist.gov/pubs/fips/204/final)\] (12.6).
- SelfTargetMSIS(kr, l+1, zeta) with zeta of 12.6.
- SHAKE256 as a random oracle; HMAC-SHA512 as a PRF in its key.

### A.4 Open problems

- **Independent verification** of the adaptation above, including the exact form of eps\_sim for both modes.
- **Quantum random oracle model.** A route is sketched in A.5; it is not carried out.
- **Leak resilience.** No claim covers an adversary that learns child secrets. 12.4, 12.5 and F.5 give estimates only. The augmented public keys of \[[KS26](https://eprint.iacr.org/2026/1731)\] may give a route.
- **Tightness.** Claim 1 loses a factor N and Claim 2 a factor Q\_C; 12.6 states the concrete margins. A tight hybrid for Claim 2, for example by random self-reducibility of Module-LWE with a shared matrix, would remove the limit of 3.3.
- **Stealth and threshold.** The claims of F.5 and D.4 are arguments by analogy to A.1 and A.2 and are not proved.
- **Distributions.** -pdn4 child secrets are triangular, not uniform; Rényi-divergence accounting \[[Gar26](https://eprint.iacr.org/2026/3113)\] may tighten eps\_sim.
- **Strong unforgeability** and attacks outside the model of 12.6, in particular hybrid attacks on the ternary instances.
- **Partial knowledge of t0'** for the draft 0.2 profiles (12.8).

### A.5 Route to the quantum random oracle model (sketch, not carried out)

The proofs of A.1 and A.2 use the random oracle in three ways. Each has a known counterpart in the QROM; combining them for HD-ML-DSA has not been done.

1. **Hash-derived shifts and bases.** In A.2 every shift is a fresh sample because the oracle input (cc, t, i) is unknown to the adversary. In the QROM the same step follows from replacing the oracle on inputs with the secret prefix by an independent random function, which a quantum adversary distinguishes only by finding the secret prefix (search over at least 256 bits).
2. **Signature simulation.** A.1 programs the challenge oracle at (mu, w1). Adaptive reprogramming in the QROM costs an additive term of order Q\_S·sqrt(Q\_H·2^-k) for min-entropy k of the reprogrammed input \[[GHHM21](https://eprint.iacr.org/2020/1361)\]; the fresh rnd of 9.4 and the mask y supply that min-entropy, as in the hedged Fiat-Shamir case treated there.
3. **Forgery to SelfTargetMSIS.** SelfTargetMSIS is defined by a hash, so the extraction step is in the QROM by definition; the remaining loss is that of \[[JMW24](https://arxiv.org/abs/2312.16619)\] for plain ML-DSA, with zeta of 12.6. \[[DFMS19](https://eprint.iacr.org/2019/190)\] give the generic measure-and-reprogram tool behind such reductions.

The shift changes neither the challenge computation nor the verification equation, so step 3 is unchanged from plain ML-DSA. Steps 1 and 2 are where the work for HD-ML-DSA lies. Until it is done the claims hold in the ROM only (12.1).

## Annex B (informative). Changes

### B.1 Changes from Draft 0.4

No key, encoding or test vector of Draft 0.4 changed. Every addition is new text, new identifiers or new values.

| Change | Reason |
| --- | --- |
| Per-base signature count and limit L\_B (9.5); leakage paragraph in 12.9; pointer in 5.8 | leakage from all children of a base combines on the base for an MPK holder \[[PSMS26](https://eprint.iacr.org/2026/1712)\], \[[DKM+25](https://eprint.iacr.org/2025/820)\] |
| Concrete loss table in 12.6; -pdn4 on mldsa65 limited to 2^24 children per base (3.3) | the reductions lose Q\_C and N; the per-instance estimates hid this |
| Annex D: share-level derivation for threshold custody, fault model D.5 | threshold ML-DSA matured in 2026 \[[BCPS26](https://eprint.iacr.org/2026/3044)\], \[[KOP26](https://eprint.iacr.org/2026/3023)\], \[[IR8214C](https://csrc.nist.gov/pubs/ir/8214/c/final)\]; nonce replay by faults breaks schemes that reveal per-party responses \[[Men26b](https://eprint.iacr.org/2026/2566)\] |
| Annex E: account and MPK fingerprints, descriptor, PSBT records | watch-only wallets need an exchange format; \[[PQDESC](https://mirror.b10c.me/bitcoin-bips/2409/)\] assumes ML-DSA has no public derivation and covers hardened keys only |
| Annex F: stealth profiles -pd4s and -pdn4s | one published address instead of a shared MPK; a leaked child alone no longer gives the base (F.5) |
| A.4 updated, A.5 added | route to the QROM |
| Conformance (section 2), identifiers (3.3), path layout (3.1), vectors 13.8 to 13.10, references | follow from the above |

### B.2 Changes from Draft 0.3

Name and labels: the specification is renamed HD-ML-DSA (Hierarchical Deterministic ML-DSA Keys with Non-Hardened Derivation). Every domain separation label of tree version 2 now starts with “HDMLDSA/”, the tree key is “HD-ML-DSA tree v2”, the default matrix context is “HD-ML-DSA default” and the pool magic is “HDMLPOL3”. All test vectors of section 13 changed with them. Tree version 1 accounts keep the labels of Draft 0.3.

| Change | Reason |
| --- | --- |
| Profiles -pd4 and -pdn4 on a matrix shared per matrix context (3.4) | children of different bases become indistinguishable without the MPK (A.2); per-base rho linked them in Draft 0.3 |
| -pd4 shifts by ExpandS and signs with beta4 = 2·beta (mode T4) | unlinkability rests on plain Module-LWE, the leaked-sibling problem is no easier than the base, and the construction matches rML-DSA \[[DFL+26](https://eprint.iacr.org/2026/3219)\] |
| Annex A gives two claims with proof sketches | the core construction now has published proofs that carry over |
| Seed tree version 2 on the construction of \[[SLIP21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md)\]; tree version 1 kept for existing accounts | the hardened step of \[[SLIP10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)\] needs the dual-PRF assumption \[[BBGS23](https://eprint.iacr.org/2023/861)\]; [SLIP-27](https://github.com/satoshilabs/slips/blob/master/slip-0027.md) uses the same construction |
| Checks before every signature: secret bounds and the child key against the public step; sign-then-verify for every public derivation profile; redundant rejection tests SHOULD | fault attacks on rejection tests and on sampling \[[Men26](https://eprint.iacr.org/2026/2567)\], \[[DLL+26](https://eprint.iacr.org/2026/3328)\] |
| Draft 0.2 signature budget lowered from 2^12 to 2^10 | soft-decision solvers need far fewer signatures for the related ILWE problem \[[EKK+26](https://eprint.iacr.org/2026/2091)\] |
| Pool version 3 over the shared matrix | pool members must share the context matrix; J and the identifier stay bound |
| MPK check adds the matrix context; account record (3.2) | a Client must not accept an MPK of another context |
| Draft 0.3 profiles kept by reference; -pd2 MUST NOT be used for new accounts | superseded by -pd4 |
| Sections 11 and 12 cite [SLIP-27](https://github.com/satoshilabs/slips/blob/master/slip-0027.md), [SLIP-28](https://github.com/satoshilabs/slips/pull/2136), [SLIP-374](https://github.com/satoshilabs/slips/pull/2117), [NEP-649](https://raw.githubusercontent.com/near/NEPs/master/neps/nep-0649.md), [Esser](https://eprint.iacr.org/2026/2997), [CIRG](https://cirg.org/statements/1/) | the field moved since Draft 0.3 |

The formulas, encodings and test vectors of drafts 0.2 and 0.3 are unchanged. Draft 0.4 profiles derive different keys from the same seed.

## Annex C (informative). Design rationale

**Shift from S\_eta in -pd4.** A ternary shift (Draft 0.3, -pd3) costs less in signing but leaves unlinkability on a ternary Module-LWE instance and the leaked-sibling problem at 159 bits for mldsa65. A shift with the distribution of the base secret makes both at least as hard as plain ML-DSA (12.6), at about 4.6 times the signing work (9.3).

**Shared matrix.** One matrix per base links all children through rho. A shared matrix removes the link; \[[DFL+26](https://eprint.iacr.org/2026/3219)\] argue that precomputation on a common matrix costs about as much as breaking one key, and allow a matrix per context. Contexts let a deployment bound how many keys share one matrix.

**Deterministic shift.** A watch-only Client must compute the same shift as the Signer, so the shift is a hash of the MPK and the index rather than fresh randomness. Claim 1 covers this case, because the reduction knows every shift.

**-pdn4 kept.** Some signing modules cannot change their loop. -pdn4 lets them sign unchanged at the cost of 8 bits (mldsa65) or 20 bits (mldsa87) of base margin and ternary unlinkability (12.6).

**No guard mode.** A mode that kept beta and abandoned iterations with large c·s’ would hide the T4 mark, but its abort event depends on the secret and is too frequent (12.7).

**Tree version 2.** Keying HMAC with the node secret avoids the dual-PRF assumption and matches [SLIP-27](https://github.com/satoshilabs/slips/blob/master/slip-0027.md). The leaf formula is unchanged, so a Signer needs one leaf function for both trees.

**Pools kept.** With a shared matrix, pools no longer serve unlinkability but still confine a child-secret leak to about 1/J of a branch.

**No mldsa44 profile.** Its base margin after narrowing, or under a leak, is below the level the set claims.

**Per-base budget (Draft 0.5).** The shifts hide the base from parties without the MPK, not from MPK holders. Counting signatures only per child would let leakage from many children add up unnoticed on one base (12.9).

**Threshold custody by shares, not by a new protocol (Draft 0.5).** The shift is public and linear, so derivation needs no interaction and no new key generation. Any threshold ML-DSA scheme that signs with a shared standard key can sign for a -pdn4 child; HD-ML-DSA does not need its own threshold protocol.

**The descriptor names the MPK by its digest (Draft 0.5).** An MPK is 4,501 or 5,973 bytes. A digest binds it as strongly, keeps the descriptor readable, and is the same full SHA-256 that the trusted record of 5.3 already holds.

**Account fingerprint from the master node (Draft 0.5).** Review of \[[PQDESC](https://mirror.b10c.me/bitcoin-bips/2409/)\] questioned a fingerprint taken directly from the seed. A domain-separated hash of the tree master node serves the same purpose and is bound to the tree version.

**Stealth as separate bases (Draft 0.5).** A base whose MPK is shared loses the property of F.5 that a leaked child alone does not give the base. Separate labels (“pd4s”, “pdn4s”) keep a Signer from using one base in both ways, and every stealth base has its own ML-KEM key.

## Annex D (informative). Threshold custody

### D.1 Scope

In threshold custody the secret of a base is held in shares by n parties, and any t of them sign together. Threshold ML-DSA schemes of 2026 include \[[CDEN+26](https://eprint.iacr.org/2026/013)\], \[[DKLS25](https://eprint.iacr.org/2025/675)\], \[[RRU26](https://eprint.iacr.org/2026/814)\], \[[PPS26](https://eprint.iacr.org/2026/638)\], \[[KOP26](https://eprint.iacr.org/2026/3023)\], \[[BCPS26](https://eprint.iacr.org/2026/3044)\] and \[[LLW+26](https://eprint.iacr.org/2026/3084)\]; NIST has called for such schemes \[[IR8214C](https://csrc.nist.gov/pubs/ir/8214/c/final)\]. This annex defines no threshold protocol. It states how the derivation of this draft composes with one.

### D.2 Share-level derivation

Let \[s1\]\_j and \[s2\]\_j be the shares of party j in a linear secret sharing over Z\_q of the base secret. For a child index i every party computes the shifts (r1, r2) from the MPK by the public step (5.5) and sets

```text
Shamir sharing:    [s1']_j = [s1]_j + r1,   [s2']_j = [s2]_j + r2     for every party j
additive sharing:  party 1 adds (r1, r2); the other parties keep their shares
```

For Shamir sharing every party adds the full shift, because the Lagrange coefficients of any qualified set sum to 1. The result is a sharing of the child secret (s1', s2') of 5.6. No interaction and no key generation is needed, and t' and pk come from the MPK as for a Client. K' is not used: the threshold protocol supplies its own masks. tr' = H(pk) is public. Vector 13.10 checks this for 2-of-3 and 3-of-5 sharings.

### D.3 Key generation

- **Distribution.** The base secret MUST have the distribution of its profile (6.1, 7.1). A dealer that derives the base from the seed by 5.2 and then shares it meets this, and the account stays recoverable from the seed. Distributed key generation usually yields a sum of contributions from the parties, which has another distribution and a larger norm. Such a base MUST NOT be used with these profiles unless the scheme proves that every coefficient stays within the base bound of the profile; it is in any case not recoverable from a seed.
- **Unrounded t.** The MPK needs t = A·s1 + s2 before rounding. A scheme that outputs only t1 MUST be extended to output t; t is a linear function of the shares and adds nothing an MPK holder does not already know.
- **cc.** 32 bytes chosen at key generation (by the dealer from 5.2, or jointly at random), stored in the MPK.

### D.4 Profiles, checks and budgets

- **-pdn4** child secrets lie within eta (7.3), the bound of a standard ML-DSA key. Any threshold ML-DSA signer for standard keys signs for a -pdn4 child unchanged. -pdn4 is RECOMMENDED for threshold custody.
- **-pd4** needs beta4 = 2·beta in both tests of mode T4 inside the protocol (9.3). A scheme MAY support it if its rejection tests take beta as a parameter and its security analysis covers secrets of norm 2·eta. None of the schemes listed in D.1 states this; until one does, -pd4 MUST NOT be used with a threshold signer.
- **Checks.** Each party MUST check that the child public key it signs for equals the public step from its own copy of the MPK. No single party can check the bound of the child secret (9.4, step 1). The combined signature MUST be verified under the rederived key before release.
- **Budgets.** The counts of 9.5 are kept for the group of parties, per child and per base, and MUST survive restarts of any party.
- **Claim.** Security against up to t-1 corrupted parties holding the MPK is expected to reduce to that of the threshold scheme for one ML-DSA key plus A.1, because every shift is public. This is not proved.

### D.5 Fault model

\[[Men26b](https://eprint.iacr.org/2026/2566)\] shows that a fault making one party replay a sample across sessions, for example through rollback of its random generator state, leaks that party's share whenever the scheme reveals per-party responses to a party the attacker can see. Each signature stays valid, so the hedged nonce, session binding and final verification do not detect it; that analysis finds schemes with a non-revealing structure immune. \[[Nio26](https://eprint.iacr.org/2026/1386)\] recovers keys of another scheme when one-time preprocessing is consumed twice. Under HD-ML-DSA a share of the base is a share of every child, so such a leak reaches the whole base. Hence:

- A deployment SHOULD use a scheme that does not reveal per-party responses to the coordinator or to other parties.
- A party MUST NOT reuse preprocessing material or masks across sessions, MUST record their consumption durably before it releases a response, and MUST protect its random generator state against rollback, for example after restoring a virtual machine snapshot.
- A suspected replay MUST be treated as a leak of that party's share and, because the shares cover the base, as a leak of the base under 12.4.

## Annex E (normative). Wallet layer

This annex defines the objects a watch-only Client exchanges. It applies to the identifiers -pd4 and -pdn4. Pool descriptors are not defined in this draft.

### E.1 Fingerprints

```text
AFP    = SHA-256("HDMLDSA/fp" || N_m)[0:4]       N_m = master node of tree version 2 (4.2), 64 bytes
MPK-FP = SHA-256(MPK)[0:4]
```

The account fingerprint AFP names the seed in key origins. MPK-FP is for display. Neither is a security check: identity is checked with the full SHA-256 of the MPK (5.3, E.2).

### E.2 Descriptor

```text
hdmldsa(ID[,ctx=HEX],[AFP/P'h/C'h/A'h/L'h]mpk=DIGEST/INDEX)#CHECKSUM
```

- ID is an identifier of 3.3 with public derivation of section 6 or 7.
- ctx is absent for the default context; otherwise HEX is the matrix context in lower-case hexadecimal, 1 to 255 bytes.
- AFP is 8 lower-case hexadecimal digits. The origin has exactly four steps, the account path and the branch, each a decimal number followed by h.
- DIGEST is the SHA-256 of the complete MPK, 64 lower-case hexadecimal digits.
- INDEX is a decimal public index below 2^31, or \* for the whole range.
- CHECKSUM is computed over everything before # by the checksum algorithm of \[[BIP380](https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki)\].

The MPK travels as a separate object (a file, or the record of E.3). The Client MUST check that SHA-256(MPK) equals DIGEST and then run every check of 5.3 with the identifier and context of the descriptor. A descriptor obtained over an authenticated channel, or matched against a trusted record, binds the digest, identifier, path, branch and context, and so meets the authentication requirement of 5.3. Like the MPK checksum, the descriptor checksum detects only accidental errors. A Client MUST reject a descriptor with a bad checksum, an unknown argument, upper-case hexadecimal, a non-hardened origin step or an index at or above 2^31.

### E.3 PSBT records

Records use the proprietary type 0xFC of \[[BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)\] with identifier “hdmldsa” (compact size 7, then the 7 bytes):

| Map | Subtype | Key data | Value |
| --- | --- | --- | --- |
| global | 0x01 | SHA-256 of the MPK | the MPK |
| input or output | 0x00 | SHA-256 of the child public key | AFP, the four origin steps as 32-bit little-endian values with the hardened offset, the index i as a 32-bit little-endian value, SHA-256 of the MPK (56 bytes) |

The Signer uses the path and index of a record only to find the key. It MUST derive everything itself (5.7), MUST check the derived child public key against the key data, and MUST NOT take the MPK from the record. A Client MAY take the MPK from the global record after the checks of E.2. These records do not use the field types 0x21 to 0x23 of \[[PQDESC](https://mirror.b10c.me/bitcoin-bips/2409/)\]; a network profile MAY later assign standard field types.

### E.4 Relation to PQDESC

\[[PQDESC](https://mirror.b10c.me/bitcoin-bips/2409/)\] defines descriptors and PSBT fields for hardened ML-DSA and SLH-DSA keys under [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) and states that ML-DSA has no public child derivation. hdmldsa() is the counterpart for public derivation, and both kinds can coexist in one wallet. How a child public key enters an output script is decided by the network profile.

## Annex F (normative). Stealth profiles -pd4s and -pdn4s

### F.1 Idea

The receiver publishes one stealth address: the unrounded t of a base and an ML-KEM encapsulation key \[[FIPS203](https://csrc.nist.gov/pubs/fips/203/final)\]. For each payment a sender encapsulates to that key, derives the shift from the shared secret, computes a one-time child public key and publishes the ciphertext with the payment. The receiver decapsulates and derives the child secret. No MPK leaves the receiver, and a sender learns nothing that links other payments. The construction follows the KEM-based stealth addresses of \[[MSP25](https://eprint.iacr.org/2025/112)\] and \[[PTDH23](https://eprint.iacr.org/2023/1148)\], with the child key of this draft.

### F.2 Base and scan key

Let N be a branch node of tree version 2, prof = “pd4s” or “pdn4s”, and the underlying profile “pd4” or “pdn4” respectively. kset is “mlkem768” for mldsa65 and “mlkem1024” for mldsa87.

```text
X        = SHAKE256("HDMLDSA/" || prof || "/base" || pset || 0x00 || Key(N), 96)
rho_s    = X[0:64],   K = X[64:96]
(s1, s2) = from rho_s as in 6.1 (pd4s) or 7.1 (pdn4s), with the labels of those sections
rho      = rhoA(pset, ctxA),   t = A*s1 + s2   (kept unrounded)
dz       = SHAKE256("HDMLDSA/" || prof || "/kem" || kset || 0x00 || Key(N), 64)
(ek, dk) = ML-KEM.KeyGen_internal(dz[0:32], dz[32:64])
```

The base never signs. A stealth base and a public derivation base on the same node are unrelated, because the labels differ.

### F.3 Stealth address

```text
body = id || rho || PackT(t) || ek
SMA  = body || SHA-256(body)[0:4]
```

id is pset || “-pd4s” or pset || “-pdn4s”, padded with zero bytes to 16 bytes. The address is 52 + 736·kr + len(ek) bytes: 5,652 for mldsa65 and 7,508 for mldsa87. A sender MUST check the exact length, the checksum, the identifier and its padding, that rho equals rhoA(pset, ctxA) for the expected context, that every 23-bit field is below q, and the encapsulation key check of \[[FIPS203](https://csrc.nist.gov/pubs/fips/203/final)\] (every coefficient below 3329). A substituted address redirects funds, so the sender MUST obtain the address over an authenticated channel or match its full SHA-256 against a trusted record.

### F.4 Sending and receiving

The sender runs (ss, ct) = ML-KEM.Encaps(ek) with fresh randomness, once per payment. For each output j of the payment, 0 <= j < 2^31:

```text
X_j      = SHAKE256("HDMLDSA/" || prof || "/stealth" || ss || SHAKE256(rho || PackT(t), 64) || ser32(j), 64)
(r1, r2) = from X_j as in 6.2 (pd4s) or 7.2 (pdn4s)
t'       = t + A*r1 + r2,   (t1', t0') = Power2Round(t'),   pk_j = pkEncode(rho, t1')
tag      = SHAKE256("HDMLDSA/stealth/tag" || ss, 1)
```

The sender publishes ct and tag with the payment, in a way the network profile defines, and MUST NOT reuse an encapsulation for a second payment. The receiver decapsulates each candidate ct with dk, skips it when the tag differs, which filters out about 255 of 256 foreign payments, and otherwise compares pk\_j with the outputs.

The child secret is that of 5.6 with s1' = s1 + r1, s2' = s2 + r2 and K' = SHAKE256("HDMLDSA/" || prof || "/K" || K || tr', 32). The signing mode is T4 (9.3) for -pd4s and standard for -pdn4s. 9.4 applies, with step 2 replaced by rederiving pk\_j from the Signer's own address and ss. 9.5 applies with the stealth base as the base. The Signer MUST compute ss itself from dk and ct and MUST NOT accept a shift or a shared secret from outside.

dk links every payment to the receiver: a device that holds dk and the address can scan without the signing secret. dk together with any child secret gives the base (F.5), so dk MUST be protected as confidential data, like an MPK.

### F.5 Security (informative)

- **Unforgeability.** A sender knows the shift of its own payment, as an MPK holder knows every shift, and the address publishes t. The argument of A.1 carries over: the shifts are oracle outputs that the reduction programs, and keys derived from ciphertexts chosen by the adversary are still keys with known shifts. Not proved separately.
- **Unlinkability.** Towards anyone without dk, including other senders, t'\_j = t + A·r1 + r2 with an unknown short shift is the Module-LWE instance of A.2; knowing t does not help, because A.2 replaces A·r1 + r2 by a uniform vector. Q\_C is the number of payments to the address the adversary sees (12.6). That ciphertexts do not reveal the encapsulation key they were made for needs key privacy of ML-KEM, which this draft does not analyse.
- **One leaked child.** With s1'\_j, s2'\_j and the public t, the value A·r1\_j + r2\_j = A·s1'\_j + s2'\_j - t is known and r\_j is short: recovering r\_j, and with it the base, is the search version of the instance of A.2, at least 183 (mldsa65) or 253 (mldsa87) bits for -pd4s and 152 or 233 bits for -pdn4s in the model of 12.6. In the public profiles one child secret and the MPK give the base at once (12.4). Anyone who holds dk, or the ss of that payment such as its sender, still recovers the base from the leaked child, so the rule of 12.4 applies unchanged.
- **Public t.** The address reveals the low part t0 of the base, which the security model of ML-DSA treats as public; the base never signs.
- **Several leaks.** The counts of 12.5 apply.

### F.6 Encoding

This draft defines the binary address only. A network profile MAY define a text form. No descriptor is defined for stealth profiles: the Client role is taken by the sender, which needs only the address.
