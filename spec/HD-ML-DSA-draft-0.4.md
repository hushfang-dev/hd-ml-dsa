# Hierarchical Deterministic ML-DSA Keys with Non-Hardened Derivation — Draft 0.4

Research draft · 18 December 2026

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
- [14. References](#14-references)
- [Annex A (informative). Security claims and proof sketches](#annex-a-informative-security-claims-and-proof-sketches)
  - [A.1 Claim 1: unforgeability against an MPK holder](#a1-claim-1-unforgeability-against-an-mpk-holder)
  - [A.2 Claim 2: unlinkability against parties without the MPK](#a2-claim-2-unlinkability-against-parties-without-the-mpk)
  - [A.3 Assumptions](#a3-assumptions)
  - [A.4 Open problems](#a4-open-problems)
- [Annex B (informative). Changes from Draft 0.3](#annex-b-informative-changes-from-draft-03)
- [Annex C (informative). Design rationale](#annex-c-informative-design-rationale)

## 1. Status and scope

**Status.** Research draft 0.4, normative English text. It supersedes Draft 0.3 for new accounts and leaves it valid for existing ones. The public derivation profiles of this draft have a security argument adapted from published proofs (Annex A); that argument has not been checked by an independent cryptographer. Use with real funds MUST await that check and external review.

HD-ML-DSA defines how one seed deterministically produces signature keys for post-quantum algorithms, in two modes:

- **Hardened derivation** (section 4). The Signer computes every key from secret material. Leaf keys are defined for ML-DSA \[FIPS204\] and SLH-DSA \[FIPS205\].
- **Public derivation** (sections 5 to 8). A Client that holds only a base public key (MPK) computes child public keys; the Signer computes the matching child secret keys. Child public keys are ordinary ML-DSA public keys, and signatures pass the unmodified ML-DSA verifier.

Draft 0.4 makes five changes:

1. **Two new profiles, -pd4 and -pdn4, on a matrix shared per matrix context.** Children of different bases in one context are indistinguishable to parties without an MPK. The matrix scope and the -pd4 shift follow rML-DSA \[DFL+26\], which proves unforgeability and unlinkability for the same core construction.
2. **-pd4 shifts by a full ExpandS vector and signs in mode T4** (beta4 = 2\*beta). Its base and its leaked-sibling problem are at least as hard as plain ML-DSA in the model of 12.6.
3. **Seed tree version 2** in the construction of \[SLIP21\], replacing the hardened step of \[SLIP10\] for new accounts.
4. **Fault checks before every signature**, and a mandatory signature budget of 2^10 for the draft 0.2 profiles.
5. **Key pool version 3** over the shared matrix.

The profiles of drafts 0.2 and 0.3 keep their formulas, encodings and vectors, by reference to those drafts (section 8).

HD-ML-DSA adopts the roles of KRS-1 and a path layout derived from it. Network identifiers, addresses and transaction validation belong to the network profile. A key derivation identifier alone does not establish that a network can verify its signatures.

## 2. Conformance and roles

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in \[RFC2119\].

| Role | Holds | Does |
| --- | --- | --- |
| Signer | seed, derivation configuration, derived secrets | derives keys, signs, exports an MPK for public derivation |
| Client | MPK of one base and its matrix context | derives child public keys, never signs |
| Verifier | child public key | runs the unmodified verification of the algorithm |

A conformance claim MUST name the role, each supported identifier from 3.3, the seed tree versions supported (4.2) and, for public derivation, the supported matrix contexts. Support for pools (section 10) and for each identifier of an earlier draft (section 8) MUST be declared separately. A Signer or Client MUST reject a requested identifier, tree version, context or capability that it does not support. A Verifier needs only the verification algorithm for the declared key type.

A Signer MUST NOT create a new account under an identifier of an earlier draft unless its configuration names that identifier for interoperability with an existing deployment.

## 3. Notation and identifiers

a || b is byte concatenation. ser32(i) is the 4-byte big-endian encoding of i. byte(j) is j as one unsigned 8-bit value. x\[a:b\] is bytes a to b-1 of x. ASCII strings in quotes are byte strings without a terminator.

HMAC-SHA512(key, data) is defined in \[RFC2104\] with SHA-512 \[FIPS180\]. SHAKE256(data, n) returns n bytes \[FIPS202\]. SHA-256 is defined in \[FIPS180\].

pset is the parameter set name as an ASCII string: mldsa44, mldsa65 or mldsa87. Symbols q, d, l, eta, tau, beta, gamma1, gamma2, omega and the functions ExpandA, ExpandS, Power2Round, SampleInBall, pkEncode, skEncode and H are those of \[FIPS204\] for the chosen parameter set. The number of rows of the matrix is written kr (it is k in \[FIPS204\]).

A\*x means NTT^-1(A\_hat o NTT(x)) with A\_hat = ExpandA(rho). ||v|| is the infinity norm of \[FIPS204\].

A path component j’ denotes the hardened index j + 2^31 with 0 <= j < 2^31; apply the offset once, before ser32. A plain component i, 0 <= i < 2^31, is a public index and occurs only as the last level of a public derivation path.

### 3.1 Path layout

The levels m / P’ / C’ / A’ are always hardened. The node of m / P’ / C’ / A’ / L’ is the branch node.

| Use | Path | Seed tree | Public steps |
| --- | --- | --- | --- |
| Hardened leaf (4.4) | m / P’ / C’ / A’ / L’ / i’ | v2 (v1 for accounts of drafts <= 0.3) | none |
| Public derivation, draft 0.4 (sections 6, 7) | m / P’ / C’ / A’ / L’ / i | v2 | one, for i |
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
| mldsa65-pd3, mldsa87-pd3, mldsa65-pdn2, mldsa87-pdn2, mldsa65-pd2, mldsa87-pd2 | Draft 0.3, sections 6 and 7 there (8.1 here) | L’/i | as in Draft 0.3 | earlier draft |
| mldsa65-pd, mldsa87-pd, mldsa44-pd, mldsa65-pdn, mldsa87-pdn | Draft 0.2 (8.2 here) | L/i | as in Draft 0.2 | legacy |

In slhdsa-\<name>, \<name> is the parameter set name of \[FIPS205\] without the prefix SLH-DSA-, in lower case: slhdsa-sha2-128s, slhdsa-shake-256f and so on (12 identifiers). FN-DSA, LMS and XMSS are reserved (section 11). The Verifier is the unmodified verifier of the algorithm for every identifier.

For new accounts with public derivation, -pd4 is RECOMMENDED. -pdn4 is for Signers whose signing module cannot change its loop; it gives up 8 bits (mldsa65) or 20 bits (mldsa87) of base margin and has weaker unlinkability (12.6). mldsa87 is preferred where sizes allow \[CIRG26\]. No draft 0.4 public derivation profile is defined for mldsa44, and a request for one MUST be rejected.

### 3.4 Matrix context

A matrix context ctxA is a byte string of 1 to 255 bytes that names a set of accounts sharing one matrix: a network, a deployment or an application. The default context is “HD-ML-DSA default” (17 bytes). The matrix seed of a context is

```text
rhoA(pset, ctxA) = SHAKE256("HDMLDSA/matrix" || pset || 0x00 || byte(len(ctxA)) || ctxA, 32)
```

Every base of the draft 0.4 profiles in context ctxA uses rho = rhoA(pset, ctxA). A context of length 0 or above 255 MUST be rejected. Keys of different contexts are on different matrices and are linkable as such (12.7). A deployment SHOULD use one context for all accounts whose keys should be indistinguishable from each other.

The matrix context is unrelated to the signing context ctx of \[FIPS204\] (9.1).

## 4. Seed tree and hardened derivation

### 4.1 Seed

A Signer creating a new raw seed S MUST generate at least 32 bytes with a cryptographic random generator initialized for at least 256 bits of security. On import it MUST reject seeds shorter than 32 bytes. The input length cannot establish the entropy of an imported value.

For \[BIP39\], the Signer MUST generate new mnemonics from 256 bits of cryptographic randomness (24 words). On import it MUST validate the wordlist and the checksum, and MUST reject a mnemonic of fewer than 24 words unless its configuration explicitly permits reduced-entropy imports; a permitted import MUST be reported as below the 256-bit level. S is the 64-byte BIP-39 seed with the original passphrase, including the empty passphrase. The fixtures of section 13 use a public seed.

### 4.2 Seed tree version 2

A node N is 64 bytes. N\[0:32\] keys the derivation of its children; Key(N) = N\[32:64\] is the node key. Neither half is used directly as a signature key.

```text
master:  N_m = HMAC-SHA512(key = "HD-ML-DSA tree v2", data = S)
child:   CKD2(N, j) = HMAC-SHA512(key = N[0:32], data = 0x00 || ser32(j)),   2^31 <= j < 2^32
Key(N) = N[32:64]
```

This is the construction of \[SLIP21\] with ser32(j) as the label, the same construction that \[SLIP27\] uses for post-quantum keys. The node secret is always the HMAC key, so the tree rests on the PRF property of HMAC-SHA512 in its key. The hardened step of \[SLIP10\], used by tree version 1, puts the secret in the message and needs the dual-PRF assumption analysed in \[BBGS23\]. Every index of tree version 2 is hardened: an index below 2^31 or at or above 2^32 MUST be rejected. Public indices exist only in the public step of sections 6 and 7.

Tree version 2 is the only tree for new accounts. The string “HD-ML-DSA tree v2” is a public domain separation label, not a secret.

### 4.3 Seed tree version 1

Tree version 1 is the tree of Draft 0.3, sections 4.2 and 4.3: master key string “KRS-2 seed” and the hardened step of \[SLIP10\], with node (k, c) and node key k. A Signer MUST use it, and only it, for accounts whose record (3.2) names a draft 0.3 or 0.2 identifier, or a hardened leaf created under Draft 0.3 or earlier. It MUST NOT be used for new accounts. Accounts on tree version 1 keep every label of Draft 0.3 (prefix “KRS2/”), so their keys do not change; the labels of this draft (prefix “HDMLDSA/”) apply to tree version 2 only.

The two trees derive unrelated keys from the same seed. A recovery tool MUST know the tree version of each account.

### 4.4 Leaf key (hardened path)

For a path m/P’/C’/A’/L’/i’ and an algorithm with seed length n:

```text
xi = SHAKE256("HDMLDSA/leaf" || alg || 0x00 || Key(N), n)
```

where N is the node of the last level in the tree version of the account (for tree version 1, Key(N) = k) and alg is the identifier from 3.3.

- **ML-DSA:** n = 32, key pair = ML-DSA.KeyGen\_internal(xi) (\[FIPS204\], Algorithm 6).
- **SLH-DSA** with security parameter n\_s: n = 3\*n\_s, SK.seed || SK.prf || PK.seed = xi, key pair = slh\_keygen\_internal (\[FIPS205\], Algorithm 18).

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

PackT(t) encodes the 256\*kr coefficients of t, polynomials in the order t\[0\] .. t\[kr-1\], coefficients 0 to 255, each reduced to \[0, q-1\], packed polynomial by polynomial with SimpleBitPack of \[FIPS204\] and bit length 23 (each field little-endian, fields in coefficient order). Length: 736\*kr bytes.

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

The child secret key is (rho, K’, tr’, s1', s2', t0'), with t0' in the centred representation that Power2Round of \[FIPS204\] returns.

### 5.7 Rules for the Signer

The Signer MUST compute every shift itself from the seed, the account record and the path. It MUST NOT accept a shift, a derivation key, a matrix context or an MPK from outside. It MUST refuse to sign with a base key or with any key that did not pass through exactly the steps its profile defines. Before first use and before every signature it MUST run the checks of 9.4. These checks MUST NOT be removable by build or runtime options.

### 5.8 What an MPK is

An MPK links all keys of its base, and together with one child signing secret of that base it yields the base secret (12.4). Under a shared matrix it is also the only thing that links them: without it, children of one base cannot be told from keys of other bases in the same context (12.7). The MPK SHOULD be shared only with its intended Client and stored as confidential data. Delegating a branch means giving a Client the MPK of that branch and its matrix context.

## 6. Profile -pd4: standard base, full-width shift, mode T4

-pd4 is defined for mldsa65 and mldsa87. The base is an ordinary ML-DSA key kept unrounded, the shift is drawn from the same distribution as an ML-DSA secret, and the Signer absorbs the doubled width with beta4 = 2\*beta. This is the construction of rML-DSA \[DFL+26\] with a deterministic shift and a hierarchy.

### 6.1 Base

```text
(s1, s2) = ExpandS(rho_s)          ([FIPS204], Algorithm 33; rho_s from 5.2)
```

The MPK uses the identifier pset || “-pd4”. Every base is usable; there is no validity rule.

Here and in 6.2, ExpandS is Algorithm 33 of \[FIPS204\] unchanged: the eta of the parameter set, nonces 0 to l-1 for the first vector and l to l+kr-1 for the second.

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

-pdn4 is defined for mldsa65 and mldsa87. The base secret is one unit narrower than in ML-DSA and the shift is ternary, so every child secret key is a valid private key of \[FIPS204\] and an unmodified signing module that imports expanded private keys can sign. It is -pdn2 of Draft 0.3 on the shared matrix, with the inputs of 5.2 and 5.5; the mechanism is that of DilithiumRKS \[ZKBC26\].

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

Coefficients of s1' and s2' lie in \[-eta, eta\], and sk = skEncode(rho, K’, tr’, s1', s2', t0') is a valid private key of \[FIPS204\]. Its distribution is triangular, not uniform; the response z of an accepted signature does not depend on it. The signing module that receives sk is part of the Signer and MUST be under the same control; 5.7, 9.1 and 9.4 apply to the Signer as a whole.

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

Signing is pure ML-DSA: ML-DSA.Sign (\[FIPS204\], Algorithm 2), with the internal loop changed only as 9.3 states. The formatted message is M’ = 0x00 || byte(len(ctx)) || ctx || M. The signing context ctx is empty unless the network defines one. HashML-DSA is not used. Inside the loop the child secret key takes the place of the private key; the mask seed is computed from K’.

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

The test ||c\*t0'|| >= gamma2, the hint, the hint weight test and every other step are those of Algorithm 7, unchanged. By 6.3 both ||c\*s1'|| <= beta4 and ||c\*s2'|| <= beta4 hold for every challenge, which is what the two tests assume. A response that passes the tighter bound also satisfies the verifier’s bound ||z|| < gamma1 - beta, so signatures verify with the unmodified verifier. The same bound is used by rML-DSA \[DFL+26\].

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

A Signer SHOULD evaluate each rejection test of the loop redundantly, for example once directly and once in complemented form, and abandon the invocation if the two results differ. Faults in these tests are a documented attack on ML-DSA \[Men26\]; sign-then-verify does not detect a fault that weakens a test but still yields a valid signature.

### 9.5 Signature budget

Every signature reveals information about the low part t0' of the child key (12.8). The Signer MUST count released signatures per child key.

| Profiles | Limit per child key | Level |
| --- | --- | --- |
| -pd4, -pdn4, and the draft 0.3 profiles | 2^16 | SHOULD NOT exceed |
| -pd, -pdn (draft 0.2) | 2^10 | MUST NOT exceed |

A deployment enforcing a limit MUST account for concurrent requests and restarts across all signers for that key, and arrange a successor key before exhaustion. At the limit the Signer MUST refuse further signature releases under that key. Where the network permits it, each child key SHOULD be used for a single spend.

### 9.6 Verification

ML-DSA.Verify (\[FIPS204\], Algorithm 3) with pk, unchanged.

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

**SLH-DSA.** Section 4.4 defines hardened leaves for the twelve FIPS 205 parameter sets. The Signer can issue public keys to the Client in advance.

**FN-DSA.** The identifier is reserved; no leaf or public derivation is defined. FIPS 206 is not final, and NIST reports that Falcon key generation from a seed is not reproducible across implementations \[NIST-FALCON\].

**LMS and XMSS.** Both need persistent signing state, which a seed alone cannot restore. Implementations MUST reject these identifiers under this revision \[SP800-208\].

**Related hardened schemes (informative).** No published specification defines public derivation for ML-DSA. The following define hardened derivation only, and each derives keys different from section 4 for the same seed:

| Specification | What it defines | Relation to HD-ML-DSA |
| --- | --- | --- |
| \[SLIP27\] | hardened tree on the \[SLIP21\] construction and the inputs of ML-DSA and SLH-DSA key generation | same tree construction as tree version 2, different labels and leaf inputs |
| \[SLIP28\] (draft) | path layout for post-quantum keys over SLIP-27 | competing path layout |
| \[ERC8499\] (draft) | Ethereum hash-based keys; moved to SLIP-28 in December 2026 | different keys for the same mnemonic |
| \[SLIP374\] (draft) | ML-DSA and SLH-DSA in the SLIP-10 tree | hardened step of tree version 1 |
| \[NEP649\] (draft) | NEAR post-quantum keys | hardened only |

A recovery tool must know which specification and tree created an account.

## 12. Security considerations

### 12.1 Status and related work

The draft 0.4 profiles rest on two claims (12.2) whose arguments are adapted in Annex A from the proofs of rML-DSA \[DFL+26\]. The adaptation has not been checked by an independent cryptographer, and the claims are stated in the random oracle model only. Production use requires that check.

rML-DSA \[DFL+26\] makes ML-DSA key-rerandomizable for device binding of anonymous credentials, building on \[CFG+26\]. Its base key keeps the unrounded t, a rerandomizer (s1\*, s2\*) drawn from S\_eta shifts both secrets, only the derived key is rounded, the signer uses 2\*beta, the matrix is global or per context, and the verifier is unchanged. Its Theorem 1 bounds linkability by Q\_C times the Module-LWE advantage; its Theorem 2 bounds forgery by Module-LWE plus SelfTargetMSIS(k, l+1, zeta). -pd4 is this construction with the rerandomizer computed by hash from the MPK and the index.

DilithiumRKS (\[ZKBC26\], section 4.5.4) uses the mechanism of -pdn4 with one matrix per network, and its authors state its unforgeability as an expectation. \[DFGN26\] obtain proofs for public derivation by changing the signature scheme.

What HD-ML-DSA adds to these works is the key hierarchy, the deterministic shift bound to the MPK, the MPK format and its checks, matrix contexts, pools, the narrowed variant -pdn4 on a shared matrix, the Signer rules of 5.7 and 9.4, and test vectors.

Evidence for this draft: the vectors of section 13 were produced by the reference implementation that accompanies this draft, and every signature in them verifies with an unmodified verifier; tree version 1 reproduces the hardened leaves of Draft 0.3 (13.2); 15 rejection cases are checked (13.7). A second implementation written from this text alone, without access to the first, reproduced every value of section 13 and the rejection cases in 106 checks; both use the same arithmetic library. Such evidence shows that the text is implementable and the arithmetic consistent; it says nothing about unforgeability.

### 12.2 Security claims

| Claim | Adversary | Bound (Annex A) | Model |
| --- | --- | --- | --- |
| A.1 Unforgeability | holds the MPKs of N bases of one context, asks for signatures under any child index and message | N\*Adv\_MLWE(base) + N\*Adv\_STMSIS(kr, l+1, zeta) + statistical terms of the signature simulation | ROM |
| A.2 Unlinkability | holds no MPK; sees child public keys and signatures | Q\_C\*Adv\_MLWE(shift distribution) + statistical terms | ROM |

Under A.1, a holder of the MPK is in the position of the adversary of plain ML-DSA against every child, with zeta larger by tau\*||r|| (12.6). Under A.2, children of one base cannot be told from keys of other bases of the same profile and context. A.2 does not hold against an MPK holder, and it does not hide the profile (12.7).

### 12.3 Forgery and related keys

ML-DSA hashes the full public key into mu, so a signature for one child does not verify for another child or for the base. This holds only while the Signer computes mu itself: with an external-mu entry point, a holder of the MPK turned one signature of a child into a valid signature of another key on a chosen message in 446 of 450 attempts (Draft 0.3, 12.3). Hence the requirement of 9.1.

### 12.4 What the MPK reveals and leaks of child secrets

The MPK links all children of its base, exposes the low bits of t, and gives its holder every shift. Together with one child signing secret it yields the base secret: s1 = s1' - r1, s2 = s2' - r2. This is inherent in public derivation and is the same in BIP32.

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

Classical core-SVP estimates of the primal attack (block size b, and log2(sqrt(3/2))\*b bits, rounded), computed with \[SECEST\] by the script estimate04.py. Dual and hybrid attacks are not modelled. Model outputs do not establish the security level of a wallet.

| Instance | mldsa65 | mldsa87 |
| --- | --- | --- |
| Base: plain ML-DSA, -pd4 | 624 (183 bits) | 864 (253 bits) |
| Base: -pdn4 | 599 (175 bits) | 796 (233 bits) |
| Leaked sibling, t0' known: -pd4, r\_a conditioned on the leak | 645 (189 bits) | 891 (261 bits) |
| Leaked sibling, t0' known: -pd4, r\_a fully known (lower bound) | 624 (183 bits) | 864 (253 bits) |
| Leaked sibling, t0' known: -pdn4 | 543 (159 bits) | 820 (240 bits) |
| Unlinkability, A.2: -pd4 (shift from S\_eta) | 624 (183 bits) | 864 (253 bits) |
| Unlinkability, A.2: -pdn4 (ternary shift) | 519 (152 bits) | 796 (233 bits) |

For -pd4 the leaked-sibling instance is at least as hard as the base even if the adversary learns r\_a completely, because the remaining secret r\_b has the distribution of an ML-DSA secret. The ternary rows carry a caveat: \[ZKBC26\] report a few bits less than this model for narrow secrets.

The combinatorial attack of \[Ess26\] on keys of the Dilithium distribution costs 2^(0.2857n) for secret dimension n, as stated by its author; for n = 256\*l this exceeds 2^360 here and does not change any row. The quantum algorithm for module lattices assessed in \[CIRG26\] does not apply to the FIPS 204 parameter sets; the assessment advises the highest level an application allows.

The SelfTargetMSIS term of A.1 uses the bound below. The shifts are known exactly to the reduction, so the last term is tau·||r||: tau·eta = beta for -pd4 and tau for -pdn4. \[DFL+26\] bound an adversarially chosen rerandomizer and add sqrt(tau)·B\_s with B\_s = eta·sqrt(256·(kr+l)) instead. Estimates by zeta04.py:

```text
zeta = max{ gamma1 - beta,  2^(d-1)*tau + 2*gamma2 + 1 } + tau*||r||
```

| zeta | mldsa65 | mldsa87 |
| --- | --- | --- |
| plain ML-DSA | 724,481 | 769,537 |
| -pdn4 | 724,530 | 769,597 |
| -pd4 | 724,677 | 769,657 |
| bound of \[DFL+26\] | 725,966 | 770,497 |
| SelfTargetMSIS block size, all rows | 638 (186.6 bits) | 909 (265.9 bits) |

### 12.7 Linkability and recognisability

All bases of one context share the matrix, so child public keys carry no common rho. Without the MPK, children of one base are indistinguishable from keys of other bases of the same profile and context (A.2). Keys of different contexts, of different profiles, or of earlier drafts are distinguishable from each other.

Mode T4 signatures never use the top beta values of the range of z. A plain ML-DSA signature has a coefficient there with probability about 0.38 (mldsa65) or 0.34 (mldsa87), so an observer recognises a -pd4 key after about 10 signatures. The mark reveals the profile and links the key only to the set of -pd4 keys. The hint weight of signatures depends on t0' and can distinguish keys after a few thousand signatures per key \[B26\]; it does not link children of one base.

A mode that kept the bound beta and abandoned iterations with ||c\*s’|| > beta would hide the mark, but its abort event depends on the secret, and for -pd4 it occurs with probability about 2^-34 per iteration under a Gaussian approximation, too often to keep A.1 and A.2. It is not specified.

### 12.8 The low part t0' and the signature budget

t0' is public information in the security model of ML-DSA, and every signature gives a noisy linear measurement of it (Draft 0.3, 12.6). In the draft 0.2 profiles its secrecy is the only barrier against sibling-key recovery after a child-key leak. The exact method of \[AOCG24\] recovers t0 from 200,000 to 500,000 signatures; soft-decision solvers for the related ILWE problem need up to 62 times fewer signatures than least squares \[EKK+26\]. No figure for t0 under such solvers is published. The draft 0.2 limit is therefore lowered from 2^12 to 2^10 as a precaution. For the draft 0.4 profiles security after a leak does not depend on t0', and the limit of 2^16 is a precaution.

### 12.9 Implementation

The additions s + r are repeated for every child with shifts known to an MPK holder. They are targets for power and fault analysis that a plain ML-DSA signer does not have. The implementation MUST be constant-time and SHOULD add shifts on masked shares. A single flipped bit in shared sampling logic recovers ML-DSA keys \[DLL+26\], and faults in the rejection tests are a known attack \[Men26\]: hence the checks of 9.4. -pdn4 works only with signers that import the expanded private key format.

With a secret, uniformly generated 256-bit seed, ideal generic quantum search has a work scale of about 2^128 for the seed; a lower-entropy source reduces this estimate.

## 13. Test vectors

Seed S = bytes 00 01 02 ... 3f (64 bytes), seed tree version 2, account m/44'/60'/0', matrix context “HD-ML-DSA default” unless stated. The branch node of L’ is m/44'/60'/0'/L’, and a child key is written L’/i. Values are SHA-256 digests of the complete encoded objects, except nodes, matrix seeds and ccP, which are given in full.

Signature “msg”: message “HD-ML-DSA v0.4”, empty context, rnd = 32 zero bytes. Signature “ctx”: message “context vector”, context “HD-ML-DSA”, rnd = bytes 00 01 ... 1f. Iterations count executions of the loop body of Algorithm 7. The companion file hd-ml-dsa-0.4-vectors.json (tests/vectors/ in this repository) holds every value of this section. Rows marked context “test” use the same node as the default rows and differ only in the matrix context.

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

An implementation MUST reject each of the following: a tree version 2 index below 2^31; a seed of 31 bytes; a public index 2^31; an MPK one byte short; an MPK with one checksum bit flipped; an MPK checked against another identifier; a non-zero padding byte in the identifier; depth 1; an MPK checked against another matrix context; a 23-bit field equal to q; an empty matrix context; a matrix context of 256 bytes; public derivation for mldsa44; a signing context of 256 bytes; export of a -pd4 child secret key in the encoding of \[FIPS204\].

## 14. References

**Normative**

- \[FIPS204\] NIST, Module-Lattice-Based Digital Signature Standard, FIPS 204, 2024. [csrc.nist.gov](https://csrc.nist.gov/pubs/fips/204/final)
- \[FIPS205\] NIST, Stateless Hash-Based Digital Signature Standard, FIPS 205, 2024. [csrc.nist.gov](https://csrc.nist.gov/pubs/fips/205/final)
- \[FIPS202\] NIST, SHA-3 Standard, FIPS 202. [csrc.nist.gov](https://csrc.nist.gov/pubs/fips/202/final)
- \[FIPS180\] NIST, Secure Hash Standard, FIPS 180-4. [csrc.nist.gov](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
- \[RFC2104\] HMAC: Keyed-Hashing for Message Authentication. [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc2104)
- \[RFC2119\] Key words for use in RFCs to Indicate Requirement Levels. [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc2119)
- \[BIP39\] Mnemonic code for generating deterministic keys. [github.com/bitcoin/bips](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- \[Draft 0.3\] Previous draft of this specification (not published in this repository).

**Informative**

- \[DFL+26\] S. Dragone, S. Faller, A. Lehmann, V. Lyubashevsky, A. Merino-Gallardo, R. Polig, Don’t Prove ML-DSA, Rerandomize It: Device Binding for Post-Quantum Anonymous Credentials, ePrint 2026/3219. [eprint.iacr.org](https://eprint.iacr.org/2026/3219)
- \[CFG+26\] Connell, Faller, Günther, Hesse, Lyubashevsky, Schmidt, ePrint 2026/453. [eprint.iacr.org](https://eprint.iacr.org/2026/453)
- \[ZKBC26\] D. Zakharov, M. Kudinov, V. Balatska, Y. Chopa, Lattice-based Signature Schemes for Bitcoin, 2026. [eprint.iacr.org](https://eprint.iacr.org/2026/1628)
- \[DFGN26\] C. Deegan, J. Fitzwater, K. D. Gur, D. Nugent, Lattice HD Wallets, 2026. [eprint.iacr.org](https://eprint.iacr.org/2026/380)
- \[SRL25\] M. Seck, A. Roux-Langlois, Towards Post-Quantum Bitcoin Blockchain using Dilithium Signature, 2025. [doi.org](https://doi.org/10.62056/ak5wom2hd)
- \[SLIP10\] Universal private key derivation from master private key. [github.com/satoshilabs](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)
- \[SLIP21\] Hierarchical derivation of symmetric keys. [github.com/satoshilabs](https://github.com/satoshilabs/slips/blob/master/slip-0021.md)
- \[SLIP27\] Hierarchical key generation without public derivation. [github.com/satoshilabs](https://github.com/satoshilabs/slips/blob/master/slip-0027.md)
- \[SLIP28\] SLIP-0028, draft, pull request 2136. [github.com/satoshilabs](https://github.com/satoshilabs/slips/pull/2136)
- \[SLIP374\] SLIP-0374, draft, pull request 2117. [github.com/satoshilabs](https://github.com/satoshilabs/slips/pull/2117)
- \[ERC8499\] Hash-Based Key Derivation, draft. [eips.ethereum.org](https://eips.ethereum.org/EIPS/eip-8499)
- \[NEP649\] NEP-649, draft. [github.com/near](https://raw.githubusercontent.com/near/NEPs/master/neps/nep-0649.md)
- \[BBGS23\] M. Backendal, M. Bellare, F. Günther, M. Scarlata, When Messages are Keys: Is HMAC a dual-PRF?, CRYPTO 2023. [eprint.iacr.org](https://eprint.iacr.org/2023/861)
- \[DILITHIUM\] CRYSTALS-Dilithium, Algorithm Specifications, version 3.1. [pq-crystals.org](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf)
- \[SECEST\] Security estimation scripts for Kyber and Dilithium. [github.com/pq-crystals](https://github.com/pq-crystals/security-estimates)
- \[Ess26\] A. Esser, ePrint 2026/2997. [eprint.iacr.org](https://eprint.iacr.org/2026/2997)
- \[EKK+26\] ElGhamrawy et al., ePrint 2026/2091. [eprint.iacr.org](https://eprint.iacr.org/2026/2091)
- \[AOCG24\] P. Azevedo Oliveira, A. Calle Viera, B. Cogliati, L. Goubin, Uncompressing Dilithium’s Public Key. [eprint.iacr.org](https://eprint.iacr.org/2024/1373)
- \[B26\] D. Blain, The Hint Weight of ML-DSA Signatures Is Key-Dependent, 2026. [arxiv.org](https://arxiv.org/abs/2610.10992)
- \[KS26\] Kosuge, Suzuki, ePrint 2026/1731. [eprint.iacr.org](https://eprint.iacr.org/2026/1731)
- \[Gar26\] Garg, ePrint 2026/3113. [eprint.iacr.org](https://eprint.iacr.org/2026/3113)
- \[Men26\] Meng, ePrint 2026/2567. [eprint.iacr.org](https://eprint.iacr.org/2026/2567)
- \[DLL+26\] Du et al., Rowhammer on Kyber and Dilithium, ePrint 2026/3328. [eprint.iacr.org](https://eprint.iacr.org/2026/3328)
- \[BBD+23\] M. Barbosa et al., Fixing and Mechanizing the Security Proof of Fiat-Shamir with Aborts and Dilithium. [eprint.iacr.org](https://eprint.iacr.org/2023/246)
- \[DFPS23\] J. Devevey, P. Fallahpour, A. Passelègue, D. Stehlé, A Detailed Analysis of Fiat-Shamir with Aborts. [eprint.iacr.org](https://eprint.iacr.org/2023/245)
- \[JMW24\] K. Jackson, C. Miller, D. Wang, Evaluating the Security of CRYSTALS-Dilithium in the QROM. [arxiv.org](https://arxiv.org/abs/2312.16619)
- \[CIRG26\] CIRG, Initial Assessment of Anthropic’s Findings on Lattice Cryptography, 2026. [cirg.org](https://cirg.org/statements/1/)
- \[NIST-FALCON\] NIST, Black-box validation of Falcon key generation, 2026. [csrc.nist.gov](https://csrc.nist.gov/pubs/other/2026/05/16/black-box-validation-of-falcon-key-generation-unde/final)
- \[SP800-208\] NIST, Recommendation for Stateful Hash-Based Signature Schemes. [csrc.nist.gov](https://csrc.nist.gov/pubs/sp/800/208/final)

## Annex A (informative). Security claims and proof sketches

The claims below adapt the proofs of \[DFL+26\] (Theorems 1 and 2 and their appendix) to the deterministic shifts, the hierarchy and the two profiles of this draft. The adaptation is the editor’s and has not been checked by an independent cryptographer. SHAKE256 is modelled as a random oracle in every use (base, step, matrix, mu and challenge), and HMAC-SHA512 keyed by the node secret as a PRF, so the node keys Key(N) of distinct branches are independent and uniform.

### A.1 Claim 1: unforgeability against an MPK holder

**Game.** The challenger creates N bases of one profile in one matrix context and gives the adversary all N MPKs. The adversary asks for signatures on (b, i, M, ctx) of its choice, adaptively. It wins if it outputs a valid signature under the child key (b\*, i\*) on (M\*, ctx\*) for a tuple (b\*, i\*, M\*, ctx\*) it never asked.

**Claim.** For -pd4 and -pdn4, with Q\_S signing queries and Q\_H hash queries,

```text
Adv <= N * Adv_MLWE(kr, l, chi_base) + N * Adv_STMSIS(kr, l+1, zeta) + Q_S * eps_sim + Q_H^2 / 2^512
```

where chi\_base is S\_eta for -pd4 and uniform on \[-(eta-1), eta-1\] for -pdn4, zeta is given in 12.6, and eps\_sim is the statistical distance of one simulated signature as in \[BBD+23\] and \[DFPS23\].

**Sketch.**

1. **Simulating signatures.** For every challenge, ||c·s1'|| and ||c·s2'|| stay within the bound the mode uses: beta4 in mode T4 (6.3) and beta for -pdn4 (7.3). An accepted response is therefore uniform on ||z|| < gamma1 - beta\_mode, independent of the secret, and a signature is simulated from the child public key by programming the challenge oracle, as for ML-DSA. The low part t0' needed for the hint is known to the simulator, because t’ = t + A·r1 + r2 is computable from the MPK. \[DFL+26\] use the same simulator with ||z|| < gamma1 - 2·beta.
2. **Replacing the keys.** By Module-LWE with secret distribution chi\_base, the vector t of each base is replaced by a uniform vector, one base at a time (N hybrids).
3. **Translating a forgery.** A valid signature (c, z, h) under the child key with shifts (r1, r2) satisfies, after substituting 2^d·t1' = t + A·r1 + r2 - t0',

```text
[ I | A | -t ] · ( e', z - c·r1, c ) = 2·gamma2·w1,    e' = c·t0' - c·r2 + (rounding term of the hint)
```

with ||z - c·r1|| <= gamma1 - beta + tau·||r|| and ||e’|| <= 2^(d-1)·tau + 2·gamma2 + 1 + tau·||r||. This is a SelfTargetMSIS solution for \[A | t\] with bound zeta. The reduction knows every shift exactly, so no child needs to be guessed. The hash of the child public key inside mu does not obstruct programming the challenge oracle.

Freshness is per (child key, message): mu\* differs from every queried mu unless H collides. Only the first case of the proof of \[DFL+26\] Theorem 2 is needed, in which the adversary does not reuse a signed (mu, w1).

### A.2 Claim 2: unlinkability against parties without the MPK

**Game.** The adversary sees child public keys and signatures on messages of its choice. In one world Q\_C children come from one base; in the other each comes from an independent base of the same profile and context. It must tell the worlds apart.

**Claim.**

```text
Adv <= Q_C * Adv_MLWE(kr, l, chi_r) + Q_S * eps_sim + Q_H / 2^256
```

where chi\_r is S\_eta for -pd4 and uniform on {-1, 0, 1} for -pdn4.

**Sketch.** Without the MPK, the inputs cc and t of the step hash are unknown, so each shift is an independent sample of chi\_r (random oracle). By Module-LWE with secret distribution chi\_r, A·r1 + r2 is replaced by a uniform u\_i, one child at a time; then t’\_i = t + u\_i is uniform and independent of the other children, as in the second world. Signatures are simulated from the public key as in A.1. For -pd4 this is \[DFL+26\] Theorem 1 with a hash-derived rerandomizer.

The claim does not cover keys of different profiles or contexts, which are distinguishable (12.7), nor an adversary that holds the MPK.

### A.3 Assumptions

- Module-LWE for chi\_base and chi\_r on the parameter sets of \[FIPS204\] (12.6).
- SelfTargetMSIS(kr, l+1, zeta) with zeta of 12.6.
- SHAKE256 as a random oracle; HMAC-SHA512 as a PRF in its key.

### A.4 Open problems

- **Independent verification** of the adaptation above, including the exact form of eps\_sim for both modes.
- **Quantum random oracle model.** \[JMW24\] give a reduction for SelfTargetMSIS whose loss the standard parameter sets do not absorb; \[KS26\] treat Fiat-Shamir with aborts under key exposure in the QROM.
- **Leak resilience.** No claim covers an adversary that learns child secrets. 12.4 and 12.5 give estimates only. The augmented public keys of \[KS26\] may give a route.
- **Tightness.** Claim 1 loses a factor N and Claim 2 a factor Q\_C.
- **Distributions.** -pdn4 child secrets are triangular, not uniform; Rényi-divergence accounting \[Gar26\] may tighten eps\_sim.
- **Strong unforgeability** and attacks outside the model of 12.6, in particular hybrid attacks on the ternary instances.
- **Partial knowledge of t0'** for the draft 0.2 profiles (12.8).

## Annex B (informative). Changes from Draft 0.3

Name and labels: the specification is renamed HD-ML-DSA (Hierarchical Deterministic ML-DSA Keys with Non-Hardened Derivation). Every domain separation label of tree version 2 now starts with “HDMLDSA/”, the tree key is “HD-ML-DSA tree v2”, the default matrix context is “HD-ML-DSA default” and the pool magic is “HDMLPOL3”. All test vectors of section 13 changed with them. Tree version 1 accounts keep the labels of Draft 0.3.

| Change | Reason |
| --- | --- |
| Profiles -pd4 and -pdn4 on a matrix shared per matrix context (3.4) | children of different bases become indistinguishable without the MPK (A.2); per-base rho linked them in Draft 0.3 |
| -pd4 shifts by ExpandS and signs with beta4 = 2·beta (mode T4) | unlinkability rests on plain Module-LWE, the leaked-sibling problem is no easier than the base, and the construction matches rML-DSA \[DFL+26\] |
| Annex A gives two claims with proof sketches | the core construction now has published proofs that carry over |
| Seed tree version 2 on the construction of \[SLIP21\]; tree version 1 kept for existing accounts | the hardened step of \[SLIP10\] needs the dual-PRF assumption \[BBGS23\]; SLIP-27 uses the same construction |
| Checks before every signature: secret bounds and the child key against the public step; sign-then-verify for every public derivation profile; redundant rejection tests SHOULD | fault attacks on rejection tests and on sampling \[Men26\], \[DLL+26\] |
| Draft 0.2 signature budget lowered from 2^12 to 2^10 | soft-decision solvers need far fewer signatures for the related ILWE problem \[EKK+26\] |
| Pool version 3 over the shared matrix | pool members must share the context matrix; J and the identifier stay bound |
| MPK check adds the matrix context; account record (3.2) | a Client must not accept an MPK of another context |
| Draft 0.3 profiles kept by reference; -pd2 MUST NOT be used for new accounts | superseded by -pd4 |
| Sections 11 and 12 cite SLIP-27, SLIP-28, SLIP-374, NEP-649, Esser, CIRG | the field moved since Draft 0.3 |

The formulas, encodings and test vectors of drafts 0.2 and 0.3 are unchanged. Draft 0.4 profiles derive different keys from the same seed.

## Annex C (informative). Design rationale

**Shift from S\_eta in -pd4.** A ternary shift (Draft 0.3, -pd3) costs less in signing but leaves unlinkability on a ternary Module-LWE instance and the leaked-sibling problem at 159 bits for mldsa65. A shift with the distribution of the base secret makes both at least as hard as plain ML-DSA (12.6), at about 4.6 times the signing work (9.3).

**Shared matrix.** One matrix per base links all children through rho. A shared matrix removes the link; \[DFL+26\] argue that precomputation on a common matrix costs about as much as breaking one key, and allow a matrix per context. Contexts let a deployment bound how many keys share one matrix.

**Deterministic shift.** A watch-only Client must compute the same shift as the Signer, so the shift is a hash of the MPK and the index rather than fresh randomness. Claim 1 covers this case, because the reduction knows every shift.

**-pdn4 kept.** Some signing modules cannot change their loop. -pdn4 lets them sign unchanged at the cost of 8 bits (mldsa65) or 20 bits (mldsa87) of base margin and ternary unlinkability (12.6).

**No guard mode.** A mode that kept beta and abandoned iterations with large c·s’ would hide the T4 mark, but its abort event depends on the secret and is too frequent (12.7).

**Tree version 2.** Keying HMAC with the node secret avoids the dual-PRF assumption and matches SLIP-27. The leaf formula is unchanged, so a Signer needs one leaf function for both trees.

**Pools kept.** With a shared matrix, pools no longer serve unlinkability but still confine a child-secret leak to about 1/J of a branch.

**No mldsa44 profile.** Its base margin after narrowing, or under a leak, is below the level the set claims.
