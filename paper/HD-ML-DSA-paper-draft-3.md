# Hierarchical Deterministic ML-DSA: Public Key Derivation under the Stock Verifier

**Yuri Perin**

Working paper, draft 3, 19 December 2026. Not submitted, not peer-reviewed.

> **Read this first.**
> (1) Section 6 states two claims with proof sketches adapted from published proofs. The sketches
> have not been written out in full or checked by an independent cryptographer.
> (2) The re-implementations and adversarial reviews reported in Section 9 were carried out by
> separate runs of a language model, not by human cryptographers (Section 11).
> (3) The authors of the works we build on have not seen this text.
> (4) Nothing here is ready to protect real funds.

## Abstract

Hierarchical deterministic wallets let a server that cannot sign issue a fresh public key per
payment from one extended public key. ML-DSA (FIPS 204) has no such public derivation: its public
key holds only the rounded high bits of t = A·s1 + s2, and rounding does not commute with addition.
Wallet specifications for ML-DSA therefore define hardened derivation only.

We specify HD-ML-DSA, a public derivation for ML-DSA-65 and ML-DSA-87 whose child keys are ordinary
FIPS 204 public keys and whose signatures pass the unmodified verifier. The base public key (MPK)
keeps t unrounded; a public step adds A·r1 + r2 for short shifts (r1, r2) hashed from the MPK and the
index, and only the child key is rounded. Two profiles keep the child secret within the bounds that
signing needs. In -pd4 the base and the shift are drawn like ML-DSA secrets, and the signer doubles
one constant (beta4 = 2·beta); this is the rerandomizable ML-DSA of Dragone et al. with a
deterministic, hierarchical shift. In -pdn4 the base is one unit narrower and the shift is ternary,
so every child secret is a valid FIPS 204 private key and an unmodified signer can sign; this is the
mechanism of DilithiumRKS. All bases of a deployment share one matrix, so children cannot be linked
without the MPK.

We give the construction, correctness, two security claims with sketches (unforgeability against an
MPK holder, unlinkability against everyone else) and their concrete losses, a signature budget per
base motivated by side-channel leakage that the MPK lets an attacker combine across children, four
pitfalls for signers with demonstrations, and a specification with test vectors, a reference
implementation and interoperability tests against three independent ML-DSA verifiers. Extensions
cover key pools, output descriptors and PSBT records, KEM-based stealth addresses and threshold
custody.

## 1 Introduction

### 1.1 Problem

Hierarchical deterministic wallets [BIP32] derive a tree of key pairs from one seed. Their most used
feature is public (non-hardened) derivation: a party that holds an extended public key computes child
public keys without any secret, and the holder of the seed computes the matching secret keys.
Payment processors, exchanges and custody systems rely on it to issue a fresh deposit address per
client from a server that cannot sign.

For elliptic-curve keys the mechanism is one group operation. For ML-DSA [FIPS204] it fails at the
first step. The public key holds only the high bits t1 of t = A·s1 + s2, and rounding does not
commute with addition, so a finished public key cannot be shifted. Deegan et al. [DFGN26] conclude
that ML-DSA is limited to hardened derivation, and the wallet formats proposed for ML-DSA, such as
the descriptor draft for BIP-360 [PQDESC], cover hardened keys only.

### 1.2 Starting points

Two lines of work show that rounding blocks derivation only from a rounded parent.

Zakharov, Kudinov, Balatska and Chopa [ZKBC26] build DilithiumRKS on DilithiumRK of Seck and
Roux-Langlois [SRL25]. An uncompressed master key (A, t) stays off-chain, a public update
(s1*, s2*) is expanded from an update value, and the derived key is the rounding of
t + A·s1* + s2*. To keep the derived secret in the standard range of ML-DSA-65, the master secret and
the update are drawn from [-2, 2], so that their sum lies in [-4, 4]. Signer and verifier are both
unmodified. The price is paid by the master key: [ZKBC26] estimate its key recovery at 162.1 bits of
classical core-SVP against 182.2 for a standard key. The construction is given for one parameter set
and one level of derivation, and its unforgeability is stated as an expectation.

Dragone, Faller, Lehmann, Lyubashevsky, Merino-Gallardo and Polig [DFL+26] make ML-DSA
rerandomizable for device binding of anonymous credentials. Their rML-DSA keeps the unrounded t,
draws a rerandomizer from the ML-DSA secret distribution, shifts both secrets, and lets the signer use
2·beta in place of beta. They prove unlinkability (their Theorem 1) and unforgeability (their
Theorem 2) in the random oracle model.

### 1.3 This work

HD-ML-DSA turns these mechanisms into a wallet key hierarchy. The shift is not chosen freely but
computed by hash from the MPK and a child index, so that a client and a signer obtain the same child
independently, as in BIP32. Around this core we specify what a deployment needs: a seed tree, the
MPK encoding and its checks, matrix contexts, pools, the rules a signer must follow, and test vectors.

We arrived at the core mechanism independently and learned of [ZKBC26] and [DFL+26] after our first
construction was complete; the priority for the mechanism is theirs. Our earlier drafts used a
different shift (sparse, on s1 only) and a per-account matrix; Section 7 reports what we learned from
them.

### 1.4 Contributions

1. **Two profiles** (Section 4). -pd4: standard base, shift from the ML-DSA secret distribution,
   signing mode T4 with beta4 = 2·beta. -pdn4: base narrowed by one unit, ternary shift, unmodified
   signer. Both for ML-DSA-65 and ML-DSA-87, with one public step below a hardened branch.
2. **Security claims with concrete losses** (Section 6). Unforgeability against a holder of N MPKs,
   with a reduction to SelfTargetMSIS of the base that needs no guessing of the attacked child, and
   unlinkability of Q_C children against a party without the MPK. We state the margins after the
   factors N and Q_C; they lead to a limit of 2^24 children per base for -pdn4 on ML-DSA-65.
3. **A budget per base** (Section 6.6). A holder of the MPK can subtract every shift from every child
   response and so combine side-channel leakage from all children of a base into one attack. We
   require signature accounting per base as well as per child.
4. **Pitfalls** (Section 7). Signing a message representative supplied from outside, choosing the
   signing mode per key, aborting on a secret-dependent event, and accepting derivation inputs from
   outside, each with its consequence.
5. **Deployment layer** (Section 8). Key pools, an output descriptor and PSBT records for watch-only
   clients, stealth addresses from ML-KEM, and share-level derivation for threshold custody.
6. **Artifacts** (Section 11). A normative specification with test vectors, a Python reference
   implementation, and tests that verify its signatures with OpenSSL, PQClean and pycryptodome.

**What we do not claim.** The core mechanism is that of [ZKBC26] and [DFL+26]. We have no complete,
independently checked proof, no result in the quantum random oracle model, and no claim for an
adversary that learns child secrets. Children of one base are linkable by anyone who holds its MPK,
as with a BIP32 extended public key. The reference implementation is not constant time.

## 2 Related work

**Wallet models.** Das, Faust and Loss [DFL19] formalise deterministic wallets with a hot and a cold
part and define wallet unforgeability and unlinkability. Alkadri et al. [ADE+20] carry the model to
the post-quantum setting with a lattice signature of the Fiat-Shamir type. Gutoski and Stebila [GS15]
study wallets that survive the leak of several child keys, the idea behind our pools.

**Rerandomizing Dilithium keys.** Table 1 lists the constructions we are aware of.

*Table 1. Public derivation, rerandomization or blinding for Dilithium-like keys.*

| Work | What is shifted | Verifier | Parameter sets | Matrix |
| --- | --- | --- | --- | --- |
| Eaton, Stebila, Stracovsky [ESS21] | rounded key plus a rounded fresh sample; both secrets | modified (d and beta changed) | own | not compared |
| Frymann, Gardham, Manulis [FGM23] | generic form P = B + A·K + E' | not specified for Dilithium | per scheme | not compared |
| Eaton, Lamontagne, Matsakis [ELM24] | compressed key plus high bits of a fresh sample; both secrets; the signer compensates in the hint | standard algorithm | a new set between levels 2 and 3 | fixed |
| Seck, Roux-Langlois [SRL25], DilithiumRK | uncompressed key on the network, or compressed key with a correction per signature | modified | own | network-wide |
| Pellet-Mary, Seck [PS26] | variant on top of ML-DSA using a result on high bits of sums | extra signature component | ML-DSA | not compared |
| Deegan et al. [DFGN26] | Raccoon-G with unrounded keys | of that scheme | of that scheme | not compared |
| Zakharov et al. [ZKBC26], DilithiumRKS | unrounded master key off-chain; both secrets, each from [-2, 2]; one level | stock ML-DSA-65 | ML-DSA-65, narrowed master | network-wide |
| Dragone et al. [DFL+26], rML-DSA | unrounded base; both secrets, rerandomizer from S_eta; signer uses 2·beta | stock ML-DSA | FIPS 204 | global or per context |
| This work, -pd4 | as rML-DSA, rerandomizer hashed from MPK and index; hierarchy | stock ML-DSA | ML-DSA-65, -87 | per matrix context |
| This work, -pdn4 | as DilithiumRKS, base narrowed by one unit, ternary shift; hierarchy | stock ML-DSA, stock signer | ML-DSA-65, -87 | per matrix context |

[ELM24] is the closest construction that derives from the compressed public key, which ours cannot
do; it proves unforgeability with a loss quadratic in the number of queries, but uses its own
parameter set and a fixed matrix, so its keys are not FIPS 204 keys. [ESS21] and [SRL25] change the
verifier. [PS26] prove a conjecture of [SRL25] on high bits of sums; as far as we could establish, the
resulting variant adds a component to the signature.

**Where the cost goes.** DilithiumRKS narrows both master secrets so that signer and verifier stay
standard. rML-DSA keeps a standard secret and moves the cost to the signer, whose loop runs about four
times longer. HD-ML-DSA offers both trade-offs as two profiles (Table 3).

## 3 Preliminaries

**Notation.** R_q = Z_q[X]/(X^256 + 1) with q = 8380417. ||·|| is the infinity norm of the centred
representative. S_eta is the set of polynomials with coefficients in [-eta, eta]. x || y is
concatenation. H is SHAKE256.

**ML-DSA.** Key generation expands a seed into rho, a matrix A in R_q^(k×l) derived from rho, and
secrets s1 in S_eta^l and s2 in S_eta^k. It computes t = A·s1 + s2, splits it as t = t1·2^d + t0 with
d = 13, and publishes pk = (rho, t1). Let tr = H(pk).

To sign M, the signer computes mu = H(tr || M'), where M' is the formatted message, and repeats:
sample a mask y with coefficients in (-gamma1, gamma1]; compute w = A·y, w1 = HighBits(w) and the
challenge c = SampleInBall(H(mu || w1)), a polynomial with tau coefficients ±1; compute z = y + c·s1
and r0 = LowBits(w - c·s2). The iteration is rejected if ||z|| ≥ gamma1 - beta, or ||r0|| ≥ gamma2 -
beta, or ||c·t0|| ≥ gamma2, or the hint h has more than omega ones. Here beta = tau·eta.

The verifier accepts (c~, z, h) if ||z|| < gamma1 - beta, the hint has at most omega ones, and
c~ = H(mu || UseHint(h, A·z - c·t1·2^d)).

*Table 2. Parameter sets used in this paper.*

| Set | (k, l) | eta | tau | beta | gamma1 | gamma2 | omega |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ML-DSA-65 | (6, 5) | 4 | 49 | 196 | 2^19 | (q-1)/32 | 55 |
| ML-DSA-87 | (8, 7) | 2 | 60 | 120 | 2^19 | (q-1)/32 | 75 |

We use four facts.

- **F1.** The verifier's tests involve only public values. beta enters them as a number, not as a
  property of the key.
- **F2.** In signing, beta bounds ||c·s1|| and ||c·s2||. The first bound makes an accepted z uniform
  on its range and independent of s1; the second lets the verifier recompute w1.
- **F3.** t0 is not secret. The security analysis of Dilithium gives the adversary all of t
  [DILITHIUM], and t0 can be recovered from signatures [AOCG24].
- **F4.** mu contains tr, the hash of the public key. Two different keys never sign the same mu for
  the same message.

By F1 a child secret that is wider than a standard one does not disturb verification; by F2 it
matters for the signer only, whose rejection step must keep z independent of the secret.

## 4 Construction

We give the construction at the level needed for the analysis. Encodings, labels and every check are
in the specification [HDMLDSA].

### 4.1 Roles and tree

A **signer** holds a seed. A **client** holds the MPK of one branch and derives child public keys. A
**verifier** holds a child public key and runs ML-DSA verification.

The seed is expanded into a tree of nodes by hardened steps in the style of SLIP-0021 [SLIP21]. A
branch is the node of a path m/P'/C'/A'/L'. Below a branch there is exactly one public step, with an
index 0 ≤ i < 2^31, so a child key is written L'/i. Hardened leaves for ML-DSA and SLH-DSA are
defined on the same tree.

### 4.2 Matrix context

All bases in a matrix context ctxA share one matrix:

```text
rhoA(pset, ctxA) = H("HDMLDSA/matrix" || pset || 0x00 || byte(len(ctxA)) || ctxA, 32)
```

A context names a network, a deployment or an application; the default is "HD-ML-DSA default".
Because child public keys of different bases then carry the same rho, rho no longer links the
children of one base. [DFL+26] argue that precomputation against a common matrix costs about as much
as breaking one key, and they also allow a matrix per context.

### 4.3 Base and MPK

For a branch node N and a profile prof in {pd4, pdn4}:

```text
X     = H("HDMLDSA/" || prof || "/base" || pset || 0x00 || Key(N), 128)
rho_s = X[0:64],   K = X[64:96],   cc = X[96:128]
rho   = rhoA(pset, ctxA)
t     = A·s1 + s2                 (kept unrounded)
MPK   = (rho, t, cc)              (4501 or 5973 bytes encoded, with a checksum)
```

with (s1, s2) as in Table 3. The base key is never used for signing. A client checks the length, the
checksum, the identifier, that every coefficient is below q, and that rho equals rhoA for the expected
context.

### 4.4 Public step and child keys

```text
X       = H("HDMLDSA/" || prof || "/ckd" || cc || H(rho || PackT(t), 64) || ser32(i), 64)
(r1, r2) = Shift_prof(X)
t'      = t + A·r1 + r2
pk      = pkEncode(rho, Power2Round(t').t1)
```

The signer repeats the step from its own base and sets s1' = s1 + r1, s2' = s2 + r2,
tr' = H(pk, 64) and K' = H("HDMLDSA/" || prof || "/K" || K || tr', 32). The child secret key is
(rho, K', tr', s1', s2', t0').

*Table 3. The two profiles.*

| | -pd4 | -pdn4 |
| --- | --- | --- |
| Base secret | ExpandS, [-eta, eta] | uniform in [-(eta-1), eta-1] |
| Shift (r1, r2) | ExpandS(X), [-eta, eta] | uniform in {-1, 0, 1} |
| Child secret | [-2·eta, 2·eta] | [-eta, eta], a valid FIPS 204 private key |
| Signer | mode T4: beta4 = 2·beta in two tests | unmodified ML-DSA signer |
| Relation to prior work | rML-DSA [DFL+26] with a hashed rerandomizer | DilithiumRKS [ZKBC26] mechanism, narrowed by one unit |

### 4.5 Signing

The signer computes mu = H(tr' || M') itself. For -pdn4 it runs ML-DSA signing unchanged. For -pd4
it runs mode T4: Sign_internal with beta replaced by beta4 = 2·beta in the two tests that use it,

```text
reject if ||z|| ≥ gamma1 - beta4   or   ||LowBits(w - c·s2')|| ≥ gamma2 - beta4
```

and every other step unchanged. Verification is ML-DSA.Verify with pk.

### 4.6 Correctness

**Proposition 1.** For every base and index i: (a) the client and the signer obtain the same pk;
(b) pk is a well-formed ML-DSA public key; (c) every signature output by the signer is accepted by
ML-DSA.Verify under pk.

*Proof.* (a) Both sides compute the same (r1, r2) from (rho, t, cc, i), and
A·(s1 + r1) + (s2 + r2) = t + A·r1 + r2 holds exactly in R_q^k; both apply the same rounding.
(b) t1 is the output of Power2Round on an element of R_q^k. (c) A challenge has tau coefficients ±1,
so ||c·s1'|| ≤ tau·||s1'||. For -pd4 this is at most tau·2·eta = beta4, for -pdn4 at most
tau·eta = beta, and likewise for s2'. These are the bounds the respective loop assumes (F2), so the
verifier recomputes w1 whenever the signer's tests on r0 and c·t0' pass. An accepted z satisfies
||z|| < gamma1 - beta, in mode T4 because gamma1 - beta4 < gamma1 - beta. ∎

## 5 Parameters and cost

*Table 4. Sizes and cost.*

| | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- |
| Child public key, bytes | 1952 | 2592 |
| Signature, bytes | 3309 | 4627 |
| MPK, bytes | 4501 | 5973 |
| beta and beta4 | 196 and 392 | 120 and 240 |
| Signing iterations, mean of 400: ML-DSA and -pdn4 | 5.40 | 3.82 |
| Signing iterations, mean of 400: -pd4 (mode T4) | 24.66 | 14.99 |
| Largest ||c·s'|| observed in mode T4 | 124 | 77 |
| Key recovery, classical core-SVP: -pd4 base | 183 bits | 253 bits |
| Key recovery, classical core-SVP: -pdn4 base | 175 bits | 233 bits |

The client pays one matrix-vector product per child. Mode T4 makes signing about 4.6 (ML-DSA-65) and
3.9 (ML-DSA-87) times slower; -pdn4 costs nothing at signing time and 8 or 20 bits of base margin.
Estimates use the primal attack in the core-SVP model of [SECEST]; dual and hybrid attacks are not
modelled. On the same scale the master key of DilithiumRKS comes out at 165.5 bits (162.1 in the
estimate of its authors). No profile is defined for ML-DSA-44, where the narrowed variant would fall
to about 118 bits.

## 6 Security

### 6.1 Claims

*Table 5. Security claims, both in the random oracle model.*

| Claim | Adversary | Bound |
| --- | --- | --- |
| 1, unforgeability | holds the MPKs of N bases of one context; asks for signatures under any child and message | N·Adv_MLWE(base) + N·Adv_STMSIS(k, l+1, zeta) + Q_S·eps_sim + Q_H^2/2^512 |
| 2, unlinkability | holds no MPK; sees Q_C child public keys and signatures | Q_C·Adv_MLWE(shift) + Q_S·eps_sim + Q_H/2^256 |

**Claim 1, sketch.** (i) *Simulation.* For every challenge ||c·s1'|| and ||c·s2'|| stay within the
bound of the mode (Proposition 1), so an accepted response is uniform and independent of the secret,
and a signature is simulated from the child public key by programming the challenge oracle. t0' is
known to the simulator because t' is computable from the MPK (F3). (ii) *Keys.* By Module-LWE with the
base distribution, each t is replaced by a uniform vector (N hybrids). (iii) *Forgery.* A valid
signature (c, z, h) under the child with shifts (r1, r2) satisfies, after substituting
2^d·t1' = t + A·r1 + r2 - t0',

```text
[ I | A | -t ] · ( e', z - c·r1, c ) = 2·gamma2·w1
e' = c·t0' - c·r2 + (rounding term of the hint)
```

with ||z - c·r1|| ≤ gamma1 - beta + tau·||r|| and ||e'|| ≤ 2^(d-1)·tau + 2·gamma2 + 1 + tau·||r||.
This is a SelfTargetMSIS solution for the base, with

```text
zeta = max{ gamma1 - beta, 2^(d-1)·tau + 2·gamma2 + 1 } + tau·||r||
```

The reduction knows every shift, so no child is guessed, and the challenge is not recomputed: the
translation changes z, not the hash input. Freshness holds per (child, message) because mu contains
the hash of the child public key (F4). For both profiles zeta grows by at most 196 over plain ML-DSA
(724,677 against 724,481 for ML-DSA-65, 769,657 against 769,537 for ML-DSA-87), and the
SelfTargetMSIS block size is unchanged (638 and 909). [DFL+26] bound an adversarially chosen
rerandomizer and obtain a slightly larger zeta; we need only the deterministic case.

**Claim 2, sketch.** Without the MPK, the inputs cc and t of the step hash are unknown, so each shift
is an independent sample of the shift distribution. By Module-LWE with that secret distribution,
A·r1 + r2 is replaced by a uniform vector, one child at a time, after which the children are
independent of each other and of the base. For -pd4 this is Theorem 1 of [DFL+26] with a
hash-derived rerandomizer. The claim does not hold against an MPK holder and does not hide the
profile or the context.

### 6.2 Concrete margins

Treating an estimate of b bits as an advantage of 2^-b, the factors N and Q_C cost log2 N and
log2 Q_C bits.

*Table 6. Margins after the loss, in bits.*

| Bound | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- |
| Claim 2, -pd4: Q_C = 1; 2^20; 2^31 | 183; 163; 152 | 253; 233; 222 |
| Claim 2, -pdn4: Q_C = 1; 2^20; 2^31 | 152; 132; 121 | 233; 213; 202 |
| Claim 1, -pd4 base term: N = 1; 2^20; 2^32 | 183; 163; 151 | 253; 233; 221 |
| Claim 1, -pdn4 base term: N = 1; 2^20; 2^32 | 175; 155; 143 | 233; 213; 201 |

Only -pdn4 on ML-DSA-65 falls below 128 bits, and only for unlinkability with more than 2^24
children of one base. The specification therefore limits such bases to 2^24 children; a pool raises
the number per branch (Section 8). A tight hybrid for Claim 2 would remove the limit.

### 6.3 What the MPK gives away

The MPK links all children of its base and gives its holder every shift. Together with one child
signing secret it yields the base secret, s = s' - r, exactly as in non-hardened BIP32. Without the
MPK, a leaked child secret and the full t' of a sibling give a Module-LWE instance in the difference
of the shifts. For -pd4 that instance is at least as hard as the base even if the leaked shift is
fully known, because the remaining shift has the distribution of an ML-DSA secret; for -pdn4 it is
estimated at 159 (ML-DSA-65) and 240 (ML-DSA-87) bits. Several leaks of one base fix the base secret
coefficient by coefficient: about 23 leaks for -pdn4, 79 for ML-DSA-65-pd4 and 43 for
ML-DSA-87-pd4. The specification retires a base at its first leak.

### 6.4 Recognisability

Mode T4 signatures never use the top beta values of the range of z. A plain ML-DSA signature has a
coefficient there with probability about 0.38 (ML-DSA-65) or 0.34 (ML-DSA-87), so an observer
recognises a -pd4 key after about ten signatures. The mark reveals the profile, not the base. The hint
weight of signatures depends on t0' and can distinguish keys after a few thousand signatures [B26];
it does not link children of one base.

### 6.5 The low part t0'

t0' is public in the security model (F3), and every signature gives a noisy linear measurement of it;
[AOCG24] recover t0 from 200,000 to 500,000 signatures. In our earlier, s1-only design its secrecy was
the only barrier against sibling recovery after a leak. In both current profiles security after a
leak does not depend on t0', and the specification's budget of 2^16 signatures per child is a
precaution.

### 6.6 Leakage adds up over children

A child response is z = y + c·s1' = y + c·s1 + c·r1. A holder of the MPK knows c and r1 and computes
z - c·r1 = y + c·s1, the response that the base itself would give. Attacks that recover s1 from
partial leakage of y over many signatures [PSMS26, DKM+25] therefore combine the signatures of all
children of a base into one attack on the base. Without the MPK the shifts are unknown, but a rule
cannot rely on that, because the MPK is meant to be shared with clients.

We therefore require a signer to count released signatures per base, over all children, signers and
restarts, and to stop at a limit L_B that does not exceed the number of signatures for which the
side-channel evaluation of the implementation holds, and should not exceed 2^24. The additions s + r,
repeated for every child with shifts known to an MPK holder, are also new targets for power and fault
analysis; they should be done on masked shares.

## 7 Pitfalls for signers

Each pitfall below breaks a plausible implementation while every signature still verifies.

**Message representative supplied from outside.** FIPS 204 permits an interface that signs a mu
computed elsewhere. For derived keys this is fatal. If t'_b = t'_a + A·delta1 + delta2 with
(delta1, delta2) known to an MPK holder, then a signature (c, z, h) under child a for mu becomes
(c, z + c·delta1) with a recomputed hint under child b for the same mu, whenever the norm test and
the hint weight still pass. An attacker who submits mu = H(tr_b || M') to a signer using child a obtains a signature of M
under child b. Against our Draft 0.3 profiles this succeeded in 446 of 450 attempts. When the signer
computes mu itself from tr', the attack has no starting point (F4). The specification forbids an
external-mu interface for keys of public derivation.

**Mode chosen per key.** An earlier draft used a cheaper signing mode for a child when a property of
its secret allowed it. The mode is visible in the signatures, so every child revealed one bit of a
threshold function of s1 + r for a known r. From the modes of 60,000 children of one account, a
reviewer recovered one polynomial of s1 with 99 % of its coefficients within one unit. Any behaviour
of the signer that depends on an individual child secret and is visible from outside, timing included,
is exposed to the same attack. The mode is now fixed by the identifier.

**Abort on a secret-dependent event.** A mode that kept the standard bound beta and abandoned
iterations with ||c·s'|| > beta would hide the mark of Section 6.4. Its abort event depends on the
secret, and for -pd4 it occurs with probability about 2^-34 per iteration under a Gaussian
approximation, far too often to keep the simulation of Claim 1. Our earlier "guarded" mode used this
idea with a sparse shift, where the event was rare enough (about 2^-120 for ML-DSA-65); with the
full-width shift of -pd4 it is not. It is not specified.

**Derivation inputs from outside.** A signer that accepts a shift, a derivation key, an MPK or a
matrix context from a request signs under keys that it did not derive, and an attacker who chooses
the shift chooses the difference between children. The signer must compute every shift from the seed
and the path, refuse keys that did not pass through exactly the steps of their profile, and, before
every signature, check the coefficient bound, rederive the child public key from its own MPK, and
verify the signature before release. Sign-then-verify does not detect a fault that weakens a
rejection test but still yields a valid signature [Men26]; the specification asks for redundant
evaluation of those tests.

## 8 Deployment layer

**Key pools.** A branch may be spread over J independent bases on the context's matrix; a child is
assigned to a base by hashing its index. A leaked child secret then exposes about 1/J of the keys of
the branch, at the cost of a J-fold PoolMPK. This trades size for leak tolerance as in [GS15].

**Watch-only wallets.** An account fingerprint, an MPK fingerprint, an output descriptor
hdmldsa(ID, [AFP/path]mpk=DIGEST/INDEX) with the checksum of BIP-380, and PSBT records let a
watch-only client and an offline signer exchange what they need. The MPK travels as a separate,
authenticated object; the descriptor carries only its digest. These records are the counterpart, for
public derivation, of the hardened-only formats of [PQDESC].

**Stealth addresses.** In the profiles -pd4s and -pdn4s the receiver publishes the unrounded t of a
base and an ML-KEM encapsulation key [FIPS203]. A sender encapsulates, derives the shift from the
shared secret, and pays a one-time child key; the receiver decapsulates and derives the child secret.
No MPK leaves the receiver. A one-byte view tag lets the receiver skip most foreign payments. The
construction follows KEM-based stealth addresses [MSP25, PTDH23] with the child key of Section 4.

**Threshold custody.** The shift is public and linear, so parties holding a linear sharing of a base
secret derive shares of any child by adding the shift to their shares, without interaction. With
-pdn4 the child shares are shares of a standard ML-DSA key, so an existing threshold ML-DSA protocol
can sign unchanged. We define no threshold protocol.

## 9 Experiments

All values come from the reference implementation in Python, which takes the ring arithmetic from
dilithium-py.

*Table 7. Checks of the current construction (Drafts 0.4 and 0.5).*

| Check | Result |
| --- | --- |
| Test vectors | every value of the specification's section 13 reproduced by the reference implementation, with regeneration scripts that rebuild both vector files byte for byte |
| Independent verifiers | every signature of the interoperability tests, for -pd4, -pdn4, stealth and hardened leaf keys, accepted by OpenSSL (through the cryptography package), PQClean (through pqcrypto) and pycryptodome; every negative control (other message, flipped bit, sibling key) rejected by all three |
| Mode T4 | four signatures per parameter set that differ according to which bound each of the two tests uses, so that a wrong implementation of mode T4 is detected by a vector |
| -pdn4 and an unmodified signer | the -pdn4 deterministic vector signatures equal those of an unmodified ML-DSA signer given the exported child secret key |
| Rejection cases | 15 malformed inputs of Draft 0.4 and those added in Draft 0.5 rejected as specified |
| Re-implementation from the text | a second implementation written from the Draft 0.4 text alone reproduced every value of section 13 and the rejection cases in 106 checks |

*Table 8. Checks of earlier designs, kept for what they show.*

| Check | Design | Result |
| --- | --- | --- |
| Independent verifiers | Draft 0.2 | 46,620 signatures of derived keys accepted by dilithium-py, PQClean, OpenSSL, pycryptodome and noble |
| External mu | Draft 0.3 | sibling transfer in 446 of 450 attempts (Section 7) |
| Mode per key | Draft 0.2 | one polynomial of s1 recovered from the modes of 60,000 children (Section 7) |
| Sibling linkage from rho | Draft 0.2, per-account matrix | 800 of 800 keys of one account linked through rho; motivates the shared matrix |

**Limits of these checks.** The re-implementations and adversarial reviews were done by separate
runs of a language model that received only the text. They catch ambiguity and implementation errors
and are not a substitute for cryptanalysis by people. Both implementations use the same arithmetic
library. Key recovery estimates are core-SVP model outputs.

## 10 Open problems

1. **Independent verification** of the adaptation of [DFL+26] in Section 6.1, including the exact
   statistical term of the simulation for both profiles.
2. **The quantum random oracle model.** The step hashes, the signature simulation and the forgery
   translation each have known counterparts in the QROM; combining them has not been done.
3. **Tightness.** A tight hybrid for Claim 2, for example through random self-reducibility of
   Module-LWE with a shared matrix, would remove the limit of 2^24 children per -pdn4 base.
4. **Leak resilience.** No claim covers an adversary that learns child secrets.
5. **Derivation from the compressed public key** with FIPS 204 parameters, as [ELM24] do for their own
   set, would remove the large MPK.
6. **A constant-time, masked signer** for mode T4, including masked shift additions.
7. **A treatment in the wallet model** of [DFL19], with hot and cold parts.
8. **Stealth and threshold claims**, which are arguments by analogy only.

## 11 Artifacts and disclosure

The specification (HD-ML-DSA, Draft 0.5), the reference implementation, the test vectors and the
interoperability tests are published at <https://github.com/hushfang-dev/hd-ml-dsa> under Apache-2.0
(code) and CC BY 4.0 (text). Appendix A gives values for a quick check.

**Use of AI tools.** The construction, the reference implementation, the experiments, the
specification and the text of this paper were produced with substantial use of a large language
model (Claude, Anthropic). The re-implementation from the text and the adversarial reviews of
Section 9 were separate runs of the same model. The author directed the work and takes responsibility
for every claim.

## References

- [ADE+20] N. Alkadri et al., Deterministic Wallets in a Quantum World, ACM CCS 2020. <https://eprint.iacr.org/2020/1149>
- [AOCG24] P. Azevedo Oliveira, A. Calle Viera, B. Cogliati, L. Goubin, Uncompressing Dilithium's Public Key, 2024. <https://eprint.iacr.org/2024/1373>
- [B26] D. Blain, The Hint Weight of ML-DSA Signatures Is Key-Dependent, 2026. <https://arxiv.org/abs/2610.10992>
- [BIP32] P. Wuille, Hierarchical Deterministic Wallets. <https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki>
- [DFGN26] C. Deegan, J. Fitzwater, K. D. Gur, D. Nugent, Lattice HD Wallets, 2026. <https://eprint.iacr.org/2026/380>
- [DFL19] P. Das, S. Faust, J. Loss, A Formal Treatment of Deterministic Wallets, ACM CCS 2019. <https://eprint.iacr.org/2019/698>
- [DFL+26] S. Dragone, S. Faller, A. Lehmann, V. Lyubashevsky, A. Merino-Gallardo, R. Polig, Don't Prove ML-DSA, Rerandomize It: Device Binding for Post-Quantum Anonymous Credentials, 2026. <https://eprint.iacr.org/2026/3219>
- [DILITHIUM] S. Bai et al., CRYSTALS-Dilithium, Algorithm Specifications and Supporting Documentation, version 3.1, 2021. <https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf>
- [DKM+25] ePrint 2025/820. <https://eprint.iacr.org/2025/820>
- [ELM24] E. Eaton, P. Lamontagne, P. Matsakis, Provably Secure Butterfly Key Expansion from the CRYSTALS Post-Quantum Schemes, 2024. <https://eprint.iacr.org/2024/946>
- [ESS21] E. Eaton, D. Stebila, R. Stracovsky, Post-Quantum Key-Blinding for Authentication in Anonymity Networks, LATINCRYPT 2021. <https://eprint.iacr.org/2021/963>
- [FGM23] N. Frymann, D. Gardham, M. Manulis, Asynchronous Remote Key Generation for Post-Quantum Cryptosystems from Lattices, 2023. <https://eprint.iacr.org/2023/419>
- [FIPS203] NIST, Module-Lattice-Based Key-Encapsulation Mechanism Standard, FIPS 203, 2024. <https://csrc.nist.gov/pubs/fips/203/final>
- [FIPS204] NIST, Module-Lattice-Based Digital Signature Standard, FIPS 204, 2024. <https://csrc.nist.gov/pubs/fips/204/final>
- [GS15] G. Gutoski, D. Stebila, Hierarchical Deterministic Bitcoin Wallets that Tolerate Key Leakage, Financial Cryptography 2015. <https://www.douglas.stebila.ca/files/research/papers/FC-GutSte15.pdf>
- [HDMLDSA] HD-ML-DSA: Hierarchical Deterministic ML-DSA Keys with Non-Hardened Derivation, Draft 0.5, 2026. [spec/HD-ML-DSA-draft-0.5.md](../spec/HD-ML-DSA-draft-0.5.md)
- [Men26] Meng, ePrint 2026/2567. <https://eprint.iacr.org/2026/2567>
- [MSP25] ePrint 2025/112. <https://eprint.iacr.org/2025/112>
- [PQDESC] P. O'Neil, Post-quantum descriptors and PSBT fields for BIP-360, draft, bitcoin/bips pull request 2409, 2026. <https://mirror.b10c.me/bitcoin-bips/2409/>
- [PS26] A. Pellet-Mary, M. Seck, On the Properties of HighBits and LowBits Functions and their Applications, 2026. <https://eprint.iacr.org/2026/895>
- [PSMS26] ePrint 2026/1712. <https://eprint.iacr.org/2026/1712>
- [PTDH23] ePrint 2023/1148. <https://eprint.iacr.org/2023/1148>
- [SECEST] Security estimation scripts for Kyber and Dilithium. <https://github.com/pq-crystals/security-estimates>
- [SLIP21] SatoshiLabs, SLIP-0021: Hierarchical derivation of symmetric keys. <https://github.com/satoshilabs/slips/blob/master/slip-0021.md>
- [SRL25] M. Seck, A. Roux-Langlois, Towards Post-Quantum Bitcoin Blockchain using Dilithium Signature, IACR Communications in Cryptology 2(3), 2025. <https://doi.org/10.62056/ak5wom2hd>
- [ZKBC26] D. Zakharov, M. Kudinov, V. Balatska, Y. Chopa, Lattice-based Signature Schemes for Bitcoin, 2026. <https://eprint.iacr.org/2026/1628>

## Appendix A. Test values

Seed = bytes 00, 01, ..., 3f (64 bytes), seed tree version 2, account m/44'/60'/0', branch 0',
matrix context "HD-ML-DSA default". SHA-256 digests of the encoded MPK and of the child public key
0'/0. The full set, including signatures, is in section 13 of the specification.

| Identifier | Object | SHA-256 |
| --- | --- | --- |
| mldsa65-pd4 | MPK | 719eb18be8ce545b05b1ea80cabcadd82bbba90523eb9a488e1754ab187c5682 |
| mldsa65-pd4 | pk 0'/0 | e7c36fef0a7657251f2e423049959e234e104fa728c7d74b0c12a5ebde92c31a |
| mldsa87-pd4 | MPK | 28c2aa3a19b0f05ba7e16edf2e33475bc75a826197bc84b1ea39447a8dd97dfa |
| mldsa87-pd4 | pk 0'/0 | 17850edd6ef1745c068bd5486f81e6881fa45f55316687d263b14811d3584163 |
| mldsa65-pdn4 | MPK | ab945b7b499962e8bc479da1a9bb189b002d942a8c41f1c2d14a61c98cc5516b |
| mldsa65-pdn4 | pk 0'/0 | 891a032eae3ebed82dc31140bf33139738abbba3643b70e333a03484c9da9ce1 |
| mldsa87-pdn4 | MPK | a3ec09d56ff67d4deb5756da320dc7e88f48846db95cd023fddd245450e530d3 |
| mldsa87-pdn4 | pk 0'/0 | cb7192fee23528bdac5fe00d0a11b058f4b246c39c87a2fa5ac9773c23a2b2a8 |
