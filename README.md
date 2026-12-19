<p align="center">
  <img src="assets/banner.svg" alt="HD-ML-DSA: hierarchical deterministic ML-DSA keys with non-hardened derivation" width="100%">
</p>

<p align="center">
  <a href="https://github.com/hushfang-dev/hd-ml-dsa/actions/workflows/ci.yml"><img src="https://github.com/hushfang-dev/hd-ml-dsa/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.14-3776AB?logo=python&logoColor=white" alt="Python 3.14">
  <img src="https://img.shields.io/badge/spec-Draft%200.5-8B5CF6" alt="Specification: Draft 0.5">
  <img src="https://img.shields.io/badge/status-research%20draft-orange" alt="Status: research draft">
  <a href="LICENSE"><img src="https://img.shields.io/badge/code-Apache--2.0-blue" alt="Code license: Apache-2.0"></a>
  <a href="spec/LICENSE"><img src="https://img.shields.io/badge/spec-CC%20BY%204.0-lightgrey" alt="Specification license: CC BY 4.0"></a>
</p>

<p align="center">
  <b>HD wallets for post-quantum signatures.</b> One seed, a public key that derives child public keys
  without any secret, and child keys that are ordinary FIPS 204 ML-DSA keys.
</p>

> [!WARNING]
> **Research draft. Do not use it to protect real funds.**
> The public derivation and stealth profiles have security arguments adapted from published proofs;
> they have not been checked by an independent cryptographer and there is no peer-reviewed proof.
> This implementation is not constant time and has not been audited. See [SECURITY.md](SECURITY.md).

## Contents

- [Why](#why)
- [What it does](#what-it-does)
- [Practical uses](#practical-uses)
- [Install](#install)
- [Quick start](#quick-start)
- [Specification](#specification)
- [Security model and limits](#security-model-and-limits)
- [Testing](#testing)
- [Project layout](#project-layout)
- [Contributing, citing, license](#contributing-citing-license)

## Why

BIP-32 lets a watch-only wallet derive every receive address from an extended public key, while
the private key stays on a signing device. ML-DSA (FIPS 204), the NIST post-quantum signature
standard, has no such public derivation: today's post-quantum wallet proposals derive ML-DSA keys
with hardened steps only, so every new address needs the secret.

HD-ML-DSA adds non-hardened derivation to ML-DSA. A Client holding only a base public key (MPK)
computes child public keys; the Signer computes the matching child secret keys. Child keys are
standard ML-DSA public keys, and signatures pass the **unmodified** ML-DSA verifier, so verifiers
and networks need no change.

## What it does

| Feature | Spec | Module |
| --- | --- | --- |
| Seed tree v2 (SLIP-21 construction) and hardened ML-DSA / SLH-DSA leaves | §4 | `tree`, `leaf` |
| Public derivation **`-pd4`**: full-width shift, signing mode T4 (β₄ = 2β). Recommended | §5, §6, §9.3 | `derivation` |
| Public derivation **`-pdn4`**: narrowed base, ternary shift, unmodified ML-DSA signer | §5, §7 | `derivation` |
| Shared matrix per *matrix context*: children of different bases are indistinguishable | §3.4 | `mpk` |
| Fault checks before and after every signature | §9.4 | `derivation` |
| Signature budget per child key and per base | §9.5 | `budget` |
| Key pools v3: limit the damage of one leaked child to about 1/J of a branch | §10 | `pool` |
| Wallet layer: fingerprints, `hdmldsa(...)` descriptors (BIP-380 checksum), PSBT records | Annex E | `wallet` |
| Stealth profiles **`-pd4s` / `-pdn4s`**: one-time keys from an ML-KEM shared secret | Annex F | `stealth` |
| Share-level derivation for threshold custody (no threshold protocol included) | Annex D | `shares` |

Parameter sets: ML-DSA-65 and ML-DSA-87 for public derivation and stealth; ML-DSA-44/65/87 and all
twelve SLH-DSA sets for hardened leaves.

## Practical uses

**Watch-only wallet with an offline signer.** The signing device exports one MPK and a descriptor.
The online wallet derives a fresh receive key for every payment and builds unsigned transactions;
the signer derives the child key itself and signs. The secret never touches the online machine.
→ [`examples/watch_only_wallet.py`](examples/watch_only_wallet.py)

**Merchant or exchange deposit addresses.** A payment server holds only the MPK of a branch and
issues one key per customer or invoice. A compromise of that server reveals the link between
addresses, not the funds. Pools (§10) cap the blast radius of a leaked child key.

**Stealth payments.** A receiver publishes one stealth address. Every sender pays a fresh one-time
key that nobody else can link to the address; the receiver scans with a one-byte view tag.
→ [`examples/stealth_payment.py`](examples/stealth_payment.py)

**Threshold custody.** Parties that hold Shamir shares of a `-pdn4` base derive shares of any
child key locally, with no interaction, and sign with an existing threshold ML-DSA protocol (Annex D).

## Install

Requires Python 3.14 or newer.

```sh
pip install "hd-ml-dsa @ git+https://github.com/hushfang-dev/hd-ml-dsa"
pip install "hd-ml-dsa[slhdsa] @ git+https://github.com/hushfang-dev/hd-ml-dsa"   # plus SLH-DSA leaves
```

Dependencies: [dilithium-py](https://github.com/GiacomoPope/dilithium-py) 1.5.1 (pinned: the
package uses its internal ExpandS, ExpandA and KeyGen_internal) and
[kyber-py](https://github.com/GiacomoPope/kyber-py) 1.2.0 for ML-KEM. SLH-DSA leaves use the
optional [slh-dsa](https://github.com/colinxu2020/slhdsa) package (LGPL-3.0-or-later).

## Quick start

```python
import hdmldsa

seed = bytes(range(64))  # test seed from spec section 13; never use it for keys
ident = "mldsa65-pd4"

# Signer: base of branch 0' under account m/44'/60'/0'
base = hdmldsa.Base.from_seed(seed, "m/44'/60'/0'", branch=0, identifier=ident)
mpk = base.mpk()  # confidential: it links every child of the branch

# Client: only the MPK, identifier and matrix context
pk = hdmldsa.child_public_key(mpk, ident, 5)

# Signer: child key 0'/5 and a signature (mode T4 for -pd4)
child = base.child(5)
assert child.public_key == pk
sig = child.sign(b"message")
assert hdmldsa.verify(ident, pk, b"message", sig)

# Hardened leaf m/44'/60'/0'/0'/0'
leaf_pk, leaf_sk = hdmldsa.mldsa_leaf(seed, hdmldsa.parse_path("m/44'/60'/0'/0'/0'"), "mldsa87")
```

```python
# Watch-only wallet (Annex E): descriptor plus the MPK as a separate object
afp = hdmldsa.account_fingerprint(seed)
desc = hdmldsa.descriptor(ident, afp, hdmldsa.parse_path("m/44'/60'/0'/0'"), mpk)
d = hdmldsa.parse_descriptor(desc)
d.check_mpk(mpk)  # SHA-256(MPK) == digest
watch = hdmldsa.MPK.decode(mpk, d.identifier, d.matrix_context)

# Stealth payment (Annex F)
node = hdmldsa.node_v2(seed, hdmldsa.parse_path("m/44'/60'/0'/1'"))
receiver = hdmldsa.StealthBase("mldsa65-pdn4s", node)
address = hdmldsa.StealthAddress.decode(receiver.address(), "mldsa65-pdn4s")
payment = hdmldsa.stealth_send(address)  # publish payment.ciphertext and .view_tag
key = receiver.child(payment.ciphertext, 0)
assert key.public_key == payment.public_keys[0]
```

Matrix contexts (§3.4) are passed as `matrix_context=b"..."`; the default is `b"HD-ML-DSA default"`.
Pools: `hdmldsa.Pool` on the Signer side, `hdmldsa.PoolMPK.decode` on the Client side.

## Specification

| Version | File | Status |
| --- | --- | --- |
| Draft 0.5 | [`spec/HD-ML-DSA-draft-0.5.md`](spec/HD-ML-DSA-draft-0.5.md) | current; adds §9.5 per-base budget, §12.6 loss table, Annexes D, E, F, A.5 |
| Draft 0.4 | [`spec/HD-ML-DSA-draft-0.4.md`](spec/HD-ML-DSA-draft-0.4.md) | superseded; keys, encodings and vectors unchanged in 0.5 |

The specification text is normative in English and licensed under CC BY 4.0.

A working paper that motivates the construction, compares it with DilithiumRKS and rML-DSA, and
reports pitfalls for signers: [`paper/HD-ML-DSA-paper-draft-3.md`](paper/HD-ML-DSA-paper-draft-3.md)
(Y. Perin, draft 3, not peer-reviewed).

## Security model and limits

The library implements what a conforming Signer and Client must check:

- full MPK, PoolMPK, descriptor and stealth address validation on decode (§5.3, §10.2, E.2, F.3);
- the fault checks of §9.4 before and after every signature: secret bound, rederivation of the
  public key from the Signer's own MPK or address, sign-then-verify;
- refusal to export a `-pd4` or `-pd4s` child secret key (§6.3);
- an in-memory signature budget per child and per base (§9.5), enforced on every release;
- every rejection case of §13.7 and §13.10.

Left to the deployment: persistent signature counts across processes and restarts (subclass
`SignatureBudget`), authenticated provisioning of MPKs and stealth addresses (§5.3, F.3), account
records (§3.2), BIP-39 mnemonic handling (§4.1), redundant evaluation of the rejection tests
against fault attacks (§9.4), and side-channel protection, which pure Python cannot provide.

Not implemented: the profiles of Drafts 0.2 and 0.3 (§8). Seed tree version 1 is supported for
hardened leaves, with the Draft 0.3 labels (`KRS2/...`, `KRS-2 seed`) that §4.3 keeps for those
accounts.

## Testing

```sh
uv run pytest        # or: pip install -e . pytest slh-dsa==0.2.5 && pytest
```

The tests reproduce every value of spec section 13: §13.1–13.6 from
[`hd-ml-dsa-0.4-vectors.json`](tests/vectors/hd-ml-dsa-0.4-vectors.json) (plus the SLH-DSA and
tree v1 rows of §13.2) and §13.8–13.10 from
[`hd-ml-dsa-0.5-vectors.json`](tests/vectors/hd-ml-dsa-0.5-vectors.json), check every rejection
case of §13.7 and §13.10, and run the examples. `tests/test_interop.py` checks signatures of
child, stealth and leaf keys with three verifiers that share no code with this library (OpenSSL
through `cryptography`, PQClean through `pqcrypto`, and pycryptodome); install them with
`uv sync --group interop`. CI runs all of them. `scripts/gen_vectors.py` and
`scripts/gen_vectors_05.py` regenerate both vector files byte for byte.

## Project layout

```
spec/        specification text (Markdown), CC BY 4.0
src/hdmldsa/ library
tests/       test-vector and rejection tests, vectors/ holds the JSON files
examples/    runnable end-to-end examples
docs/        related work
paper/       working paper (Markdown), CC BY 4.0
scripts/     vector generators
assets/      logo, banner, social preview
```

## Contributing, citing, license

- Contributions and reviews of the specification are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).
- Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).
- To cite this work, use [CITATION.cff](CITATION.cff) (GitHub shows a "Cite this repository" button).
- Changes are listed in [CHANGELOG.md](CHANGELOG.md).
- How this work relates to DilithiumRKS, rML-DSA and other constructions: [docs/related-work.md](docs/related-work.md).

Code: [Apache License 2.0](LICENSE). Specification text in `spec/` and the paper in `paper/`: [CC BY 4.0](paper/LICENSE).
