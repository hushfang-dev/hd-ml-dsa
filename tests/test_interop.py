"""Signatures of derived keys checked by independent ML-DSA verifiers.

The claim of the specification is that child keys of public derivation are ordinary FIPS 204 keys
and that their signatures pass the unmodified ML-DSA verifier. These tests check signatures made
by this library with verifiers that share no code with it:

- OpenSSL, through the ``cryptography`` package;
- PQClean, through the ``pqcrypto`` package;
- pycryptodome's own C implementation.

Each case also runs negative controls (other message, one flipped signature bit, the public key of
a sibling), which every verifier must reject. A verifier that is not installed is skipped; install
them with ``uv sync --group interop``.
"""

import hashlib

import pytest

import hdmldsa

SEED = bytes(range(64))
ACCOUNT = "m/44'/60'/0'"
SIGS_PER_KEY = 3


def _openssl(pset):
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    cls = {
        "mldsa44": mldsa.MLDSA44PublicKey,
        "mldsa65": mldsa.MLDSA65PublicKey,
        "mldsa87": mldsa.MLDSA87PublicKey,
    }[pset]

    def verify(pk, msg, sig):
        try:
            cls.from_public_bytes(pk).verify(sig, msg)
        except Exception:
            return False
        return True

    return verify


def _pqclean(pset):
    import importlib

    pytest.importorskip("pqcrypto")
    mod = importlib.import_module("pqcrypto.sign.ml_dsa_" + pset[-2:])

    def verify(pk, msg, sig):
        try:
            mod.verify(pk, msg, sig)
        except Exception:
            return False
        return True

    return verify


def _pycryptodome(pset):
    MLDSA = pytest.importorskip("Crypto.PublicKey.MLDSA")
    from Crypto.Signature import mldsa

    param = {"mldsa44": MLDSA.ML_DSA_44, "mldsa65": MLDSA.ML_DSA_65, "mldsa87": MLDSA.ML_DSA_87}[pset]

    def verify(pk, msg, sig):
        try:
            mldsa.new(MLDSA.construct(param_set=param, pk=pk)).verify(msg, sig)
        except Exception:
            return False
        return True

    return verify


VERIFIERS = {"openssl": _openssl, "pqclean": _pqclean, "pycryptodome": _pycryptodome}


def _msg(*parts) -> bytes:
    return hashlib.sha256(repr(parts).encode()).digest()


def _check(verifier, pset, sign, pk, sibling_pk, label):
    verify = VERIFIERS[verifier](pset)
    for n in range(SIGS_PER_KEY):
        msg = _msg(label, n)
        sig = sign(msg)
        assert verify(pk, msg, sig), f"{verifier} rejected a valid signature ({label}, {n})"
        flipped = bytearray(sig)
        flipped[(17 * n + 5) % len(sig)] ^= 1 << (n % 8)
        assert not verify(pk, msg + b"!", sig)
        assert not verify(pk, msg, bytes(flipped))
        assert not verify(sibling_pk, msg, sig)


@pytest.mark.parametrize("verifier", VERIFIERS)
@pytest.mark.parametrize("ident", ["mldsa65-pd4", "mldsa65-pdn4", "mldsa87-pd4", "mldsa87-pdn4"])
def test_public_derivation_children(verifier, ident):
    base = hdmldsa.Base.from_seed(SEED, ACCOUNT, branch=0, identifier=ident)
    child, sibling = base.child(7), base.child(8)
    # The Client side derives the same key from the MPK alone.
    assert hdmldsa.child_public_key(base.mpk(), ident, 7) == child.public_key
    _check(verifier, ident.split("-")[0], child.sign, child.public_key, sibling.public_key, ident)


@pytest.mark.parametrize("verifier", VERIFIERS)
@pytest.mark.parametrize("ident", ["mldsa65-pd4s", "mldsa65-pdn4s"])
def test_stealth_children(verifier, ident):
    node = hdmldsa.node_v2(SEED, hdmldsa.parse_path(ACCOUNT + "/1'"))
    receiver = hdmldsa.StealthBase(ident, node)
    address = hdmldsa.StealthAddress.decode(receiver.address(), ident)
    payment = hdmldsa.stealth_send(address, outputs=2, randomness=bytes(range(32)))
    key = receiver.child(payment.ciphertext, 0)
    assert key.public_key == payment.public_keys[0]
    _check(verifier, ident.split("-")[0], key.sign, key.public_key, payment.public_keys[1], ident)


@pytest.mark.parametrize("verifier", VERIFIERS)
@pytest.mark.parametrize("pset", ["mldsa44", "mldsa65", "mldsa87"])
def test_hardened_leaves(verifier, pset):
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

    scheme = {"mldsa44": ML_DSA_44, "mldsa65": ML_DSA_65, "mldsa87": ML_DSA_87}[pset]
    pk, sk = hdmldsa.mldsa_leaf(SEED, hdmldsa.parse_path(ACCOUNT + "/0'/0'"), pset)
    sibling_pk, _ = hdmldsa.mldsa_leaf(SEED, hdmldsa.parse_path(ACCOUNT + "/0'/1'"), pset)
    _check(verifier, pset, lambda m: scheme.sign(sk, m), pk, sibling_pk, pset)
