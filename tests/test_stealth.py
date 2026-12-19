"""Annex F vectors (spec 13.9) and stealth rejection cases (13.10)."""

import hashlib

import pytest
from conftest import branch, sha256

from hdmldsa import (
    MPK,
    Base,
    HDMLDSAError,
    StealthAddress,
    StealthBase,
    StealthIdentifier,
    stealth_send,
    verify,
)
from hdmldsa.derivation import child_public_key_from_mpk

IDS = ["mldsa65-pd4s", "mldsa65-pdn4s", "mldsa87-pd4s", "mldsa87-pdn4s"]
MSG = b"HD-ML-DSA v0.5"
M = bytes(32)


@pytest.fixture(scope="module", params=IDS)
def case(request, vectors05):
    ident = request.param
    base = StealthBase(ident, branch(0))
    address = StealthAddress.decode(base.address(), ident)
    return ident, vectors05["stealth"][ident], base, address, stealth_send(address, outputs=2, randomness=M)


def test_address(case):
    _, v, base, address, _ = case
    assert len(base.address()) == v["address"]["len"]
    assert sha256(base.address()) == v["address"]["sha256"]
    assert sha256(address.ek) == v["ek_sha256"]
    assert address.encode() == base.address()


def test_payment(case):
    _, v, _, _, pay = case
    assert sha256(pay.ciphertext) == v["ct_sha256"]
    assert pay.view_tag.hex() == v["view_tag"]
    assert [sha256(pk) for pk in pay.public_keys] == [v["pk 0"], v["pk 1"]]


def test_receiver_derives_the_same_keys(case):
    _, _, base, _, pay = case
    assert base.matches_tag(pay.ciphertext, pay.view_tag)
    for j, pk in enumerate(pay.public_keys):
        assert base.child(pay.ciphertext, j).public_key == pk


def test_secret_key_and_signature(case):
    ident, v, base, _, pay = case
    child = base.child(pay.ciphertext, 0)
    if ident.endswith("pdn4s"):
        assert sha256(child.secret_key()) == v["sk 0"]
    else:
        with pytest.raises(HDMLDSAError):
            child.secret_key()
    beta = child.alg.beta * (2 if child.profile == "pd4" else 1)
    sig, iterations = child._sign(MSG, b"", bytes(32), beta, beta)
    assert sha256(sig) == v["sig 0 msg"]["sha256"]
    assert iterations == v["sig 0 msg"]["iterations"]
    assert child.sign(MSG, rnd=bytes(32)) == sig
    assert verify(ident, child.public_key, MSG, sig)
    if ident.endswith("pdn4s"):
        assert child.alg.sign(child.secret_key(), MSG, deterministic=True) == sig


def test_stealth_key_differs_from_public_derivation(case):
    ident, _, _, _, pay = case
    plain = ident[:-1]
    mpk = MPK.decode(Base(plain, branch(0)).mpk(), plain)
    assert pay.public_keys[0] != child_public_key_from_mpk(mpk, 0)


def test_fresh_randomness_round_trip():
    base = StealthBase("mldsa65-pdn4s", branch(1))
    pay = stealth_send(StealthAddress.decode(base.address(), "mldsa65-pdn4s"))
    child = base.child(pay.ciphertext, 0)
    assert child.public_key == pay.public_keys[0]
    assert verify("mldsa65", child.public_key, b"m", child.sign(b"m"))


# ------------------------------------------------------------------ rejections
@pytest.fixture(scope="module")
def pd4s():
    base = StealthBase("mldsa65-pd4s", branch(0))
    return base, base.address()


def _fix(body: bytes) -> bytes:
    return body + hashlib.sha256(body).digest()[:4]


def test_rejects_short_address(pd4s):
    with pytest.raises(HDMLDSAError, match="length"):
        StealthAddress.decode(pd4s[1][:-1], "mldsa65-pd4s")


def test_rejects_checksum_bit(pd4s):
    sma = pd4s[1]
    with pytest.raises(HDMLDSAError, match="checksum"):
        StealthAddress.decode(sma[:-1] + bytes([sma[-1] ^ 1]), "mldsa65-pd4s")


def test_rejects_other_identifier(pd4s):
    with pytest.raises(HDMLDSAError, match="identifier"):
        StealthAddress.decode(pd4s[1], "mldsa65-pdn4s")


def test_rejects_other_matrix_context(pd4s):
    with pytest.raises(HDMLDSAError, match="matrix"):
        StealthAddress.decode(pd4s[1], "mldsa65-pd4s", b"test")


def test_rejects_kem_coefficient(pd4s):
    x = bytearray(pd4s[1])
    off = 16 + 32 + 736 * 6
    x[off] = 0xFF
    x[off + 1] |= 0x0F  # first 12-bit coefficient = 4095
    with pytest.raises(HDMLDSAError, match="ML-KEM"):
        StealthAddress.decode(_fix(bytes(x[:-4])), "mldsa65-pd4s")


def test_rejects_output_index_2_31(pd4s):
    address = StealthAddress.decode(pd4s[1], "mldsa65-pd4s")
    with pytest.raises(HDMLDSAError):
        address.output_public_key(bytes(32), 2**31)


def test_rejects_mldsa44():
    with pytest.raises(HDMLDSAError):
        StealthIdentifier.parse("mldsa44-pd4s")


def test_tampered_ciphertext_gives_unrelated_key(pd4s):
    base, sma = pd4s
    pay = stealth_send(StealthAddress.decode(sma, "mldsa65-pd4s"), randomness=M)
    ct = bytes([pay.ciphertext[0] ^ 1]) + pay.ciphertext[1:]
    assert base.child(ct, 0).public_key != pay.public_keys[0]
