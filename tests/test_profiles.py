import pytest
from conftest import branch, sha256

from hdmldsa import MPK, Base, child_public_key, verify

IDS = ["mldsa65-pd4", "mldsa65-pdn4", "mldsa87-pd4", "mldsa87-pdn4"]
MSG = b"HD-ML-DSA v0.4"
CTX_MSG, CTX, CTX_RND = b"context vector", b"HD-ML-DSA", bytes(range(32))


@pytest.fixture(scope="module", params=IDS)
def case(request, vectors):
    ident = request.param
    return ident, vectors["profiles"][ident], Base(ident, branch(0))


def test_mpk(case):
    ident, v, b0 = case
    assert len(b0.mpk()) == v["mpk 0'"]["len"]
    assert sha256(b0.mpk()) == v["mpk 0'"]["sha256"]
    assert sha256(Base(ident, branch(1)).mpk()) == v["mpk 1'"]


def test_mpk_roundtrip(case):
    ident, _, b0 = case
    assert MPK.decode(b0.mpk(), ident).encode() == b0.mpk()


@pytest.mark.parametrize("i", [0, 1, 2**31 - 1])
def test_child_public_keys(case, i):
    ident, v, b0 = case
    assert sha256(child_public_key(b0.mpk(), ident, i)) == v[f"pk 0'/{i}"]


def test_other_branch(case):
    ident, v, _ = case
    assert sha256(child_public_key(Base(ident, branch(1)).mpk(), ident, 0)) == v["pk 1'/0"]


def test_other_matrix_context(case):
    ident, v, _ = case
    bt = Base(ident, branch(0), matrix_context=b"test")
    assert sha256(child_public_key(bt.mpk(), ident, 0, matrix_context=b"test")) == v["pk 0'/0 ctx=test"]


def test_signer_and_client_agree(case):
    ident, _, b0 = case
    assert b0.child(0).public_key == child_public_key(b0.mpk(), ident, 0)


def test_child_secret_key(case):
    ident, v, b0 = case
    if ident.endswith("pdn4"):
        assert sha256(b0.child(0).secret_key()) == v["sk 0'/0"]


def test_signature_msg(case):
    ident, v, b0 = case
    child = b0.child(0)
    beta = child.identifier.alg.beta * (2 if ident.endswith("pd4") else 1)
    sig, iterations = child._sign(MSG, b"", bytes(32), beta, beta)
    assert sha256(sig) == v["sig 0'/0 msg"]["sha256"]
    assert iterations == v["sig 0'/0 msg"]["iterations"]
    # the public API, with the checks of 9.4, gives the same signature
    assert child.sign(MSG, rnd=bytes(32)) == sig
    assert verify(ident, child.public_key, MSG, sig)


def test_signature_ctx(case):
    ident, v, b0 = case
    child = b0.child(0)
    sig = child.sign(CTX_MSG, ctx=CTX, rnd=CTX_RND)
    assert sha256(sig) == v["sig 0'/0 ctx"]["sha256"]
    assert verify(ident, child.public_key, CTX_MSG, sig, CTX)
    assert not verify(ident, child.public_key, CTX_MSG, sig, b"")


def test_pdn4_matches_unmodified_signer(case):
    ident, _, b0 = case
    if ident.endswith("pdn4"):
        child = b0.child(0)
        alg = child.identifier.alg
        assert alg.sign(child.secret_key(), MSG, deterministic=True) == child.sign(MSG, rnd=bytes(32))


def test_random_signature_verifies(case):
    ident, _, b0 = case
    child = b0.child(7)
    sig = child.sign(b"fresh randomness")
    assert verify(ident, child.public_key, b"fresh randomness", sig)
