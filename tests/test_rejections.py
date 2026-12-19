"""The 15 rejection cases of spec 13.7."""

import hashlib

import pytest
from conftest import ACCOUNT, SEED, branch

from hdmldsa import MPK, Base, HDMLDSAError, child_public_key, child_v2, hardened, master_v2, matrix_seed
from hdmldsa.constants import Q

IDENT = "mldsa65-pd4"


@pytest.fixture(scope="module")
def base():
    return Base(IDENT, branch(0))


def _fix(body: bytes) -> bytes:
    return body + hashlib.sha256(body).digest()[:4]


def test_tree_v2_index_below_2_31():
    with pytest.raises(HDMLDSAError):
        child_v2(master_v2(SEED), 5)


def test_seed_of_31_bytes():
    with pytest.raises(HDMLDSAError):
        master_v2(bytes(31))


def test_public_index_2_31(base):
    with pytest.raises(HDMLDSAError):
        child_public_key(base.mpk(), IDENT, 2**31)
    with pytest.raises(HDMLDSAError):
        base.child(2**31)


def test_mpk_one_byte_short(base):
    with pytest.raises(HDMLDSAError, match="length"):
        MPK.decode(base.mpk()[:-1], IDENT)


def test_mpk_checksum_bit(base):
    mpk = base.mpk()
    with pytest.raises(HDMLDSAError, match="checksum"):
        MPK.decode(mpk[:-1] + bytes([mpk[-1] ^ 1]), IDENT)


def test_mpk_other_identifier(base):
    with pytest.raises(HDMLDSAError, match="identifier"):
        MPK.decode(base.mpk(), "mldsa65-pdn4")


def test_mpk_padding(base):
    mpk = base.mpk()
    with pytest.raises(HDMLDSAError, match="padding"):
        MPK.decode(_fix(mpk[:15] + b"x" + mpk[16:-4]), IDENT)


def test_mpk_depth(base):
    mpk = base.mpk()
    with pytest.raises(HDMLDSAError, match="depth"):
        MPK.decode(_fix(mpk[:16] + b"\x01" + mpk[17:-4]), IDENT)


def test_mpk_other_matrix_context(base):
    with pytest.raises(HDMLDSAError, match="matrix"):
        MPK.decode(base.mpk(), IDENT, b"other")


def test_t_field_equal_to_q(base):
    mpk = base.mpk()
    # First 23-bit field := q. Keep the top bit of byte 51, which belongs to the next field.
    first = int.from_bytes(mpk[49:52], "little")
    patched = (first & ~((1 << 23) - 1)) | Q
    with pytest.raises(HDMLDSAError, match="out of range"):
        MPK.decode(_fix(mpk[:49] + patched.to_bytes(3, "little") + mpk[52:-4]), IDENT)


def test_empty_matrix_context():
    with pytest.raises(HDMLDSAError):
        matrix_seed("mldsa65", b"")


def test_matrix_context_of_256_bytes():
    with pytest.raises(HDMLDSAError):
        matrix_seed("mldsa65", bytes(256))


def test_mldsa44_public_derivation():
    with pytest.raises(HDMLDSAError):
        Base("mldsa44-pd4", branch(0))


def test_signing_context_of_256_bytes(base):
    with pytest.raises(HDMLDSAError):
        base.child(0).sign(b"m", ctx=bytes(256))


def test_pd4_secret_export(base):
    with pytest.raises(HDMLDSAError):
        base.child(0).secret_key()


def test_from_seed_matches_branch_node(base):
    assert Base.from_seed(SEED, "m/44'/60'/0'", 0, IDENT).mpk() == base.mpk()
    assert Base.from_seed(SEED, hardened(*ACCOUNT), 0, IDENT).mpk() == base.mpk()
