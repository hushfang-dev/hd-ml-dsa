import hashlib

import pytest
from conftest import branch, sha256

from hdmldsa import HDMLDSAError, Pool, PoolMPK

CASES = [("mldsa65-pd4", 4), ("mldsa65-pd4", 2), ("mldsa65-pdn4", 4), ("mldsa87-pd4", 4), ("mldsa87-pdn4", 4)]


@pytest.mark.slow
@pytest.mark.parametrize(("ident", "j"), CASES)
def test_pool_vectors(vectors, ident, j):
    v = vectors["pools"][f"{ident} J={j}"]
    pool = Pool(ident, branch(0), j)
    blob = pool.encode()
    assert pool.cc_pool.hex() == v["ccP"]
    assert len(blob) == v["pool_len"]
    assert sha256(blob) == v["pool_sha256"]
    client = PoolMPK.decode(blob, ident)
    for i in (0, 77):
        assert pool.member_index(i) == client.member_index(i) == v[f"index {i}"]["member"]
        assert sha256(client.child_public_key(i)) == v[f"index {i}"]["pk_sha256"]
    assert pool.child(77).public_key == client.child_public_key(77)


@pytest.fixture(scope="module")
def pool2():
    pool = Pool("mldsa65-pdn4", branch(0), 2)
    return pool, pool.encode()


def _fix(body: bytes) -> bytes:
    return body + hashlib.sha256(body).digest()[:4]


def test_pool_rejects(pool2):
    _, blob = pool2
    body = blob[:-4]
    bad = {
        "magic": _fix(b"HDMLPOL2" + body[8:]),
        "length": blob[:-1],
        "checksum": blob[:-1] + bytes([blob[-1] ^ 1]),
        "J=1": _fix(body[:8] + (1).to_bytes(4, "big") + body[12:]),
        # a broken member that the index may never select still rejects the pool
        "member": _fix(body[:-1] + bytes([body[-1] ^ 1])),
    }
    for why, data in bad.items():
        with pytest.raises(HDMLDSAError):
            PoolMPK.decode(data, "mldsa65-pdn4")
        assert why
    with pytest.raises(HDMLDSAError):
        PoolMPK.decode(blob, "mldsa65-pd4")
    with pytest.raises(HDMLDSAError):
        PoolMPK.decode(blob, "mldsa65-pdn4", matrix_context=b"other")


@pytest.mark.parametrize("j", [1, 65537])
def test_pool_size_range(j):
    with pytest.raises(HDMLDSAError):
        Pool("mldsa65-pd4", branch(0), j)
