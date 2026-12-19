"""Share-level derivation (Annex D.2, spec 13.10) with a Shamir test sharing over Z_q."""

import hashlib

import pytest
from conftest import branch, sha256

from hdmldsa import MPK, Base, child_shifts, shift_share
from hdmldsa._ring import centered, polys, vector
from hdmldsa.constants import Q


def _lists(v):
    return [[c % Q for c in p.coeffs] for p in polys(v)]


def shamir_split(v, t, n, seed):
    """t-of-n Shamir sharing of every coefficient; party x = 1..n. Test randomness only."""
    src = _lists(v)
    shares = {x: [[0] * 256 for _ in src] for x in range(1, n + 1)}
    for pi, poly in enumerate(src):
        for ci, c in enumerate(poly):
            st = hashlib.shake_256(seed + pi.to_bytes(4, "big") + ci.to_bytes(4, "big")).digest(8 * (t - 1))
            coefs = [c] + [int.from_bytes(st[8 * k : 8 * k + 8], "big") % Q for k in range(t - 1)]
            for x in shares:
                shares[x][pi][ci] = sum(a * pow(x, k, Q) for k, a in enumerate(coefs)) % Q
    return shares


def shamir_combine(alg, shares):
    out = None
    for x in shares:
        lam = 1
        for y in shares:
            if y != x:
                lam = lam * y * pow(y - x, -1, Q) % Q
        part = [[lam * c % Q for c in p] for p in shares[x]]
        if out is None:
            out = part
        else:
            out = [
                [(a + b) % Q for a, b in zip(pa, pb, strict=True)] for pa, pb in zip(out, part, strict=True)
            ]
    return vector(alg, [[centered(c) for c in p] for p in out])


@pytest.mark.slow
@pytest.mark.parametrize(
    ("ident", "t", "n", "parties"),
    [("mldsa65-pdn4", 2, 3, (1, 3)), ("mldsa87-pdn4", 3, 5, (2, 4, 5)), ("mldsa65-pd4", 2, 3, (2, 3))],
)
def test_share_level_derivation(vectors05, ident, t, n, parties):
    v = vectors05["shares"][f"{ident} {t}-of-{n}"]
    assert list(parties) == v["parties"]
    base = Base(ident, branch(0))
    r1, r2 = child_shifts(MPK.decode(base.mpk(), ident), 0)
    sh1 = shamir_split(base._s1, t, n, b"HD-ML-DSA test sharing s1")
    sh2 = shamir_split(base._s2, t, n, b"HD-ML-DSA test sharing s2")
    c1 = shamir_combine(base.identifier.alg, {x: shift_share(sh1[x], r1) for x in parties})
    c2 = shamir_combine(base.identifier.alg, {x: shift_share(sh2[x], r2) for x in parties})
    child = base.child(0)
    assert c1 == child._s1 and c2 == child._s2
    if ident.endswith("pdn4"):
        assert sha256(child.secret_key()) == v["sk 0'/0"]
