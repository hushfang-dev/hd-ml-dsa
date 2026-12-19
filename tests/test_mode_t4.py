import pytest
from conftest import branch, sha256

from hdmldsa import Base, verify


@pytest.mark.slow
@pytest.mark.parametrize("pset", ["mldsa65", "mldsa87"])
def test_mode_t4_bounds(vectors, pset):
    """Spec 13.5: only beta4 in both tests gives the correct signature."""
    v = vectors["mode_t4"][pset]
    child = Base(f"{pset}-pd4", branch(0)).child(0)
    beta = child.identifier.alg.beta
    b4 = 2 * beta
    msg = v["message"].encode()
    variants = {
        "correct": (b4, b4),
        "unmodified": (beta, beta),
        "z_only": (b4, beta),
        "lowbits_only": (beta, b4),
    }
    for name, (bz, br) in variants.items():
        sig, iterations = child._sign(msg, b"", bytes(32), bz, br)
        assert sha256(sig) == v[name], name
        assert verify(pset, child.public_key, msg, sig)
        if name == "correct":
            assert iterations == v["iterations"]
            assert child.sign(msg, rnd=bytes(32)) == sig
