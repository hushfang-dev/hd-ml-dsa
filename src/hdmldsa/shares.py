"""Share-level derivation for threshold custody (spec Annex D.2).

Every party computes the public shifts (r1, r2) of a child from the MPK and
adds them to its share of the base secret. For Shamir sharing every party adds
the full shift; for additive sharing only one party does. This module works on
coefficient lists modulo q, the form a sharing over Z_q uses.
"""

from ._ring import polys
from .constants import Q
from .derivation import shifts
from .mpk import MPK

CoeffLists = list[list[int]]


def _lists(v) -> CoeffLists:
    return [[c % Q for c in p.coeffs] for p in polys(v)]


def child_shifts(mpk: MPK, index: int) -> tuple[CoeffLists, CoeffLists]:
    """(r1, r2) of child index i as coefficient lists mod q (5.5)."""
    r1, r2 = shifts(mpk, index)
    return _lists(r1), _lists(r2)


def shift_share(share: CoeffLists, shift: CoeffLists) -> CoeffLists:
    """[s']_j = [s]_j + r, coefficient-wise mod q."""
    if len(share) != len(shift):
        raise ValueError("share and shift have different lengths")
    return [[(a + b) % Q for a, b in zip(pa, pb, strict=True)] for pa, pb in zip(share, shift, strict=True)]
