"""Hardened leaf keys (spec 4.4).

xi = SHAKE256(prefix || "leaf" || alg || 0x00 || Key(N), n)

prefix is "HDMLDSA/" on seed tree version 2. Accounts on tree version 1 keep
the Draft 0.3 label "KRS2/" (spec 4.3), so their keys do not change.
"""

import hashlib
from collections.abc import Iterable

from .constants import ML_DSA
from .errors import HDMLDSAError
from .tree import leaf_node_key

_LEAF_LABEL = {2: b"HDMLDSA/leaf", 1: b"KRS2/leaf"}


def _xi(alg: str, seed: bytes, path: Iterable[int], tree_version: int, n: int) -> bytes:
    key = leaf_node_key(seed, path, tree_version)
    return hashlib.shake_256(_LEAF_LABEL[tree_version] + alg.encode() + b"\x00" + key).digest(n)


def mldsa_leaf(seed: bytes, path: Iterable[int], pset: str, tree_version: int = 2) -> tuple[bytes, bytes]:
    """ML-DSA key pair (pk, sk) of a hardened path: KeyGen_internal(xi)."""
    if pset not in ML_DSA:
        raise HDMLDSAError(f"unknown ML-DSA parameter set {pset!r}")
    xi = _xi(pset, seed, path, tree_version, 32)
    return ML_DSA[pset]._keygen_internal(xi)


def slhdsa_leaf(
    seed: bytes, path: Iterable[int], identifier: str, tree_version: int = 2
) -> tuple[bytes, bytes]:
    """SLH-DSA key pair (pk, sk) of a hardened path (slh_keygen_internal).

    identifier is "slhdsa-<name>", for example "slhdsa-sha2-128s". Needs the
    optional dependency: pip install "hd-ml-dsa[slhdsa]".
    """
    try:
        from slhdsa.lowlevel import parameters
        from slhdsa.lowlevel.addresses import Address
        from slhdsa.lowlevel.xmss import XMSS
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise ImportError('SLH-DSA leaves need the extra: pip install "hd-ml-dsa[slhdsa]"') from exc

    if not identifier.startswith("slhdsa-"):
        raise HDMLDSAError(f"not an SLH-DSA identifier: {identifier!r}")
    par = getattr(parameters, identifier[len("slhdsa-") :].replace("-", "_"), None)
    if par is None or not hasattr(par, "n"):
        raise HDMLDSAError(f"unknown SLH-DSA parameter set {identifier!r}")
    n = par.n
    xi = _xi(identifier, seed, path, tree_version, 3 * n)
    sk_seed, sk_prf, pk_seed = xi[:n], xi[n : 2 * n], xi[2 * n :]
    root = XMSS(par).node(sk_seed, 0, par.h_m, pk_seed, Address(par.d - 1, 0))
    return pk_seed + root, sk_seed + sk_prf + pk_seed + root
