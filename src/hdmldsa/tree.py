"""Seed trees (spec section 4).

Tree version 2 (4.2) is the SLIP-21 construction and the only tree for new
accounts. Tree version 1 (4.3) is the SLIP-10 style tree of Draft 0.3, kept so
that accounts created under Draft 0.3 or earlier can be recovered.
"""

import hashlib
import hmac
import struct
from collections.abc import Iterable

from .constants import HARDENED
from .errors import HDMLDSAError

MIN_SEED_BYTES = 32


def _ser32(i: int) -> bytes:
    return struct.pack(">I", i)


def _check_seed(seed: bytes) -> None:
    if len(seed) < MIN_SEED_BYTES:
        raise HDMLDSAError("seed shorter than 32 bytes")


def _check_hardened(j: int) -> None:
    if not HARDENED <= j < (1 << 32):
        raise HDMLDSAError("seed tree nodes take hardened indices only (2^31 <= j < 2^32)")


# ------------------------------------------------------------------ version 2
def master_v2(seed: bytes) -> bytes:
    """N_m = HMAC-SHA512(key = "HD-ML-DSA tree v2", data = S). Returns 64 bytes."""
    _check_seed(seed)
    return hmac.new(b"HD-ML-DSA tree v2", seed, hashlib.sha512).digest()


def child_v2(node: bytes, j: int) -> bytes:
    """CKD2(N, j) = HMAC-SHA512(key = N[0:32], data = 0x00 || ser32(j))."""
    if len(node) != 64:
        raise HDMLDSAError("tree v2 node must be 64 bytes")
    _check_hardened(j)
    return hmac.new(node[:32], b"\x00" + _ser32(j), hashlib.sha512).digest()


def node_v2(seed: bytes, path: Iterable[int]) -> bytes:
    """Node of a hardened path in tree version 2 (64 bytes)."""
    node = master_v2(seed)
    for j in path:
        node = child_v2(node, j)
    return node


def node_key(node: bytes) -> bytes:
    """Key(N) = N[32:64] for a tree version 2 node."""
    if len(node) != 64:
        raise HDMLDSAError("tree v2 node must be 64 bytes")
    return node[32:64]


# ------------------------------------------------------------------ version 1
def node_key_v1(seed: bytes, path: Iterable[int]) -> bytes:
    """Node key k of a hardened path in tree version 1 (Draft 0.3, 4.2-4.3).

    master: I = HMAC-SHA512("KRS-2 seed", S), (k, c) = (I[0:32], I[32:64])
    child:  I = HMAC-SHA512(c, 0x00 || k || ser32(j))
    """
    _check_seed(seed)
    i = hmac.new(b"KRS-2 seed", seed, hashlib.sha512).digest()
    k, c = i[:32], i[32:]
    for j in path:
        _check_hardened(j)
        i = hmac.new(c, b"\x00" + k + _ser32(j), hashlib.sha512).digest()
        k, c = i[:32], i[32:]
    return k


def leaf_node_key(seed: bytes, path: Iterable[int], tree_version: int = 2) -> bytes:
    """Key(N) of the last node of a path, in the given tree version."""
    if tree_version == 2:
        return node_key(node_v2(seed, path))
    if tree_version == 1:
        return node_key_v1(seed, path)
    raise HDMLDSAError(f"unsupported seed tree version {tree_version}")
