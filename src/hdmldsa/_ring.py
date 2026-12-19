"""Polynomial helpers on top of dilithium-py (internal)."""

import hashlib
from collections.abc import Iterator

from .constants import Q
from .errors import HDMLDSAError

T_POLY_BYTES = 736  # 256 coefficients * 23 bits / 8


def centered(c: int) -> int:
    c %= Q
    return c - Q if c > Q // 2 else c


def polys(v) -> list:
    return [p for row in v.rows() for p in row]


def inf_norm(v) -> int:
    return max(abs(centered(c)) for p in polys(v) for c in p.coeffs)


def vector(alg, coeff_lists: list[list[int]]):
    return alg.M.vector([alg.R([c % Q for c in lst]) for lst in coeff_lists])


def pack_t(t) -> bytes:
    """PackT (spec 5.3): SimpleBitPack with 23-bit little-endian fields."""
    out = bytearray()
    for p in polys(t):
        acc = 0
        for c in reversed(p.coeffs):
            acc = (acc << 23) | (c % Q)
        out += acc.to_bytes(T_POLY_BYTES, "little")
    return bytes(out)


def unpack_t(alg, data: bytes, kr: int):
    """Inverse of pack_t; rejects any 23-bit field >= q."""
    if len(data) != T_POLY_BYTES * kr:
        raise HDMLDSAError("packed t has the wrong length")
    lists = []
    for j in range(kr):
        acc = int.from_bytes(data[T_POLY_BYTES * j : T_POLY_BYTES * (j + 1)], "little")
        lst = []
        for _ in range(256):
            c = acc & ((1 << 23) - 1)
            if c >= Q:
                raise HDMLDSAError("coefficient of t out of range")
            lst.append(c)
            acc >>= 23
        lists.append(lst)
    return alg.M.vector([alg.R(lst) for lst in lists])


def _xof_stream(data: bytes) -> Iterator[int]:
    """Bytes of SHAKE256(data), produced lazily."""
    length, pos = 512, 0
    while True:
        buf = hashlib.shake_256(data).digest(length)
        while pos < length:
            yield buf[pos]
            pos += 1
        length *= 2


def narrow(seed: bytes, e: int, n: int) -> list[list[int]]:
    """Narrow(seed, e, n) of spec 5.4: n polynomials, coefficients uniform in [-e, e]."""
    m = 2 * e + 1
    limit = 256 - (256 % m)
    out = []
    for j in range(n):
        coeffs: list[int] = []
        for b in _xof_stream(seed + bytes([j])):
            if b < limit:
                coeffs.append(e - (b % m))
                if len(coeffs) == 256:
                    break
        out.append(coeffs)
    return out
