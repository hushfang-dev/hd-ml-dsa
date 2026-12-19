"""Key pool, version 3 (spec section 10)."""

import hashlib
import struct
from dataclasses import dataclass

from .constants import DEFAULT_MATRIX_CONTEXT, POOL_J_MAX, POOL_J_MIN
from .derivation import Base, ChildKey
from .errors import HDMLDSAError
from .mpk import MPK, Identifier, as_identifier, mpk_length

MAGIC = b"HDMLPOL3"


def _shake(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def _ser32(i: int) -> bytes:
    return struct.pack(">I", i)


def _check_j(j: int) -> None:
    if not POOL_J_MIN <= j <= POOL_J_MAX:
        raise HDMLDSAError("pool size J must satisfy 2 <= J <= 65536")


def pool_map(cc_pool: bytes, index: int, j: int) -> int:
    """map(i) = int_be(SHAKE256("HDMLDSA/pool3/map" || ccP || ser32(i), 8)) mod J."""
    return int.from_bytes(_shake(b"HDMLDSA/pool3/map" + cc_pool + _ser32(index), 8), "big") % j


class Pool:
    """Signer side: J member bases derived from a branch node (spec 10.1)."""

    def __init__(
        self,
        identifier: str | Identifier,
        branch_node: bytes,
        j: int,
        matrix_context: bytes = DEFAULT_MATRIX_CONTEXT,
    ):
        ident = as_identifier(identifier)
        _check_j(j)
        if len(branch_node) != 64:
            raise HDMLDSAError("branch node must be 64 bytes")
        pre = str(ident).encode() + b"\x00" + _ser32(j)
        self.identifier, self.j = ident, j
        self.cc_pool = _shake(b"HDMLDSA/pool3/cc" + pre + branch_node, 32)
        self.members = [
            Base(ident, _shake(b"HDMLDSA/pool3/node" + pre + _ser32(b) + branch_node, 64), matrix_context)
            for b in range(j)
        ]

    def encode(self) -> bytes:
        """PoolMPK = body || SHA-256(body)[0:4]."""
        body = MAGIC + _ser32(self.j) + self.cc_pool + b"".join(m.mpk() for m in self.members)
        return body + hashlib.sha256(body).digest()[:4]

    def member_index(self, index: int) -> int:
        return pool_map(self.cc_pool, index, self.j)

    def child(self, index: int) -> ChildKey:
        return self.members[self.member_index(index)].child(index)


@dataclass(frozen=True)
class PoolMPK:
    """Client side: a validated PoolMPK (spec 10.2)."""

    identifier: Identifier
    j: int
    cc_pool: bytes
    members: tuple[MPK, ...]

    @classmethod
    def decode(
        cls,
        data: bytes,
        identifier: str | Identifier,
        matrix_context: bytes = DEFAULT_MATRIX_CONTEXT,
    ) -> PoolMPK:
        ident = as_identifier(identifier)
        if len(data) < 48 or data[:8] != MAGIC:
            raise HDMLDSAError("PoolMPK magic")
        j = int.from_bytes(data[8:12], "big")
        _check_j(j)
        size = mpk_length(ident.pset)
        if len(data) != 48 + j * size:
            raise HDMLDSAError("PoolMPK length")
        body, check = data[:-4], data[-4:]
        if hashlib.sha256(body).digest()[:4] != check:
            raise HDMLDSAError("PoolMPK checksum")
        cc_pool = body[12:44]
        members = tuple(
            MPK.decode(body[44 + b * size : 44 + (b + 1) * size], ident, matrix_context) for b in range(j)
        )
        return cls(ident, j, cc_pool, members)

    def member_index(self, index: int) -> int:
        return pool_map(self.cc_pool, index, self.j)

    def child_public_key(self, index: int) -> bytes:
        return self.members[self.member_index(index)].child_public_key(index)
