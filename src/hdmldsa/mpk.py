"""Identifiers, matrix seeds and the MPK encoding (spec 3.3, 3.4, 5.3)."""

import hashlib
from dataclasses import dataclass

from ._ring import T_POLY_BYTES, pack_t, unpack_t
from .constants import DEFAULT_MATRIX_CONTEXT, ML_DSA, PROFILES, PUBLIC_DERIVATION_PSETS
from .errors import HDMLDSAError

ID_BYTES = 16


@dataclass(frozen=True)
class Identifier:
    """A draft 0.4 public derivation identifier such as mldsa65-pd4."""

    pset: str
    profile: str

    @classmethod
    def parse(cls, text: str) -> Identifier:
        pset, sep, profile = text.partition("-")
        if not sep or pset not in ML_DSA:
            raise HDMLDSAError(f"unsupported identifier {text!r}")
        if profile not in PROFILES:
            raise HDMLDSAError(f"unsupported identifier {text!r}")
        if pset not in PUBLIC_DERIVATION_PSETS:
            raise HDMLDSAError(f"no draft 0.4 public derivation profile for {pset}")
        return cls(pset, profile)

    def __str__(self) -> str:
        return f"{self.pset}-{self.profile}"

    @property
    def alg(self):
        return ML_DSA[self.pset]

    def padded(self) -> bytes:
        return str(self).encode().ljust(ID_BYTES, b"\x00")


def as_identifier(identifier: str | Identifier) -> Identifier:
    return identifier if isinstance(identifier, Identifier) else Identifier.parse(identifier)


def check_matrix_context(ctx: bytes) -> None:
    if not 1 <= len(ctx) <= 255:
        raise HDMLDSAError("matrix context must be 1 to 255 bytes")


def matrix_seed(pset: str, matrix_context: bytes = DEFAULT_MATRIX_CONTEXT) -> bytes:
    """rhoA(pset, ctxA) = SHAKE256("HDMLDSA/matrix" || pset || 0x00 || byte(len) || ctxA, 32)."""
    check_matrix_context(matrix_context)
    data = b"HDMLDSA/matrix" + pset.encode() + b"\x00" + bytes([len(matrix_context)]) + matrix_context
    return hashlib.shake_256(data).digest(32)


def mpk_length(pset: str) -> int:
    return 85 + T_POLY_BYTES * ML_DSA[pset].k


@dataclass(frozen=True)
class MPK:
    """A validated base public key (rho, t, cc) with its identifier and matrix context."""

    identifier: Identifier
    matrix_context: bytes
    rho: bytes
    t: object  # dilithium-py vector, unrounded
    cc: bytes

    def encode(self) -> bytes:
        body = self.identifier.padded() + b"\x00" + self.rho + pack_t(self.t) + self.cc
        return body + hashlib.sha256(body).digest()[:4]

    @classmethod
    def decode(
        cls,
        data: bytes,
        identifier: str | Identifier,
        matrix_context: bytes = DEFAULT_MATRIX_CONTEXT,
    ) -> MPK:
        """Decode and fully validate an MPK as a Client must (spec 5.3).

        The identifier and matrix context are what the caller expects; the
        MPK is rejected if it was made for anything else.
        """
        ident = as_identifier(identifier)
        alg, kr = ident.alg, ident.alg.k
        if len(data) != mpk_length(ident.pset):
            raise HDMLDSAError("MPK length")
        body, check = data[:-4], data[-4:]
        if hashlib.sha256(body).digest()[:4] != check:
            raise HDMLDSAError("MPK checksum")
        if body[:ID_BYTES] != ident.padded():
            raise HDMLDSAError("MPK identifier or padding")
        if body[ID_BYTES] != 0:
            raise HDMLDSAError("MPK depth")
        rho = body[17:49]
        if rho != matrix_seed(ident.pset, matrix_context):
            raise HDMLDSAError("MPK matrix seed does not match the matrix context")
        t = unpack_t(alg, body[49 : 49 + T_POLY_BYTES * kr], kr)
        cc = body[49 + T_POLY_BYTES * kr :]
        return cls(ident, matrix_context, rho, t, cc)

    def child_public_key(self, index: int) -> bytes:
        """Child public key of a public index i (spec 5.5)."""
        from .derivation import child_public_key_from_mpk

        return child_public_key_from_mpk(self, index)
