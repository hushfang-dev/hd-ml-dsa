"""Public derivation for ML-DSA: bases, the public step and child keys.

Spec sections 5 (common elements), 6 (-pd4) and 7 (-pdn4).
"""

import hashlib
import os
import struct
from functools import lru_cache

from ._ring import inf_norm, narrow, pack_t, vector
from .budget import SignatureBudget
from .constants import DEFAULT_MATRIX_CONTEXT, HARDENED, ML_DSA
from .errors import FaultCheckError, HDMLDSAError
from .mpk import MPK, Identifier, as_identifier, matrix_seed
from .path import hardened, parse_path
from .signing import sign_internal
from .tree import node_key, node_v2


def _shake(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


@lru_cache(maxsize=16)
def _matrix(pset: str, rho: bytes):
    return ML_DSA[pset]._expand_matrix_from_seed(rho)


def _times_a(pset: str, rho: bytes, v):
    """A*v = NTT^-1(A_hat o NTT(v))."""
    return (_matrix(pset, rho) @ v.to_ntt()).from_ntt()


def _check_index(i: int) -> None:
    if not 0 <= i < HARDENED:
        raise HDMLDSAError("public index must satisfy 0 <= i < 2^31")


def shifts_from_x(alg, profile: str, x: bytes):
    """(r1, r2) from a 64-byte X with the sampler of profile pd4 (6.2) or pdn4 (7.2)."""
    if profile == "pd4":
        return alg._expand_vector_from_seed(x)  # FIPS 204 ExpandS(X)
    r1 = vector(alg, narrow(b"HDMLDSA/pdn4/r1" + x[:32], 1, alg.l))
    r2 = vector(alg, narrow(b"HDMLDSA/pdn4/r2" + x[32:], 1, alg.k))
    return r1, r2


def base_secret(alg, profile: str, rho_s: bytes):
    """(s1, s2) of a base from rho_s: ExpandS for pd4 (6.1), Narrow(eta-1) for pdn4 (7.1)."""
    if profile == "pd4":
        return alg._expand_vector_from_seed(rho_s)
    e = alg.eta - 1
    s1 = vector(alg, narrow(b"HDMLDSA/pdn4/s1" + rho_s, e, alg.l))
    s2 = vector(alg, narrow(b"HDMLDSA/pdn4/s2" + rho_s, e, alg.k))
    return s1, s2


def shifts(mpk: MPK, index: int):
    """(r1, r2) of the public step for index i (spec 5.5, 6.2, 7.2)."""
    _check_index(index)
    ident = mpk.identifier
    label = f"HDMLDSA/{ident.profile}/ckd".encode()
    x = _shake(label + mpk.cc + _shake(mpk.rho + pack_t(mpk.t), 64) + struct.pack(">I", index), 64)
    return shifts_from_x(ident.alg, ident.profile, x)


def shifted_public_key(pset: str, rho: bytes, t, r1, r2) -> bytes:
    """pkEncode(rho, Power2Round(t + A*r1 + r2).t1)."""
    alg = ML_DSA[pset]
    t1, _ = (t + _times_a(pset, rho, r1) + r2).power_2_round(alg.d)
    return alg._pack_pk(rho, t1)


def child_public_key_from_mpk(mpk: MPK, index: int) -> bytes:
    """pk = pkEncode(rho, Power2Round(t + A*r1 + r2).t1)."""
    r1, r2 = shifts(mpk, index)
    return shifted_public_key(mpk.identifier.pset, mpk.rho, mpk.t, r1, r2)


def child_public_key(
    mpk: bytes,
    identifier: str | Identifier,
    index: int,
    matrix_context: bytes = DEFAULT_MATRIX_CONTEXT,
) -> bytes:
    """Client operation: validate an encoded MPK and derive the child public key of index i."""
    return MPK.decode(mpk, identifier, matrix_context).child_public_key(index)


class Base:
    """Base secret of one profile on one node, held by the Signer (spec 5.2).

    The base key is never used for signing. Use child() to get a signing key.
    budget counts released signatures per child and per base (9.5); by default
    an in-memory SignatureBudget with the limits of 9.5.
    """

    def __init__(
        self,
        identifier: str | Identifier,
        node: bytes,
        matrix_context: bytes = DEFAULT_MATRIX_CONTEXT,
        budget: SignatureBudget | None = None,
    ):
        ident = as_identifier(identifier)
        alg = ident.alg
        self.identifier = ident
        self.budget = budget if budget is not None else SignatureBudget()
        self.matrix_context = matrix_context
        self.rho = matrix_seed(ident.pset, matrix_context)
        label = f"HDMLDSA/{ident.profile}/base".encode() + ident.pset.encode() + b"\x00"
        x = _shake(label + node_key(node), 128)
        rho_s, self._k, self.cc = x[:64], x[64:96], x[96:128]
        self._s1, self._s2 = base_secret(alg, ident.profile, rho_s)
        t = _times_a(ident.pset, self.rho, self._s1) + self._s2
        self._mpk = MPK(ident, matrix_context, self.rho, t, self.cc)
        self._mpk_bytes = self._mpk.encode()

    @classmethod
    def from_seed(
        cls,
        seed: bytes,
        account: str | tuple[int, ...],
        branch: int,
        identifier: str | Identifier,
        matrix_context: bytes = DEFAULT_MATRIX_CONTEXT,
    ) -> Base:
        """Base of branch L' under account m/P'/C'/A' in seed tree version 2."""
        path = parse_path(account) if isinstance(account, str) else tuple(account)
        if len(path) != 3:
            raise HDMLDSAError("account path must be m/P'/C'/A'")
        return cls(identifier, node_v2(seed, path + hardened(branch)), matrix_context)

    def mpk(self) -> bytes:
        """The encoded MPK (spec 5.3). Confidential: it links all children (5.8)."""
        return self._mpk_bytes

    def child(self, index: int) -> ChildKey:
        return ChildKey(self, index)


class SigningKey:
    """Common part of child signing keys: the checks of 9.4, the budget of 9.5, signing of 9.1-9.3.

    Subclasses set _pset, alg, profile ("pd4" or "pdn4", the signing
    behaviour), budget and index, call _init_secret(), and implement
    _rederive_public_key().
    """

    _pset: str
    alg: object
    profile: str
    index: int
    public_key: bytes
    budget: SignatureBudget

    def _init_secret(self, rho: bytes, k_base: bytes, label: str, s1, s2) -> None:
        alg = self.alg
        self._rho, self._s1, self._s2 = rho, s1, s2
        t1, self._t0 = (_times_a(self._pset, rho, s1) + s2).power_2_round(alg.d)
        self.public_key = alg._pack_pk(rho, t1)
        self._tr = _shake(self.public_key, 64)
        self._k = _shake(f"HDMLDSA/{label}/K".encode() + k_base + self._tr, 32)

    def _rederive_public_key(self) -> bytes:
        raise NotImplementedError

    def _check_key(self) -> None:
        """Checks 1 and 2 of spec 9.4."""
        eta = self.alg.eta
        bound = 2 * eta if self.profile == "pd4" else eta
        if inf_norm(self._s1) > bound or inf_norm(self._s2) > bound:
            raise FaultCheckError("child secret out of the bound of its profile")
        if self._rederive_public_key() != self.public_key:
            raise FaultCheckError("child key differs from the public derivation")

    def secret_key(self) -> bytes:
        """skEncode of the child key. Only for -pdn4 keys (7.3); -pd4 keys MUST NOT be exported."""
        if self.profile != "pdn4":
            raise HDMLDSAError("-pd4 child keys have no standard encoding and must not be exported")
        return self.alg._pack_sk(self._rho, self._k, self._tr, self._s1, self._s2, self._t0)

    def _sign(self, message: bytes, ctx: bytes, rnd: bytes, beta_z: int, beta_r: int) -> tuple[bytes, int]:
        if len(ctx) > 255:
            raise HDMLDSAError("signing context longer than 255 bytes")
        if len(rnd) != 32:
            raise HDMLDSAError("rnd must be 32 bytes")
        m_prime = b"\x00" + bytes([len(ctx)]) + ctx + message
        args = (self._rho, self._k, self._tr, self._s1, self._s2, self._t0)
        return sign_internal(self.alg, *args, m_prime, rnd, beta_z, beta_r)

    def sign(self, message: bytes, ctx: bytes = b"", rnd: bytes | None = None) -> bytes:
        """Sign M with pure ML-DSA in the mode of the profile (spec 9).

        -pd4 keys sign in mode T4 (beta4 = 2*beta), -pdn4 keys in standard
        mode. rnd defaults to 32 fresh random bytes; pass a fixed value only to
        reproduce test vectors. The checks of 9.4 run before and after signing,
        the release is counted against the budget of 9.5, and the signature is
        withheld if any check or limit fails.
        """
        if rnd is None:
            rnd = os.urandom(32)
        alg = self.alg
        beta = 2 * alg.beta if self.profile == "pd4" else alg.beta
        self._check_key()
        sig, _ = self._sign(message, ctx, rnd, beta, beta)
        if not alg.verify(self.public_key, message, sig, ctx):
            raise FaultCheckError("signature does not verify")
        self.budget.reserve(self.index)
        return sig


class ChildKey(SigningKey):
    """Child signing key of public index i (spec 5.6)."""

    def __init__(self, base: Base, index: int):
        ident = base.identifier
        self.base, self.index, self.identifier = base, index, ident
        self._pset, self.alg, self.profile, self.budget = ident.pset, ident.alg, ident.profile, base.budget
        # Re-derive the shift from the Signer's own MPK, as 5.7 requires.
        r1, r2 = shifts(self._own_mpk(), index)
        self._init_secret(base.rho, base._k, ident.profile, base._s1 + r1, base._s2 + r2)
        self._check_key()

    def _own_mpk(self) -> MPK:
        return MPK.decode(self.base.mpk(), self.identifier, self.base.matrix_context)

    def _rederive_public_key(self) -> bytes:
        return child_public_key_from_mpk(self._own_mpk(), self.index)


def verify(identifier: str, public_key: bytes, message: bytes, signature: bytes, ctx: bytes = b"") -> bool:
    """Unmodified ML-DSA.Verify (spec 9.6). identifier may be a pset or a full identifier."""
    pset = identifier.split("-")[0]
    if pset not in ML_DSA:
        raise HDMLDSAError(f"unknown parameter set {pset!r}")
    return ML_DSA[pset].verify(public_key, message, signature, ctx)
