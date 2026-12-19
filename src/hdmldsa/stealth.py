"""Stealth profiles -pd4s and -pdn4s (spec Annex F).

The receiver publishes a stealth address (unrounded t of a base and an ML-KEM
encapsulation key). A sender encapsulates once per payment and derives one-time
child public keys from the shared secret; the receiver decapsulates and derives
the matching child secrets.
"""

import hashlib
import os
import struct
from dataclasses import dataclass, field

from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

from ._ring import T_POLY_BYTES, pack_t, unpack_t
from .budget import SignatureBudget
from .constants import DEFAULT_MATRIX_CONTEXT, HARDENED, ML_DSA
from .derivation import SigningKey, _times_a, base_secret, shifted_public_key, shifts_from_x
from .errors import HDMLDSAError
from .mpk import ID_BYTES, matrix_seed
from .tree import node_key

STEALTH_PROFILES = {"pd4s": "pd4", "pdn4s": "pdn4"}
"""Stealth profile -> underlying profile (signing mode and samplers)."""

KEM = {"mldsa65": ("mlkem768", ML_KEM_768), "mldsa87": ("mlkem1024", ML_KEM_1024)}
KEM_Q = 3329


def _shake(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


@dataclass(frozen=True)
class StealthIdentifier:
    pset: str
    profile: str

    @classmethod
    def parse(cls, text: str) -> StealthIdentifier:
        pset, sep, profile = text.partition("-")
        if not sep or profile not in STEALTH_PROFILES:
            raise HDMLDSAError(f"not a stealth identifier: {text!r}")
        if pset not in KEM:
            raise HDMLDSAError(f"no stealth profile for {pset}")
        return cls(pset, profile)

    def __str__(self) -> str:
        return f"{self.pset}-{self.profile}"

    @property
    def under(self) -> str:
        return STEALTH_PROFILES[self.profile]

    @property
    def alg(self):
        return ML_DSA[self.pset]

    @property
    def kem(self):
        return KEM[self.pset][1]

    @property
    def kem_name(self) -> str:
        return KEM[self.pset][0]

    def padded(self) -> bytes:
        return str(self).encode().ljust(ID_BYTES, b"\x00")


def _as_stealth_id(identifier: str | StealthIdentifier) -> StealthIdentifier:
    return identifier if isinstance(identifier, StealthIdentifier) else StealthIdentifier.parse(identifier)


def _check_output_index(j: int) -> None:
    if not 0 <= j < HARDENED:
        raise HDMLDSAError("stealth output index must satisfy 0 <= j < 2^31")


def view_tag(shared_secret: bytes) -> bytes:
    """tag = SHAKE256("HDMLDSA/stealth/tag" || ss, 1)."""
    return _shake(b"HDMLDSA/stealth/tag" + shared_secret, 1)


@dataclass(frozen=True)
class StealthAddress:
    """A validated stealth address (F.3)."""

    identifier: StealthIdentifier
    matrix_context: bytes
    rho: bytes
    t: object
    ek: bytes

    def encode(self) -> bytes:
        body = self.identifier.padded() + self.rho + pack_t(self.t) + self.ek
        return body + hashlib.sha256(body).digest()[:4]

    @classmethod
    def decode(
        cls,
        data: bytes,
        identifier: str | StealthIdentifier,
        matrix_context: bytes = DEFAULT_MATRIX_CONTEXT,
    ) -> StealthAddress:
        """Every check a sender must run (F.3)."""
        ident = _as_stealth_id(identifier)
        kr, kem = ident.alg.k, ident.kem
        ek_len = 384 * kem.k + 32
        if len(data) != ID_BYTES + 32 + T_POLY_BYTES * kr + ek_len + 4:
            raise HDMLDSAError("stealth address length")
        body, check = data[:-4], data[-4:]
        if hashlib.sha256(body).digest()[:4] != check:
            raise HDMLDSAError("stealth address checksum")
        if body[:ID_BYTES] != ident.padded():
            raise HDMLDSAError("stealth address identifier or padding")
        rho = body[16:48]
        if rho != matrix_seed(ident.pset, matrix_context):
            raise HDMLDSAError("stealth address matrix seed does not match the matrix context")
        t = unpack_t(ident.alg, body[48 : 48 + T_POLY_BYTES * kr], kr)
        ek = body[48 + T_POLY_BYTES * kr :]
        for off in range(0, 384 * kem.k, 3):  # FIPS 203 encapsulation key check
            x = int.from_bytes(ek[off : off + 3], "little")
            if (x & 0xFFF) >= KEM_Q or (x >> 12) >= KEM_Q:
                raise HDMLDSAError("ML-KEM key coefficient out of range")
        return cls(ident, matrix_context, rho, t, ek)

    def _x(self, shared_secret: bytes, j: int) -> bytes:
        _check_output_index(j)
        label = f"HDMLDSA/{self.identifier.profile}/stealth".encode()
        return _shake(
            label + shared_secret + _shake(self.rho + pack_t(self.t), 64) + struct.pack(">I", j), 64
        )

    def output_public_key(self, shared_secret: bytes, j: int) -> bytes:
        """pk_j for output j of a payment with shared secret ss (F.4)."""
        ident = self.identifier
        r1, r2 = shifts_from_x(ident.alg, ident.under, self._x(shared_secret, j))
        return shifted_public_key(ident.pset, self.rho, self.t, r1, r2)


@dataclass(frozen=True)
class StealthPayment:
    """What a sender publishes with a payment (ciphertext, view tag) and the output keys."""

    ciphertext: bytes
    view_tag: bytes
    public_keys: list[bytes] = field(default_factory=list)


def stealth_send(
    address: StealthAddress, outputs: int = 1, randomness: bytes | None = None
) -> StealthPayment:
    """Sender: one encapsulation per payment, paying `outputs` one-time keys (F.4).

    randomness is the 32-byte ML-KEM.Encaps_internal input; leave it None in
    normal use (fresh random bytes). A fixed value is only for test vectors.
    """
    if not 1 <= outputs <= HARDENED:
        raise HDMLDSAError("outputs out of range")
    m = os.urandom(32) if randomness is None else randomness
    if len(m) != 32:
        raise HDMLDSAError("randomness must be 32 bytes")
    ss, ct = address.identifier.kem._encaps_internal(address.ek, m)
    keys = [address.output_public_key(ss, j) for j in range(outputs)]
    return StealthPayment(ct, view_tag(ss), keys)


class StealthBase:
    """Receiver: stealth base and ML-KEM scan key on one node (F.2). Never signs itself."""

    def __init__(
        self,
        identifier: str | StealthIdentifier,
        node: bytes,
        matrix_context: bytes = DEFAULT_MATRIX_CONTEXT,
        budget: SignatureBudget | None = None,
    ):
        ident = _as_stealth_id(identifier)
        alg = ident.alg
        self.identifier, self.matrix_context = ident, matrix_context
        self.budget = budget if budget is not None else SignatureBudget()
        self.rho = matrix_seed(ident.pset, matrix_context)
        key = node_key(node)
        x = _shake(f"HDMLDSA/{ident.profile}/base".encode() + ident.pset.encode() + b"\x00" + key, 96)
        rho_s, self._k = x[:64], x[64:96]
        self._s1, self._s2 = base_secret(alg, ident.under, rho_s)
        t = _times_a(ident.pset, self.rho, self._s1) + self._s2
        dz = _shake(f"HDMLDSA/{ident.profile}/kem".encode() + ident.kem_name.encode() + b"\x00" + key, 64)
        ek, self._dk = ident.kem._keygen_internal(dz[:32], dz[32:])
        self._address = StealthAddress(ident, matrix_context, self.rho, t, ek)
        self._address_bytes = self._address.encode()

    def address(self) -> bytes:
        """The encoded stealth address (F.3)."""
        return self._address_bytes

    def shared_secret(self, ciphertext: bytes) -> bytes:
        """ML-KEM.Decaps with the scan key. dk is confidential (F.4)."""
        return self.identifier.kem.decaps(self._dk, ciphertext)

    def matches_tag(self, ciphertext: bytes, tag: bytes) -> bool:
        """Scan filter: False for about 255 of 256 foreign payments."""
        return view_tag(self.shared_secret(ciphertext)) == tag

    def child(self, ciphertext: bytes, j: int) -> StealthChildKey:
        return StealthChildKey(self, ciphertext, j)


class StealthChildKey(SigningKey):
    """One-time signing key for output j of a received payment (F.4)."""

    def __init__(self, base: StealthBase, ciphertext: bytes, j: int):
        ident = base.identifier
        self.base, self.index, self.identifier = base, j, ident
        self._pset, self.alg, self.profile, self.budget = ident.pset, ident.alg, ident.under, base.budget
        self._ss = base.shared_secret(ciphertext)  # computed by the Signer itself
        r1, r2 = shifts_from_x(ident.alg, ident.under, self._own_address()._x(self._ss, j))
        self._init_secret(base.rho, base._k, ident.profile, base._s1 + r1, base._s2 + r2)
        self.view_tag = view_tag(self._ss)
        self._check_key()

    def _own_address(self) -> StealthAddress:
        return StealthAddress.decode(self.base.address(), self.identifier, self.base.matrix_context)

    def _rederive_public_key(self) -> bytes:
        return self._own_address().output_public_key(self._ss, self.index)

    def secret_key(self) -> bytes:
        if self.profile != "pdn4":
            raise HDMLDSAError("-pd4s child keys have no standard encoding and must not be exported")
        return super().secret_key()
