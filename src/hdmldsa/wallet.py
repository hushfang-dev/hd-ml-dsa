"""Wallet layer (spec Annex E): fingerprints, descriptors and PSBT records."""

import hashlib
import re
import struct
from dataclasses import dataclass

from .constants import DEFAULT_MATRIX_CONTEXT, HARDENED
from .errors import HDMLDSAError
from .mpk import Identifier, as_identifier, check_matrix_context
from .tree import master_v2

PSBT_IDENTIFIER = b"hdmldsa"


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def account_fingerprint(seed: bytes) -> bytes:
    """AFP = SHA-256("HDMLDSA/fp" || N_m)[0:4], N_m the tree v2 master node (E.1)."""
    return _sha256(b"HDMLDSA/fp" + master_v2(seed))[:4]


def mpk_fingerprint(mpk: bytes) -> bytes:
    """MPK-FP = SHA-256(MPK)[0:4], for display only (E.1)."""
    return _sha256(mpk)[:4]


# ------------------------------------------------------------------ BIP 380 checksum
_INPUT_CHARSET = (
    "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
)
_CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GENERATOR = (0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)


def _polymod(c: int, val: int) -> int:
    c0 = c >> 35
    c = ((c & 0x7FFFFFFFF) << 5) ^ val
    for bit, g in enumerate(_GENERATOR):
        if c0 & (1 << bit):
            c ^= g
    return c


def descriptor_checksum(body: str) -> str:
    """The 8-character descriptor checksum of BIP 380."""
    c, cls, count = 1, 0, 0
    for ch in body:
        pos = _INPUT_CHARSET.find(ch)
        if pos == -1:
            raise HDMLDSAError("character outside the descriptor charset")
        c = _polymod(c, pos & 31)
        cls = cls * 3 + (pos >> 5)
        count += 1
        if count == 3:
            c = _polymod(c, cls)
            cls = count = 0
    if count:
        c = _polymod(c, cls)
    for _ in range(8):
        c = _polymod(c, 0)
    c ^= 1
    return "".join(_CHECKSUM_CHARSET[(c >> (5 * (7 - j))) & 31] for j in range(8))


# ------------------------------------------------------------------ descriptor (E.2)
@dataclass(frozen=True)
class Descriptor:
    identifier: Identifier
    matrix_context: bytes
    account_fingerprint: bytes
    origin: tuple[int, ...]  # four hardened steps: m/P'/C'/A'/L'
    mpk_sha256: bytes
    index: int | None  # None for "*"

    def encode(self) -> str:
        parts = [str(self.identifier)]
        if self.matrix_context != DEFAULT_MATRIX_CONTEXT:
            parts.append("ctx=" + self.matrix_context.hex())
        steps = "/".join(f"{j - HARDENED}h" for j in self.origin)
        idx = "*" if self.index is None else str(self.index)
        parts.append(f"[{self.account_fingerprint.hex()}/{steps}]mpk={self.mpk_sha256.hex()}/{idx}")
        body = "hdmldsa(" + ",".join(parts) + ")"
        return body + "#" + descriptor_checksum(body)

    def check_mpk(self, mpk: bytes) -> None:
        """First Client check of E.2: SHA-256(MPK) equals the digest. Then decode with MPK.decode."""
        if _sha256(mpk) != self.mpk_sha256:
            raise HDMLDSAError("MPK does not match the descriptor digest")


def descriptor(
    identifier: str | Identifier,
    account_fingerprint: bytes,
    origin: tuple[int, ...],
    mpk: bytes,
    index: int | None = None,
    matrix_context: bytes = DEFAULT_MATRIX_CONTEXT,
) -> str:
    """hdmldsa(ID[,ctx=HEX],[AFP/P'h/C'h/A'h/L'h]mpk=DIGEST/INDEX)#CHECKSUM (E.2)."""
    ident = as_identifier(identifier)
    check_matrix_context(matrix_context)
    if len(account_fingerprint) != 4:
        raise HDMLDSAError("account fingerprint must be 4 bytes")
    if len(origin) != 4 or any(not HARDENED <= j < 1 << 32 for j in origin):
        raise HDMLDSAError("descriptor origin must be four hardened steps")
    if index is not None and not 0 <= index < HARDENED:
        raise HDMLDSAError("descriptor index out of range")
    return Descriptor(ident, matrix_context, account_fingerprint, tuple(origin), _sha256(mpk), index).encode()


_HEX = r"[0-9a-f]"
_DESC = re.compile(
    rf"hdmldsa\((?P<id>[a-z0-9-]+)(?:,ctx=(?P<ctx>(?:{_HEX}{_HEX}){{1,255}}))?,"
    rf"\[(?P<afp>{_HEX}{{8}})(?P<origin>(?:/[0-9]+h){{4}})\]"
    rf"mpk=(?P<mpk>{_HEX}{{64}})/(?P<index>\*|0|[1-9][0-9]*)\)"
)


def parse_descriptor(text: str) -> Descriptor:
    """Parse and check a descriptor as a Client must (E.2)."""
    body, sep, checksum = text.partition("#")
    if not sep or descriptor_checksum(body) != checksum:
        raise HDMLDSAError("descriptor checksum")
    m = _DESC.fullmatch(body)
    if m is None:
        raise HDMLDSAError(
            "malformed descriptor (unknown argument, upper-case hex, non-hardened origin step or bad index)"
        )
    origin = tuple(int(step[:-1]) for step in m["origin"].strip("/").split("/"))
    if any(j >= HARDENED for j in origin):
        raise HDMLDSAError("descriptor origin step out of range")
    index = None if m["index"] == "*" else int(m["index"])
    if index is not None and index >= HARDENED:
        raise HDMLDSAError("descriptor index out of range")
    ctx = bytes.fromhex(m["ctx"]) if m["ctx"] else DEFAULT_MATRIX_CONTEXT
    return Descriptor(
        as_identifier(m["id"]),
        ctx,
        bytes.fromhex(m["afp"]),
        tuple(j + HARDENED for j in origin),
        bytes.fromhex(m["mpk"]),
        index,
    )


# ------------------------------------------------------------------ PSBT records (E.3)
def _prefix(subtype: int) -> bytes:
    return b"\xfc" + bytes([len(PSBT_IDENTIFIER)]) + PSBT_IDENTIFIER + bytes([subtype])


def psbt_child_record(
    child_public_key: bytes,
    account_fingerprint: bytes,
    origin: tuple[int, ...],
    mpk: bytes,
    index: int,
) -> tuple[bytes, bytes]:
    """Input or output record (type 0xFC, subtype 0x00): (key, value)."""
    if len(origin) != 4:
        raise HDMLDSAError("PSBT origin must be four steps")
    if not 0 <= index < HARDENED:
        raise HDMLDSAError("index out of range")
    key = _prefix(0x00) + _sha256(child_public_key)
    value = (
        account_fingerprint
        + b"".join(struct.pack("<I", j) for j in origin)
        + struct.pack("<I", index)
        + _sha256(mpk)
    )
    return key, value


def psbt_mpk_record(mpk: bytes) -> tuple[bytes, bytes]:
    """Global record (type 0xFC, subtype 0x01): key data SHA-256 of the MPK, value the MPK."""
    return _prefix(0x01) + _sha256(mpk), mpk
