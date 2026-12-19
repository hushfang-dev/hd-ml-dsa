"""Derivation paths: hardened indices and the m/... notation (spec 3)."""

from .constants import HARDENED
from .errors import HDMLDSAError


def hardened(*indices: int) -> tuple[int, ...]:
    """Return the hardened form j + 2^31 of each index j, 0 <= j < 2^31."""
    out = []
    for j in indices:
        if not 0 <= j < HARDENED:
            raise HDMLDSAError(f"index {j} out of range for a hardened component")
        out.append(j + HARDENED)
    return tuple(out)


def parse_path(path: str) -> tuple[int, ...]:
    """Parse a path such as "m/44'/60'/0'" into a tuple of indices.

    A component with a trailing ' (or h, H) is hardened. Plain components are
    returned as they are; the tree functions reject them where the
    specification does not allow them.
    """
    parts = path.strip().split("/")
    if not parts or parts[0] != "m":
        raise HDMLDSAError("path must start with 'm'")
    out = []
    for part in parts[1:]:
        hard = part[-1:] in ("'", "h", "H")
        digits = part[:-1] if hard else part
        if not digits.isdigit():
            raise HDMLDSAError(f"bad path component {part!r}")
        j = int(digits)
        if j >= HARDENED:
            raise HDMLDSAError(f"path component {part!r} out of range")
        out.append(j + HARDENED if hard else j)
    return tuple(out)


def format_path(indices: tuple[int, ...]) -> str:
    """Format indices back into m/... notation."""
    return "/".join(["m"] + [f"{j - HARDENED}'" if j >= HARDENED else str(j) for j in indices])
