"""HD-ML-DSA: hierarchical deterministic ML-DSA keys with non-hardened derivation (Draft 0.5).

Research code. Not constant time, not reviewed, not for real funds.
"""

from .budget import BudgetExceeded, SignatureBudget
from .constants import DEFAULT_MATRIX_CONTEXT, HARDENED
from .derivation import Base, ChildKey, SigningKey, child_public_key, verify
from .errors import FaultCheckError, HDMLDSAError
from .leaf import mldsa_leaf, slhdsa_leaf
from .mpk import MPK, Identifier, matrix_seed
from .path import format_path, hardened, parse_path
from .pool import Pool, PoolMPK
from .shares import child_shifts, shift_share
from .stealth import (
    StealthAddress,
    StealthBase,
    StealthChildKey,
    StealthIdentifier,
    StealthPayment,
    stealth_send,
    view_tag,
)
from .tree import child_v2, master_v2, node_key, node_key_v1, node_v2
from .wallet import (
    Descriptor,
    account_fingerprint,
    descriptor,
    descriptor_checksum,
    mpk_fingerprint,
    parse_descriptor,
    psbt_child_record,
    psbt_mpk_record,
)

__version__ = "0.2.0"
SPEC_VERSION = "Draft 0.5"

__all__ = [
    "BudgetExceeded",
    "SignatureBudget",
    "SigningKey",
    "child_shifts",
    "shift_share",
    "StealthAddress",
    "StealthBase",
    "StealthChildKey",
    "StealthIdentifier",
    "StealthPayment",
    "stealth_send",
    "view_tag",
    "Descriptor",
    "account_fingerprint",
    "descriptor",
    "descriptor_checksum",
    "mpk_fingerprint",
    "parse_descriptor",
    "psbt_child_record",
    "psbt_mpk_record",
    "DEFAULT_MATRIX_CONTEXT",
    "HARDENED",
    "MPK",
    "SPEC_VERSION",
    "Base",
    "ChildKey",
    "FaultCheckError",
    "Identifier",
    "HDMLDSAError",
    "Pool",
    "PoolMPK",
    "child_public_key",
    "child_v2",
    "format_path",
    "hardened",
    "master_v2",
    "matrix_seed",
    "mldsa_leaf",
    "node_key",
    "node_key_v1",
    "node_v2",
    "parse_path",
    "slhdsa_leaf",
    "verify",
]
