"""Constants and parameter sets."""

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

Q = 8380417
"""The ML-DSA modulus q."""

HARDENED = 1 << 31
"""Offset of hardened indices (j' = j + 2^31)."""

DEFAULT_MATRIX_CONTEXT = b"HD-ML-DSA default"
"""Default matrix context (spec 3.4)."""

ML_DSA = {"mldsa44": ML_DSA_44, "mldsa65": ML_DSA_65, "mldsa87": ML_DSA_87}
"""ML-DSA parameter sets by name."""

PUBLIC_DERIVATION_PSETS = ("mldsa65", "mldsa87")
"""Parameter sets that have draft 0.4 public derivation profiles (spec 3.3)."""

PROFILES = ("pd4", "pdn4")
"""Draft 0.4 public derivation profiles (spec sections 6 and 7)."""

POOL_J_MIN = 2
POOL_J_MAX = 65536
