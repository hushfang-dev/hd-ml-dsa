#!/usr/bin/env python3
"""Regenerate the vectors Draft 0.5 adds (spec 13.8-13.10) with this library.

    python scripts/gen_vectors_05.py > /tmp/vectors05.json
    diff <(python -m json.tool tests/vectors/hd-ml-dsa-0.5-vectors.json) \
         <(python -m json.tool /tmp/vectors05.json)

The Draft 0.4 vectors are unchanged in 0.5 (scripts/gen_vectors.py).
"""

import hashlib
import json

from hdmldsa import (
    DEFAULT_MATRIX_CONTEXT,
    MPK,
    Base,
    StealthAddress,
    StealthBase,
    account_fingerprint,
    descriptor,
    hardened,
    mpk_fingerprint,
    node_v2,
    psbt_child_record,
    psbt_mpk_record,
    stealth_send,
)

SEED = bytes(range(64))
ORIGIN = hardened(44, 60, 0, 0)
MSG = b"HD-ML-DSA v0.5"


def h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    node = node_v2(SEED, ORIGIN)
    afp = account_fingerprint(SEED)
    out = {
        "seed": SEED.hex(),
        "account": "m/44'/60'/0'",
        "matrix_context": DEFAULT_MATRIX_CONTEXT.decode(),
        "wallet": {"account_fingerprint": afp.hex()},
        "stealth": {},
        "shares": {},
    }
    for ident in ("mldsa65-pd4", "mldsa65-pdn4", "mldsa87-pd4", "mldsa87-pdn4"):
        mpk = Base(ident, node).mpk()
        key, value = psbt_child_record(MPK.decode(mpk, ident).child_public_key(0), afp, ORIGIN, mpk, 0)
        e = out["wallet"][ident] = {
            "mpk_fingerprint": mpk_fingerprint(mpk).hex(),
            "descriptor *": descriptor(ident, afp, ORIGIN, mpk),
            "descriptor 0": descriptor(ident, afp, ORIGIN, mpk, index=0),
            "psbt child 0 key": key.hex(),
            "psbt child 0 value": value.hex(),
            "psbt global mpk key": psbt_mpk_record(mpk)[0].hex(),
        }
        if ident == "mldsa65-pd4":
            mpk_t = Base(ident, node, matrix_context=b"test").mpk()
            e["descriptor * ctx=test"] = descriptor(ident, afp, ORIGIN, mpk_t, matrix_context=b"test")

    for ident in ("mldsa65-pd4s", "mldsa65-pdn4s", "mldsa87-pd4s", "mldsa87-pdn4s"):
        base = StealthBase(ident, node)
        address = StealthAddress.decode(base.address(), ident)
        pay = stealth_send(address, outputs=2, randomness=bytes(32))
        e = out["stealth"][ident] = {
            "address": {"len": len(base.address()), "sha256": h(base.address())},
            "ek_sha256": h(address.ek),
            "ct_sha256": h(pay.ciphertext),
            "view_tag": pay.view_tag.hex(),
            "pk 0": h(pay.public_keys[0]),
            "pk 1": h(pay.public_keys[1]),
        }
        child = base.child(pay.ciphertext, 0)
        if child.profile == "pdn4":
            e["sk 0"] = h(child.secret_key())
        beta = child.alg.beta * (2 if child.profile == "pd4" else 1)
        sig, it = child._sign(MSG, b"", bytes(32), beta, beta)
        e["sig 0 msg"] = {"sha256": h(sig), "iterations": it}

    # 13.10: reconstruction is checked in tests/test_shares.py; the recorded values are the 13.4 keys.
    for ident, t, n, parties in (
        ("mldsa65-pdn4", 2, 3, [1, 3]),
        ("mldsa87-pdn4", 3, 5, [2, 4, 5]),
        ("mldsa65-pd4", 2, 3, [2, 3]),
    ):
        e = out["shares"][f"{ident} {t}-of-{n}"] = {"parties": parties, "child 0' /0 reconstructed": True}
        if ident.endswith("pdn4"):
            e["sk 0'/0"] = h(Base(ident, node).child(0).secret_key())

    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
