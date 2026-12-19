#!/usr/bin/env python3
"""Regenerate the HD-ML-DSA Draft 0.4 test vectors (spec section 13) with this library.

python scripts/gen_vectors.py > /tmp/vectors.json
diff <(python -m json.tool tests/vectors/hd-ml-dsa-0.4-vectors.json) <(python -m json.tool /tmp/vectors.json)
"""

import hashlib
import json

from hdmldsa import (
    DEFAULT_MATRIX_CONTEXT,
    MPK,
    Base,
    Pool,
    hardened,
    master_v2,
    matrix_seed,
    mldsa_leaf,
    node_v2,
)

SEED = bytes(range(64))
ACCOUNT = (44, 60, 0)
MSG, CTX_MSG, CTX, CTX_RND = b"HD-ML-DSA v0.4", b"context vector", b"HD-ML-DSA", bytes(range(32))


def h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def branch(n: int) -> bytes:
    return node_v2(SEED, hardened(*ACCOUNT, n))


def main() -> None:
    out = {
        "seed": SEED.hex(),
        "account": "m/44'/60'/0'",
        "matrix_context": DEFAULT_MATRIX_CONTEXT.decode(),
        "rnd": "00" * 32,
        "tree": {"master": master_v2(SEED).hex(), "m/44'/60'/0'/0'": branch(0).hex()},
        "matrix_seed": {},
        "hardened": {},
        "profiles": {},
        "pools": {},
        "mode_t4": {},
    }
    for pset in ("mldsa65", "mldsa87"):
        out["matrix_seed"][pset] = matrix_seed(pset).hex()
        out["matrix_seed"][pset + " ctx=test"] = matrix_seed(pset, b"test").hex()
    for pset in ("mldsa44", "mldsa65", "mldsa87"):
        pk, sk = mldsa_leaf(SEED, hardened(*ACCOUNT, 0, 0), pset)
        out["hardened"][pset] = {"pk_sha256": h(pk), "sk_sha256": h(sk)}

    for pset in ("mldsa65", "mldsa87"):
        for prof in ("pd4", "pdn4"):
            ident = f"{pset}-{prof}"
            d = out["profiles"][ident] = {}
            b0, b1 = Base(ident, branch(0)), Base(ident, branch(1))
            d["mpk 0'"] = {"len": len(b0.mpk()), "sha256": h(b0.mpk())}
            d["mpk 1'"] = h(b1.mpk())
            m0 = MPK.decode(b0.mpk(), ident)
            for i in (0, 1, 2**31 - 1):
                d[f"pk 0'/{i}"] = h(m0.child_public_key(i))
            d["pk 1'/0"] = h(MPK.decode(b1.mpk(), ident).child_public_key(0))
            child = b0.child(0)
            if prof == "pdn4":
                d["sk 0'/0"] = h(child.secret_key())
            beta = child.identifier.alg.beta * (2 if prof == "pd4" else 1)
            sig, it = child._sign(MSG, b"", bytes(32), beta, beta)
            d["sig 0'/0 msg"] = {"sha256": h(sig), "iterations": it}
            sig, it = child._sign(CTX_MSG, CTX, CTX_RND, beta, beta)
            d["sig 0'/0 ctx"] = {"sha256": h(sig), "iterations": it}
            bt = Base(ident, branch(0), matrix_context=b"test")
            d["pk 0'/0 ctx=test"] = h(MPK.decode(bt.mpk(), ident, b"test").child_public_key(0))

    for ident, j in (
        ("mldsa65-pd4", 4),
        ("mldsa65-pd4", 2),
        ("mldsa65-pdn4", 4),
        ("mldsa87-pd4", 4),
        ("mldsa87-pdn4", 4),
    ):
        pool = Pool(ident, branch(0), j)
        blob = pool.encode()
        e = {"ccP": pool.cc_pool.hex(), "pool_len": len(blob), "pool_sha256": h(blob)}
        for i in (0, 77):
            e[f"index {i}"] = {"member": pool.member_index(i), "pk_sha256": h(pool.child(i).public_key)}
        out["pools"][f"{ident} J={j}"] = e

    for pset in ("mldsa65", "mldsa87"):
        child = Base(f"{pset}-pd4", branch(0)).child(0)
        beta = child.identifier.alg.beta
        b4 = 2 * beta
        bounds = {
            "correct": (b4, b4),
            "unmodified": (beta, beta),
            "z_only": (b4, beta),
            "lowbits_only": (beta, b4),
        }
        for n in range(10000):
            msg = f"HD-ML-DSA pd4 {n}".encode()
            res = {name: child._sign(msg, b"", bytes(32), bz, br) for name, (bz, br) in bounds.items()}
            if len({sig for sig, _ in res.values()}) == 4:
                out["mode_t4"][pset] = {
                    "message": msg.decode(),
                    "iterations": res["correct"][1],
                    **{name: h(sig) for name, (sig, _) in res.items()},
                }
                break

    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
