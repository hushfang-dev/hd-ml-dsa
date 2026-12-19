"""Stealth payments: one published address, a fresh unlinkable key per payment.

The receiver publishes a stealth address once. Each sender encapsulates to its
ML-KEM key and pays a one-time ML-DSA public key derived from the shared
secret. Only the receiver can recognise and spend the payment.

Run: python examples/stealth_payment.py
"""

import hdmldsa

IDENT = "mldsa65-pdn4s"


def main() -> None:
    seed = bytes(range(64))  # test seed: never use it for funds
    node = hdmldsa.node_v2(seed, hdmldsa.parse_path("m/44'/60'/0'/1'"))
    receiver = hdmldsa.StealthBase(IDENT, node)
    published = receiver.address()
    print(f"stealth address: {len(published)} bytes")

    # Two senders pay the same address. Each validates it first (spec F.3).
    address = hdmldsa.StealthAddress.decode(published, IDENT)
    payments = [hdmldsa.stealth_send(address) for _ in range(2)]
    a, b = payments[0].public_keys[0], payments[1].public_keys[0]
    assert a != b
    print("two payments, two unrelated one-time keys")

    # The receiver scans: the one-byte view tag filters out most foreign payments.
    for n, pay in enumerate(payments):
        if not receiver.matches_tag(pay.ciphertext, pay.view_tag):
            continue
        key = receiver.child(pay.ciphertext, 0)
        assert key.public_key == pay.public_keys[0]
        sig = key.sign(b"spend payment %d" % n)
        assert hdmldsa.verify(IDENT, key.public_key, b"spend payment %d" % n, sig)
        print(f"payment {n}: recognised and spent")


if __name__ == "__main__":
    main()
