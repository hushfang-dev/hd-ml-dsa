"""Watch-only wallet with an offline signer.

The signing device holds the seed and never goes online. It exports one MPK and
a descriptor per branch. The online watch-only wallet derives a fresh receive
key per payment from the MPK alone, builds unsigned transactions, and sends
them to the signer, which derives the child key itself and signs.

Run: python examples/watch_only_wallet.py
"""

import hashlib

import hdmldsa

IDENT = "mldsa65-pd4"
ACCOUNT = "m/44'/60'/0'"
BRANCH = 0  # receive branch L' = 0'


# ------------------------------------------------------------------ offline signer
class OfflineSigner:
    def __init__(self, seed: bytes):
        self._seed = seed
        self._base = hdmldsa.Base.from_seed(seed, ACCOUNT, BRANCH, IDENT)

    def export_watch_only(self) -> tuple[str, bytes]:
        """Descriptor and MPK. Hand them over an authenticated channel (spec 5.3)."""
        afp = hdmldsa.account_fingerprint(self._seed)
        origin = hdmldsa.parse_path(f"{ACCOUNT}/{BRANCH}'")
        mpk = self._base.mpk()
        return hdmldsa.descriptor(IDENT, afp, origin, mpk), mpk

    def sign(self, index: int, expected_public_key: bytes, message: bytes) -> bytes:
        """Derive the child key itself (spec 5.7) and refuse if it is not the expected one."""
        child = self._base.child(index)
        if child.public_key != expected_public_key:
            raise ValueError("request does not match a key of this signer")
        return child.sign(message)


# ------------------------------------------------------------------ online watch-only wallet
class WatchOnlyWallet:
    def __init__(self, descriptor: str, mpk: bytes):
        d = hdmldsa.parse_descriptor(descriptor)
        d.check_mpk(mpk)  # SHA-256(MPK) must equal the digest in the descriptor
        self._mpk = hdmldsa.MPK.decode(mpk, d.identifier, d.matrix_context)  # every check of 5.3
        self.identifier = str(d.identifier)
        self.next_index = 0

    def new_receive_key(self) -> tuple[int, bytes]:
        index = self.next_index
        self.next_index += 1
        return index, self._mpk.child_public_key(index)


def address_of(public_key: bytes) -> str:
    """Placeholder: how a public key becomes an address is up to the network."""
    return "pq1" + hashlib.sha256(public_key).hexdigest()[:38]


def main() -> None:
    signer = OfflineSigner(seed=bytes(range(64)))  # test seed from spec section 13: never use it for funds
    descriptor, mpk = signer.export_watch_only()
    print("descriptor:", descriptor)

    wallet = WatchOnlyWallet(descriptor, mpk)
    keys = [wallet.new_receive_key() for _ in range(3)]
    for index, pk in keys:
        print(f"receive {index}: {address_of(pk)}")

    # Later: spend from receive key 1. The wallet prepares the message, the signer signs offline.
    index, pk = keys[1]
    unsigned_tx = b"spend output of " + address_of(pk).encode()
    signature = signer.sign(index, pk, unsigned_tx)
    assert hdmldsa.verify(wallet.identifier, pk, unsigned_tx, signature)
    print(f"signature of {len(signature)} bytes verifies with the unmodified ML-DSA verifier")


if __name__ == "__main__":
    main()
