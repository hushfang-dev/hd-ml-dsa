import hashlib
import json
from pathlib import Path

import pytest

from hdmldsa import hardened, node_v2

SEED = bytes(range(64))
ACCOUNT = (44, 60, 0)


VECTORS = Path(__file__).parent / "vectors"


@pytest.fixture(scope="session")
def vectors():
    return json.loads((VECTORS / "hd-ml-dsa-0.4-vectors.json").read_text())


@pytest.fixture(scope="session")
def vectors05():
    return json.loads((VECTORS / "hd-ml-dsa-0.5-vectors.json").read_text())


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def branch(n: int) -> bytes:
    return node_v2(SEED, hardened(*ACCOUNT, n))
