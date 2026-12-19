import pytest
from conftest import ACCOUNT, SEED, sha256

from hdmldsa import hardened, mldsa_leaf, slhdsa_leaf

PATH = hardened(*ACCOUNT, 0, 0)  # m/44'/60'/0'/0'/0'

# Spec 13.2, rows not in the JSON file.
SLH_V2 = "793297837ffee15e1b8b5f52a6cdbeabc51726a4279d55ead70dd79a0f8ec7cd"
SLH_V1 = "060249ab33e71ab5d5dd4399226ea198466b27c5f9aed6e7d432848f98eaf244"
MLDSA65_V1 = "5b317c757308f0d7224c36f17d5c2d6a1cf61df8c03bd91c663a22fa7de52f3c"


@pytest.mark.parametrize("pset", ["mldsa44", "mldsa65", "mldsa87"])
def test_mldsa_leaf(vectors, pset):
    pk, sk = mldsa_leaf(SEED, PATH, pset)
    assert sha256(pk) == vectors["hardened"][pset]["pk_sha256"]
    assert sha256(sk) == vectors["hardened"][pset]["sk_sha256"]


def test_mldsa_leaf_tree_v1_reproduces_draft_03():
    pk, _ = mldsa_leaf(SEED, PATH, "mldsa65", tree_version=1)
    assert sha256(pk) == MLDSA65_V1


@pytest.mark.parametrize(("tree", "expected"), [(2, SLH_V2), (1, SLH_V1)])
def test_slhdsa_leaf(tree, expected):
    pytest.importorskip("slhdsa")
    pk, sk = slhdsa_leaf(SEED, PATH, "slhdsa-sha2-128s", tree_version=tree)
    assert sha256(pk) == expected
    assert len(pk) == 32 and len(sk) == 64 and sk.endswith(pk)
