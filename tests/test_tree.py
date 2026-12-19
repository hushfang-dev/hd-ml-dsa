import pytest
from conftest import ACCOUNT, SEED

from hdmldsa import HDMLDSAError, format_path, hardened, master_v2, matrix_seed, node_v2, parse_path


def test_master_node(vectors):
    assert master_v2(SEED).hex() == vectors["tree"]["master"]


def test_branch_node(vectors):
    assert node_v2(SEED, hardened(*ACCOUNT, 0)).hex() == vectors["tree"]["m/44'/60'/0'/0'"]


def test_parse_path_matches_hardened():
    assert parse_path("m/44'/60'/0'/0'") == hardened(44, 60, 0, 0)
    assert format_path(hardened(44, 60, 0)) == "m/44'/60'/0'"
    assert parse_path("m/44h/60H/0'/5") == hardened(44, 60, 0) + (5,)


@pytest.mark.parametrize("bad", ["44'/0'", "m/x'", "m/2147483648'", "m//1"])
def test_parse_path_rejects(bad):
    with pytest.raises(HDMLDSAError):
        parse_path(bad)


@pytest.mark.parametrize("pset", ["mldsa65", "mldsa87"])
def test_matrix_seeds(vectors, pset):
    assert matrix_seed(pset).hex() == vectors["matrix_seed"][pset]
    assert matrix_seed(pset, b"test").hex() == vectors["matrix_seed"][pset + " ctx=test"]
