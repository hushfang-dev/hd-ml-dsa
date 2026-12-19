"""Annex E vectors (spec 13.8) and descriptor rejection cases (13.10)."""

import hashlib

import pytest
from conftest import ACCOUNT, SEED, branch

from hdmldsa import (
    MPK,
    Base,
    HDMLDSAError,
    account_fingerprint,
    child_public_key,
    descriptor,
    descriptor_checksum,
    hardened,
    mpk_fingerprint,
    parse_descriptor,
    psbt_child_record,
    psbt_mpk_record,
)

IDS = ["mldsa65-pd4", "mldsa65-pdn4", "mldsa87-pd4", "mldsa87-pdn4"]
ORIGIN = hardened(*ACCOUNT, 0)


def test_account_fingerprint(vectors05):
    assert account_fingerprint(SEED).hex() == vectors05["wallet"]["account_fingerprint"]


@pytest.mark.parametrize("ident", IDS)
def test_wallet_vectors(vectors05, ident):
    v = vectors05["wallet"][ident]
    afp = account_fingerprint(SEED)
    mpk = Base(ident, branch(0)).mpk()
    assert mpk_fingerprint(mpk).hex() == v["mpk_fingerprint"]
    assert descriptor(ident, afp, ORIGIN, mpk) == v["descriptor *"]
    assert descriptor(ident, afp, ORIGIN, mpk, index=0) == v["descriptor 0"]
    key, value = psbt_child_record(child_public_key(mpk, ident, 0), afp, ORIGIN, mpk, 0)
    assert key.hex() == v["psbt child 0 key"]
    assert value.hex() == v["psbt child 0 value"]
    gkey, gvalue = psbt_mpk_record(mpk)
    assert gkey.hex() == v["psbt global mpk key"] and gvalue == mpk


def test_descriptor_other_context(vectors05):
    ident = "mldsa65-pd4"
    mpk = Base(ident, branch(0), matrix_context=b"test").mpk()
    text = descriptor(ident, account_fingerprint(SEED), ORIGIN, mpk, matrix_context=b"test")
    assert text == vectors05["wallet"][ident]["descriptor * ctx=test"]
    d = parse_descriptor(text)
    assert d.matrix_context == b"test"
    d.check_mpk(mpk)
    MPK.decode(mpk, d.identifier, d.matrix_context)


@pytest.mark.parametrize("ident", IDS)
def test_descriptor_roundtrip(vectors05, ident):
    v = vectors05["wallet"][ident]
    for key in ("descriptor *", "descriptor 0"):
        d = parse_descriptor(v[key])
        assert d.encode() == v[key]
        assert d.origin == ORIGIN and d.account_fingerprint == account_fingerprint(SEED)
    mpk = Base(ident, branch(0)).mpk()
    parse_descriptor(v["descriptor *"]).check_mpk(mpk)
    assert parse_descriptor(v["descriptor 0"]).mpk_sha256 == hashlib.sha256(mpk).digest()


@pytest.fixture(scope="module")
def desc(vectors05):
    return vectors05["wallet"]["mldsa65-pd4"]["descriptor *"]


def _resum(body: str) -> str:
    return body + "#" + descriptor_checksum(body)


def test_rejects_changed_checksum(desc):
    with pytest.raises(HDMLDSAError, match="checksum"):
        parse_descriptor(desc[:-1] + ("q" if desc[-1] != "q" else "p"))


def test_rejects_non_hardened_origin_step(desc):
    with pytest.raises(HDMLDSAError):
        parse_descriptor(_resum(desc.split("#")[0].replace("/0h]", "/0]")))


def test_rejects_index_2_31():
    mpk = Base("mldsa65-pd4", branch(0)).mpk()
    with pytest.raises(HDMLDSAError):
        descriptor("mldsa65-pd4", account_fingerprint(SEED), ORIGIN, mpk, index=2**31)
    body = descriptor("mldsa65-pd4", account_fingerprint(SEED), ORIGIN, mpk).split("#")[0]
    with pytest.raises(HDMLDSAError):
        parse_descriptor(_resum(body.replace("/*)", f"/{2**31})")))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.replace("mpk=719e", "mpk=719E"),  # upper-case hex
        lambda b: b.replace("mldsa65-pd4,", "mldsa65-pd4,foo=1,"),  # unknown argument
        lambda b: b.replace("/0h/0h]", "/0h]"),  # three origin steps
    ],
)
def test_rejects_malformed(desc, mutate):
    with pytest.raises(HDMLDSAError):
        parse_descriptor(_resum(mutate(desc.split("#")[0])))


def test_check_mpk_mismatch(desc):
    with pytest.raises(HDMLDSAError):
        parse_descriptor(desc).check_mpk(Base("mldsa65-pd4", branch(1)).mpk())
