"""Signature budget per child and per base (spec 9.5, rejection case of 13.10)."""

import pytest
from conftest import branch

from hdmldsa import Base, BudgetExceeded, SignatureBudget


def test_per_base_limit():
    budget = SignatureBudget(child_limit=3, base_limit=5)
    for i in range(5):
        budget.reserve(i % 4)
    with pytest.raises(BudgetExceeded, match="base"):
        budget.reserve(0)


def test_per_child_limit():
    budget = SignatureBudget(child_limit=2, base_limit=100)
    budget.reserve(7)
    budget.reserve(7)
    with pytest.raises(BudgetExceeded, match="child"):
        budget.reserve(7)
    budget.reserve(8)


def test_sign_counts_against_the_base():
    base = Base("mldsa65-pdn4", branch(0), budget=SignatureBudget(child_limit=10, base_limit=2))
    base.child(0).sign(b"a")
    base.child(1).sign(b"b")
    with pytest.raises(BudgetExceeded):
        base.child(2).sign(b"c")
    assert base.budget.total == 2
