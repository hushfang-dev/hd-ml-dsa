"""Signature budget per child key and per base (spec 9.5)."""

from .errors import HDMLDSAError

CHILD_LIMIT = 1 << 16
"""Per child key, draft 0.4 and 0.5 profiles: SHOULD NOT be exceeded."""

BASE_LIMIT = 1 << 24
"""Per base: SHOULD NOT be exceeded; the deployment's side-channel evaluation may require less."""


class BudgetExceeded(HDMLDSAError):
    """The signature limit of a child key or of its base is reached; the signature is withheld."""


class SignatureBudget:
    """In-memory counter of released signatures for one base.

    The specification requires the count to cover every signer and survive
    restarts. This class only counts inside one process: a deployment that
    signs from several processes or restarts must persist the counts itself,
    for example by subclassing and overriding reserve().
    """

    def __init__(self, child_limit: int = CHILD_LIMIT, base_limit: int = BASE_LIMIT):
        if child_limit < 1 or base_limit < 1:
            raise HDMLDSAError("budget limits must be positive")
        self.child_limit, self.base_limit = child_limit, base_limit
        self.per_child: dict[int, int] = {}
        self.total = 0

    def reserve(self, index: int) -> None:
        """Count one released signature under child index; raise BudgetExceeded at a limit."""
        used = self.per_child.get(index, 0)
        if used >= self.child_limit:
            raise BudgetExceeded("child key signature limit reached")
        if self.total >= self.base_limit:
            raise BudgetExceeded("base signature limit reached: retire the base")
        self.per_child[index] = used + 1
        self.total += 1
