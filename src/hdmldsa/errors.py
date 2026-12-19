"""Exceptions raised by hdmldsa."""


class HDMLDSAError(ValueError):
    """An input was rejected by a rule of the specification."""


class FaultCheckError(HDMLDSAError):
    """A mandatory self-check before or after signing failed (spec 9.4).

    The signature, if any, has been withheld.
    """
