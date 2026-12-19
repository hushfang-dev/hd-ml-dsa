# Security policy

## Status

HD-ML-DSA is a **research draft**. Do not use this specification or this library to protect real
funds or production keys.

- The security arguments for public derivation (Annex A) are adapted from published proofs and
  have not been checked by an independent cryptographer. There is no peer-reviewed proof.
- The library is a pure-Python reference implementation. It is not constant time and gives no
  protection against timing, power or fault side channels beyond the checks of spec §9.4.
- Nothing in this repository has been audited.

## Supported versions

Only the latest commit on `main` and the newest specification draft are maintained.

## Reporting a vulnerability

Please report problems privately through GitHub:
**Security → Report a vulnerability** on this repository
([private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)).
Do not open a public issue for a vulnerability.

Useful reports include:

- an attack on the derivation, the signing modes, pools, the wallet layer or the stealth profiles,
  or a gap in the security argument of Annex A;
- a case where the library accepts input that the specification says to reject, or the reverse;
- a mismatch between the library, the specification text and the test vectors.

Reports about the specification itself are as welcome as reports about the code. We aim to
acknowledge a report within seven days.
