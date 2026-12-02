"""Threshold blind IBE core. Research prototype, not audited.

Ported from the TB-IBE benchmark code. The scheme follows
`docs/spec/01-tbibe-spec.md`; comments citing `00-common-conventions.md`
refer to that benchmark's conventions (BLS12-381 via py_ecc, RFC 9380
hashing, compressed encodings, exact operation counting).
"""

__version__ = "1.0.0"
