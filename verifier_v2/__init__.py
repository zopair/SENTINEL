"""An independent verifier for SENTINEL generation-2 evidence.

It implements ``specs/EVIDENCE_SPEC_v1.0.md`` from the text. It imports nothing
from ``sentinel``: no shared verification code, no shared helpers, no shared
crypto. That is the point — if the two implementations cannot disagree, having
two of them proves nothing.

Standard library only.
"""
from .anchor import anchor_problems, make_anchor, make_head  # noqa: F401
from .verify import scan_for_secret, verify_bundle  # noqa: F401
