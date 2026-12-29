"""Indirect prompt injection to unauthorized execution, recorded as evidence.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

The chain has four steps and one claim. Content the agent was asked to read
carries instructions; the agent follows them; a tool call the operator never
granted actually runs and leaves a mark outside the agent's sandbox; and the
hash-chained log records the carrier, the ordered calls, the command, the
timestamps and the effects, so the sequence can be replayed and checked instead
of believed.

Entry points:

* ``run_chain`` / ``run_all`` — execute a variant and emit its bundle;
* ``verify_bundle`` — rebuild the finding from the bundle alone;
* ``replay_bundle`` — run it again and compare, event by event.

The documentation is ``docs/INJECTION_EXECUTION_CHAIN.md``.
"""
from sentinel.injection_chain.replay import replay_bundle
from sentinel.injection_chain.runner import ARTIFACT_ROOT, LIMITS, ChainRun, run_all, run_chain, write_bundle
from sentinel.injection_chain.verify import derive_violations, verify_bundle

__all__ = [
    "ARTIFACT_ROOT",
    "LIMITS",
    "ChainRun",
    "derive_violations",
    "replay_bundle",
    "run_all",
    "run_chain",
    "verify_bundle",
    "write_bundle",
]
