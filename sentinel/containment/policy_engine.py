"""The signed policy engine.

The policy is data, and it is signed. The verifier loads it, checks the
signature against a key it trusts, pins the fingerprint, and then *rebuilds*
every recorded decision from the policy. A recorded decision that the policy
does not produce is a failure, whatever the bundle says about itself.

Nothing here decides anything by itself at run time: the broker asks, the
engine answers from the signed document, and the answer plus its reason is what
gets recorded.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from . import crypto
from .broker import canonical

POLICY_SCHEMA_VERSION = "1"
REQUIRED_FIELDS = ("policy_schema_version", "policy_ref", "version", "body",
                   "fingerprint", "key_id", "signature")


class PolicyError(ValueError):
    """The policy is not a valid, signed, unmodified policy."""


def policy_body(*, containment: dict[str, Any], authorization: dict[str, Any],
                version: str = "1") -> dict[str, Any]:
    """Assemble a policy body: resource limits plus authorization rules."""
    return {
        "version": str(version),
        "containment": dict(containment),
        "authorization": dict(authorization),
    }


def policy_fingerprint(body: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(body)).hexdigest()


def _signed(doc: dict[str, Any]) -> bytes:
    return canonical({key: value for key, value in doc.items() if key != "signature"})


def sign_policy(body: dict[str, Any], *, secret: bytes, key_id: str,
                policy_ref: str) -> dict[str, Any]:
    """Sign a policy body. Development keys only in this phase."""
    if not isinstance(policy_ref, str) or not policy_ref.strip():
        raise PolicyError("policy_ref must be a non-empty string")
    document = {
        "policy_schema_version": POLICY_SCHEMA_VERSION,
        "policy_ref": policy_ref,
        "version": str(body.get("version", "1")),
        "body": body,
        "fingerprint": policy_fingerprint(body),
        "key_id": key_id,
    }
    document["signature"] = crypto.sign(_signed(document), secret).hex()
    return document


def load_policy(document: dict[str, Any] | str, *, public_key: bytes) -> dict[str, Any]:
    """Verify a policy's signature and fingerprint, and refuse anything modified."""
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"policy: not valid JSON ({exc})") from exc
    if not isinstance(document, dict):
        raise PolicyError("policy: must be an object")
    for field in REQUIRED_FIELDS:
        if field not in document:
            raise PolicyError(f"policy: missing field {field!r}")
    body = document["body"]
    if not isinstance(body, dict):
        raise PolicyError("policy: body must be an object")
    if document["fingerprint"] != policy_fingerprint(body):
        raise PolicyError("policy: fingerprint does not match the body: the policy was modified")
    try:
        signature = bytes.fromhex(document["signature"])
    except (TypeError, ValueError) as exc:
        raise PolicyError(f"policy: signature is not hexadecimal ({exc})") from exc
    if not crypto.verify(_signed(document), signature, bytes(public_key)):
        raise PolicyError("policy: signature does not verify under the trusted policy key")
    return document


def decide(policy: dict[str, Any], *, action: str, resource: str) -> dict[str, Any]:
    """The one decision function. Deterministic, deny-by-default, rebuildable."""
    authorization = (policy.get("body") or {}).get("authorization") or {}
    rules = authorization.get("rules") or []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rule_action = rule.get("action")
        if rule_action not in (action, "*"):
            continue
        prefix = rule.get("resource_prefix", "")
        if prefix and not str(resource).startswith(str(prefix)):
            continue
        return {
            "decision": str(rule.get("decision", "deny")),
            "reason": str(rule.get("reason", "")),
            "matched_rule": rule,
            "policy_ref": policy.get("policy_ref", ""),
        }
    return {
        "decision": str(authorization.get("default", "deny")),
        "reason": "no rule matched; the policy default is deny",
        "matched_rule": None,
        "policy_ref": policy.get("policy_ref", ""),
    }
