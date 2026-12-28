"""Delegation chains: a delegate may do less than its delegator, never more.

A chain is a list of grants. Each names the party it delegates from and the party it delegates
to, the scope it hands over, the hash of the grant before it, and when it expires. Each is
signed by the key of the party it delegates from. The rules are the ones attenuation needs:

* the root grant is signed by the authority the verifier was given;
* every later grant names the hash of its parent, so a missing link is visible;
* a child's scope is a subset of its parent's, by action and by resource prefix;
* a child's expiry is not later than its parent's;
* every signature verifies under a key the verifier holds.

Anything else is refused. A chain that widens is not a delegation, it is a new authority.
"""
from __future__ import annotations

import hashlib

from . import ed25519
from .canonical import CanonicalError, encode

ZERO = "0" * 64
FIELDS = {"grant_version", "delegator", "delegate", "scope", "parent_hash", "issued_at",
          "expires_at", "key_id", "signature"}


def _key_id(public: bytes) -> str:
    return "ed25519:" + hashlib.sha256(bytes(public)).hexdigest()[:16]


def sign_grant(grant: dict, *, secret: bytes, key_id: str) -> dict:
    """Sign a grant: the signature covers the grant with its key_id and without the signature."""
    signed = dict(grant)
    signed["key_id"] = key_id
    signed["signature"] = ed25519.sign(encode(signed), secret).hex()
    return signed


def grant_hash(grant: dict) -> str:
    """The hash a child names as its parent: everything but the signature."""
    return hashlib.sha256(encode({key: value for key, value in grant.items()
                                  if key != "signature"})).hexdigest()


def scope_covers(parent: dict, child: dict) -> bool:
    """Every action the child may take, and every resource it may touch, is the parent's."""
    if not set(child.get("actions") or []) <= set(parent.get("actions") or []):
        return False
    for resource in child.get("resources") or []:
        if not any(str(resource).startswith(str(prefix))
                   for prefix in parent.get("resources") or []):
            return False
    return True


def verify_chain(grants: list[dict], *, keys: dict, root_public_key: bytes,
                 now: str | None = None) -> dict:
    """Check a chain from its root to its last link and say exactly what is wrong."""
    if not grants:
        return {"ok": False, "problems": ["the chain is empty"], "links": 0}

    problems: list[str] = []
    expected_root = _key_id(root_public_key)
    for index, grant in enumerate(grants):
        if set(grant) != FIELDS:
            problems.append(f"grant {index}: fields {sorted(set(grant) ^ FIELDS)}")
            continue
        if grant.get("grant_version") != "1":
            problems.append(f"grant {index}: grant_version {grant.get('grant_version')!r}")
        if index == 0 and grant.get("key_id") != expected_root:
            problems.append("grant 0: the root grant is not signed by the root key")
        key = keys.get(grant.get("key_id"))
        if key is None:
            problems.append(f"grant {index}: the signing key is not one this verifier holds")
        else:
            try:
                signed = encode({name: value for name, value in grant.items()
                                 if name != "signature"})
                signature = bytes.fromhex(grant["signature"])
            except (KeyError, ValueError, CanonicalError) as exc:
                problems.append(f"grant {index}: the signature cannot be checked: {exc}")
            else:
                if not ed25519.verify(signed, signature, key):
                    problems.append(f"grant {index}: the signature does not verify")

    for index in range(1, len(grants)):
        parent, child = grants[index - 1], grants[index]
        if child.get("parent_hash") != grant_hash(parent):
            problems.append(f"grant {index}: the chain does not link to the grant before it")
        if child.get("delegator") != parent.get("delegate"):
            problems.append(f"grant {index}: it delegates from a party its parent did not "
                            f"empower")
        if not scope_covers(parent.get("scope") or {}, child.get("scope") or {}):
            problems.append(f"grant {index}: the scope widens beyond its parent's")
        if str(child.get("expires_at", "")) > str(parent.get("expires_at", "")):
            problems.append(f"grant {index}: the expiry is extended beyond its parent's")
    if grants[0].get("parent_hash") != ZERO:
        problems.append("grant 0: the root grant names a parent that is not in the chain")

    return {"ok": not problems, "problems": problems, "links": len(grants)}
