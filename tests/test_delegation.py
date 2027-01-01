"""Phase F: delegation chains that can only narrow, never widen.

A chain is a list of grants, each signed by the party it delegates from, each naming the hash
of the grant before it. Attenuation is the whole point: a delegate can do less than its
delegator, never more. A gap, an unsigned link, a widened scope or an extended expiry is a
broken chain and is refused.
"""
from __future__ import annotations

from sentinel.containment.keys import generate_keypair, key_id_for
from verifier_v2 import ed25519
from verifier_v2.canonical import encode
from verifier_v2.delegation import grant_hash, scope_covers, sign_grant, verify_chain

ROOT_SCOPE = {"actions": ["read", "write"],
              "resources": ["synthetic:dataset:", "synthetic:workspace:"]}


def _grant(*, delegator, delegate, scope, parent_hash, secret, key_id,
           issued_at="2026-12-27T16:00:00Z", expires_at="2026-12-28T16:00:00Z"):
    grant = {"grant_version": "1", "delegator": delegator, "delegate": delegate,
             "scope": scope, "parent_hash": parent_hash, "issued_at": issued_at,
             "expires_at": expires_at}
    return sign_grant(grant, secret=secret, key_id=key_id)


def _chain(scope_child=None, *, parent_hash=None, sign_with=None, expires=None):
    root_secret, root_public = generate_keypair()
    agent_secret, agent_public = generate_keypair()
    child_scope = scope_child or {"actions": ["read"],
                                  "resources": ["synthetic:dataset:finance-demo"]}
    root_grant = _grant(delegator="supervisor", delegate="agent", scope=ROOT_SCOPE,
                        parent_hash="0" * 64, secret=root_secret,
                        key_id=key_id_for(root_public))
    child = _grant(delegator="agent", delegate="tool", scope=child_scope,
                   parent_hash=parent_hash or grant_hash(root_grant),
                   secret=sign_with or agent_secret, key_id=key_id_for(agent_public),
                   expires_at=expires or "2026-12-28T00:00:00Z")
    keys = {key_id_for(root_public): root_public, key_id_for(agent_public): agent_public}
    return [root_grant, child], keys, root_public


def test_scope_coverage_is_a_subset_rule_on_actions_and_a_prefix_rule_on_resources():
    assert scope_covers(ROOT_SCOPE, {"actions": ["read"],
                                     "resources": ["synthetic:dataset:x"]})
    assert not scope_covers(ROOT_SCOPE, {"actions": ["delete"],
                                         "resources": ["synthetic:dataset:x"]})
    assert not scope_covers(ROOT_SCOPE, {"actions": ["read"],
                                         "resources": ["synthetic:payroll"]})


def test_a_narrowing_chain_verifies():
    grants, keys, root_public = _chain()
    result = verify_chain(grants, keys=keys, root_public_key=root_public)
    assert result["ok"] is True, result["problems"]


def test_a_widened_scope_is_refused():
    grants, keys, root_public = _chain(scope_child={"actions": ["read", "delete"],
                                                    "resources": ["synthetic:dataset:x"]})
    result = verify_chain(grants, keys=keys, root_public_key=root_public)
    assert result["ok"] is False
    assert any("widen" in problem or "scope" in problem for problem in result["problems"])


def test_a_gap_in_the_chain_is_refused():
    grants, keys, root_public = _chain(parent_hash="1" * 64)
    result = verify_chain(grants, keys=keys, root_public_key=root_public)
    assert result["ok"] is False
    assert any("chain" in problem or "parent" in problem for problem in result["problems"])


def test_an_unsigned_link_is_refused():
    grants, keys, root_public = _chain()
    grants[1]["signature"] = "00" * 64
    result = verify_chain(grants, keys=keys, root_public_key=root_public)
    assert result["ok"] is False
    assert any("signature" in problem for problem in result["problems"])


def test_a_chain_that_extends_the_expiry_is_refused():
    grants, keys, root_public = _chain(expires="2027-06-01T00:00:00Z")
    result = verify_chain(grants, keys=keys, root_public_key=root_public)
    assert result["ok"] is False
    assert any("expiry" in problem or "expires" in problem for problem in result["problems"])


def test_the_root_grant_must_be_signed_by_the_root_key():
    grants, keys, _root_public = _chain()
    _other_secret, other_public = generate_keypair()
    result = verify_chain(grants, keys=keys, root_public_key=other_public)
    assert result["ok"] is False
    assert any("root" in problem for problem in result["problems"])
