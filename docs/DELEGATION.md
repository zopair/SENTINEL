# Delegation chains: narrowing only

A delegation chain is a list of grants, from an authority down to the party that acts. The
rule that makes a chain worth anything is attenuation: **a delegate may do less than its
delegator, never more.** Everything here exists to enforce that and to make a broken chain
visible.

## A grant

| Field | Meaning |
|---|---|
| `grant_version` | `"1"` |
| `delegator`, `delegate` | who hands over authority, and to whom |
| `scope` | `actions` (exact names) and `resources` (prefixes) |
| `parent_hash` | the hash of the grant before it, or 64 zeros for the root |
| `issued_at`, `expires_at` | canonical times |
| `key_id`, `signature` | the delegator's key, and its Ed25519 signature over the grant without the signature |

## What the verifier checks

1. The root grant is signed by the key the verifier was given. A chain that starts anywhere
   else is not rooted.
2. Every link's signature verifies under a key the verifier holds.
3. Every link names the hash of the grant before it. A gap is visible because the hash does
   not match, and a deleted link cannot be papered over.
4. Every link delegates from the party its parent empowered. A delegate cannot hand on
   authority it never received.
5. Every link's scope is a subset of its parent's: actions by set membership, resources by
   prefix. A widening action or a resource outside the parent's prefixes is refused.
6. Every link expires no later than its parent. A child that outlives its parent would be
   authority that appears from nowhere.

`verifier_v2.delegation.verify_chain` returns every problem it found, not only the first, so a
broken chain can be fixed rather than guessed at.

## What a chain does not prove

A chain proves who was authorised to do what, and that the authorisation narrowed. It does not
prove the delegate did only what the chain allows: that is what the mediated events in a
bundle are for, and the two only meet when a policy decision cites a grant. It does not prove
the delegator was honest or that the root key was uncompromised.

The `delegation_grant` event type stays reserved in the evidence schema. Chains are artefacts
that accompany evidence, like anchors, and adding them to the bundle format would change a
record that is already fixed.
