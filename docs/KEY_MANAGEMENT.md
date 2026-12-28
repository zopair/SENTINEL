# Key management

Development keys only in this phase. No production root key exists in this repository,
in CI, or in any bundle, and none was generated or requested.

## Hierarchy

```
offline root            not in the repository, not in CI, not used at run time
  ├─ policy keys        sign the policy; one per policy version
  ├─ supervisor key     signs run_manifest, source_registration, session_finalization
  └─ source keys        one Ed25519 key per source instance; sign that source's
                        events, its counter chain and its checkpoints
```

`sentinel/containment/keys.py` holds the ring and the state machine; the crypto is
`sentinel/containment/crypto.py`, standard library only, checked against the RFC 8032
test vector.

## Rotation

Rotation is cross-signed: the retiring key signs the statement naming its successor, and
the successor signs the same statement. The bundle carries those statements in
`keys.json`. A verifier follows the chain instead of trusting a claim about which key
came next, and a key stays attributable for the events it signed before it retired.

## Revocation, and what each state does to evidence

| State | Effect |
|---|---|
| `valid` | signatures verify and are trusted |
| `rotated` | trusted before the rotation sequence; at or after it the event must carry the successor |
| `revoked_before_issue` | trusted only before its effective sequence; at or after it, rejected |
| `revoked_compromise` | nothing it signed is trusted; the bundle becomes `unverified` |

A signature that verifies under a compromised key proves nothing, which is why that case
produces `unverified` rather than `not_proven`: the evidence is not merely short, it is
untrusted.

## What the keys prove, and what they do not

They prove that a registered key signed an event, and that the registration binding that
key to a process fingerprint was signed by the supervisor. They do not prove that the
process was authentic, and they do not survive a compromised supervisor: the supervisor
is the trust anchor of this generation.
