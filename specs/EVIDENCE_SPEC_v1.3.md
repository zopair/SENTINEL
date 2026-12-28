# SENTINEL evidence specification, version 1.3

Status: **frozen**. This document supersedes 1.1 and 1.2 in one place only: it defines an
**anchor**, the evidence that a bundle existed at a time and has not been replaced since,
and it says what a verifier does when it is asked to check one. Everything else is
unchanged: a bundle is still judged by the version its events declare (2.0 under 1.1, 2.1
under 1.2), and no rule of 1.1 or 1.2 is relaxed here.

Versions 1.0, 1.1 and 1.2 are kept unchanged beside this one.

## 13. Anchoring

An anchor is evidence, kept **outside the bundle**, that a bundle with a given manifest hash
was recorded in an append-only log at a position that cannot be rewritten without the log's
key. Nothing about the bundle changes: no file is added to it, and a bundle that is anchored
is byte-identical to the same bundle unanchored.

### 13.1 The log

The log is a Merkle tree in the shape RFC 9162 describes. Its leaves, in order, are the
bundles that were anchored:

* `leaf = sha256(0x00 || manifest_sha256_bytes)`, where `manifest_sha256_bytes` are the 32
  raw bytes of the bundle's `manifest.json` digest;
* `node = sha256(0x01 || left || right)`;
* the root of a tree with `n` leaves is defined recursively, splitting at the largest power
  of two smaller than `n`.

### 13.2 The anchor artifact

For each anchored bundle the log publishes one file, `anchors/<run_id>.anchor.json`:

| Field | Meaning |
|---|---|
| `anchor_version` | MUST be `"1"` |
| `log_id` | the log this anchor belongs to |
| `bundle_manifest_sha256` | hex sha256 of the bundle's `manifest.json` bytes |
| `run_id` | the run the anchored bundle belongs to |
| `tree_head` | the signed head of the log at the moment of anchoring |
| `inclusion` | `leaf_index`, `leaf_hash`, and `audit_path` (list of hex node hashes) |

`tree_head` carries `log_id`, `tree_size`, `root_hash`, `timestamp`, `key_id` and `signature`,
where the signature is Ed25519 over the canonical form of the head without `key_id` and
`signature`, under the anchoring authority's key.

### 13.3 What a verifier does

A verifier is told the anchoring authority's public key out of band. It MUST NOT read a key
from the anchor to check the anchor. Given a bundle and an anchor artifact:

1. No anchor supplied: the bundle is **unanchored**. Integrity and completeness may still be
   `proven`.
2. The head's signature does not verify, or its `key_id` is not the key given: **unverified**.
3. `bundle_manifest_sha256` differs from the bundle's own digest, `run_id` differs from the
   bundle's, the head's `log_id` differs from the anchor's, or `leaf_hash` is not the hash of
   the bundle's manifest digest: **not_proven**.
4. The inclusion path does not rebuild the head's `root_hash` at `leaf_index` in a tree of
   `tree_size` leaves: **not_proven**.
5. Otherwise the bundle is **anchored**, and its verdict is the verdict its integrity and
   completeness earned.

A verifier given no anchor key MUST behave exactly as 1.1 and 1.2 say, and MUST report
`anchored: false`, so a caller cannot mistake silence for an anchor.

### 13.4 Consistency

Two heads of the same log are consistent when the leaves of the older are the first leaves of
the newer, in order. A log that presents two different histories to two observers is running
a split view; the only defence is that observers compare heads, which is what a monitor is
for. A verifier that is given two heads MUST check that the older is a prefix of the newer,
and a broken consistency proof is **not_proven**.

### 13.5 Rotation and compromise

The anchoring authority's key may rotate. A rotation statement names the old key, the new key
and the leaf index from which the new key applies, and is signed by both keys. A head signed
by a successor verifies when the rotation statement verifies under the key the verifier was
given.

A key that is declared compromised at leaf index `n` makes every anchor at index `n` or later
**not_proven**: the log can no longer show that those entries were not written by whoever held
the compromised key. Anchors before `n` keep their standing, because their inclusion paths
were published before the compromise.

### 13.6 What an anchor proves, and what it does not

An anchor proves that the bundle whose manifest has this digest was recorded at this position
in this log, and that the log's head was signed by the authority at that time. It proves the
fingerprint and the ordering, after anchoring.

It does not prove that the bundle's content was true when it was recorded, that the anchoring
authority is honest or independent, that `timestamp` is the true time, or that no other log
exists. A party holding the authority's key can sign any head it likes. What an anchor buys is
that the bundle cannot be quietly replaced or reordered afterwards without contradicting a
signed head that others may already hold.

## 14. Outside this specification

Unchanged from 1.2, and extended by section 13.4: this specification says nothing about the
honesty of the anchor key holder or the truth of the time it records.
