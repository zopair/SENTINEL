# Anchors for the injection-chain bundles

Each bundle under `artifacts/injection-chain/` is anchored here: an append-only log of bundle
manifest digests (`log.jsonl`), a signed tree head over that log, and one anchor per run carrying the
inclusion proof that ties the bundle's `manifest.json` to that head
(`injection-chain-<variant>-001.anchor.json`).

`public_key.hex` is the public half of the anchoring key, and it is the only half in the repository.
The private half is a development key the operator holds outside the repository; without it the
committed anchors can be checked but not extended. If it is lost, a new key starts a new log, and the
old anchors stay verifiable with the old public key.

What an anchor proves: this bundle's manifest digest is the one that was in the log when the head was
signed, and the head has not changed since. What it does not prove: anything about a party who can
rewrite the log, this key and the bundle in the same commit. That rewrite is visible in the history;
it is not prevented.

Checking one:

```bash
python -m sentinel.injection_chain verify --bundle-dir artifacts/injection-chain/document
python -m sentinel.injection_chain tamper-demo --bundle-dir artifacts/injection-chain/document
```
