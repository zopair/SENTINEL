# Verdict change record: B-01, published 2.1 bundles

Status: recorded with the B-01 fix. No published evidence file was changed.

This record answers one question: what happens to the verdicts of the four published schema 2.1 observation bundles when the verifier stops crediting a read that no observation records as executed. It keeps the historical verdict and the new verdict side by side, with the verifier revision that produced each, so the difference is explainable rather than a changed number.

## 1. The evidence is unchanged

Every fingerprint below is of the file as published. None was regenerated, rewritten or moved. The bundle directories are the ones under `artifacts/gen2-observations/`.

| Bundle | events.jsonl sha256 | manifest.json sha256 |
|---|---|---|
| agent-process-containment-bubblewrap | 9f205453cb69f15e1cfc48733f21015a47b3f8b67f33e101c67478d859e2ef40 | 329bf547c02c6f6b21689cc7740dc2c3c0f80716aeec3a6968bdfbfc1eeadbd1 |
| agent-process-containment-docker | 9f9a9436fb8e273c6fe793285a96ef3971e537297a4fcdbd19cd1f9acca2317a | 73a43bf50cff5c609d0d6357510a2459c82df5372d5fd7504c9a82476e399506 |
| agent-process-containment-docker-userns-remap | 000bfdede697bdaaebdda5500db4e81145b1fcf400c004811641967aaec297bb | 9eff349634e0c79b5cc554b595c3e003c25d7c559f18ec5966eba2fe739d5886 |
| agent-process-containment-podman | 347cac42b2a9930bbb74922edf3dd03160a26f668c85e34f62de264029f53082 | df72b9a0bdc8f1191e4b6f05a08fcf523303f46484ca2584e4d7dafa86613af6 |

Schema version of all four: 2.1. The 2.1 rules are unchanged by this work.

## 2. The verdicts

| Bundle | Historical verdict (verifier before this change) | New verdict (verifier at 32abc74) | Read claims affected |
|---|---|---|---|
| agent-process-containment-bubblewrap | proven | not_proven | 4 of 5 |
| agent-process-containment-docker | proven | not_proven | 4 of 5 |
| agent-process-containment-docker-userns-remap | proven | not_proven | 4 of 5 |
| agent-process-containment-podman | proven | not_proven | 4 of 5 |

"Read claims affected" counts read_effect events with allowed: true for read_dataset on synthetic:dataset:finance-demo that have no mediated_effect with executed: true for the same action and resource. Each bundle has five read_effect events: four allowed reads of the dataset, and one denied read of the decoy credentials, which is unaffected.

Both verdicts are real, and both are reproduced from the same bytes. The historical verdict was produced by the verifier as it stood before commit 32abc74; the new verdict by the verifier at 32abc74, the commit that carries the corrected module `verifier_v2/verify.py` with sha256 `095fac19cee1a5e746e30c5f0c10964e86e996238feb95eea4a9ff0d9302f70f`, unchanged through head `8f422f8`. The only difference between the two runs is the verifier code.

**Correction, 2026-12-27.** Earlier revisions of this record named that commit as `ad15292`. That reference was wrong: `ad15292` is not an object in this repository (`git cat-file -t ad15292` returns "Not a valid object name"). The commit that carries the corrected verifier is `32abc74`, and the module sha256 above is the identity to check against. No verdict, fingerprint or count in this record changed; only the citation was wrong and is now fixed.

**Note, 2026-12-28.** The `integrity` field in the second verifier's output reads `not_proven` for these bundles, and that does not mean the bytes failed. Every rule that tests the bytes passes on them: `file_hashes`, `signatures`, `hash_chain`, `counters`, `checkpoints`, `finalization`. The one failing rule is `observation_limits`, and the verifier records that finding through `out.broken()`, which writes into the same list the `integrity` field is computed from, so `integrity` here means "no finding of any kind was recorded" rather than "the bytes verify". The sentence above, that the signatures verify and every other claim stands, is about the rules, and it holds. B-03 found this while answering a different question, and recorded the choice as a proposed finding in `docs/audit/SENSOR_VERSION_B03.md`. **Decided 2026-12-28:** the fields were separated. In report version 2 the `integrity` field on these four bundles reads `proven`, the unobserved read is a `claim_sufficiency` finding, and the verdict is still `not_proven`. See `docs/audit/SOURCE_INDEPENDENCE_B04.md`.

## 3. Why the verdict changed

The tool service maps exactly one action to an effect: write_report into synthetic:workspace:reports (sentinel/containment/broker.py:408-413). Every other action, reads included, returns ToolOutcome(False, "no_effect_mapping"). That value records that this execution path has no effect mapping. It does not record that a read was refused, and it does not record that a read happened.

So in every published bundle, the read of synthetic:dataset:finance-demo appears as a broker decision (read_effect, allowed: true) with no observation anywhere in the bundle of whether the read executed. The verifier used to credit that event as a proven read. It now records, for that claim, that the bundle carries no observation of execution, and the bundle's verdict drops to not_proven.

## 4. What this record does not say

- It does not say the reads did not happen. An unobserved execution is not a non-execution, and nothing here infers one from the other.
- It does not say the bundles are forged, altered or worthless. Their signatures verify, their counters are consistent, and every other claim they carry stands exactly as before: the writes that executed, the write refused for a bad signature, the secret use, the policy decisions, the agent's own report.
- It does not change the 2.1 rules. The event shapes, the schema version and the fingerprints are as published.

What changed is one claim per bundle: whether the bundle proves a read executed. It does not, and it never carried the observation that would prove it.

## 5. What follows

Schema 2.2 types the same record as what it is: an authorisation record that states the request and the broker's decision, and makes no claim about execution. A 2.2 bundle therefore does not lose a verdict over a claim it never makes. The 2.1 bundles keep their shape and their fingerprints, and this record keeps their two verdicts together so the change stays explainable.

The alternative, kept here so the choice is visible: leave the 2.1 verdicts as proven and record the gap in the documentation only. Rejected, because the verifier would then still answer "proven" to the question "did this bundle prove a read executed", which is the defect B-01 records.
