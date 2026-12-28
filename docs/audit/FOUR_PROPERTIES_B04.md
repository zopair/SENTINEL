# B-04, part two: the four properties as a proof model

Status: draft, on `p4/source-independence` only. `main` is `f7ab04f`, unchanged. No merge, no
tag, no release. The four published bundles and their fingerprints are untouched.

This report answers the nine items of the owner's work order of 28 December, in his order. Every
number here was read from a command or a CI log; where something was not read, the cell says so.

The architecture reference is the README diagram at `9d644fc`: the broker and the tool service
are threads inside the supervisor's process, the kernel and `/proc` are outside it, the agent is
a separate OS process, and the bundle is a file.

---

## 1. The four properties and their results

| Property | Result | What would make it `proven` |
|---|---|---|
| Process independence | `not_established` | a source runs in an OS process the supervisor does not own, and a party the supervisor cannot forge says so |
| Key separation | `partial` | distinct keys with distinct custody: no single process able to sign as every source |
| Observation independence | `partial` | the channel is outside the supervisor **and** the record of it is not written by the party the observation is evidence against |
| Supervisor trust | `not_established` | an attestation produced outside the supervisor (TPM or remote attestation) and verified without trusting the bundle |

Definitions, evidence, limits and tests for each are in `verifier_v2/properties.py` and are
rendered per bundle; nothing in this table is written by hand at report time except the
requirement column.

**Process independence.** Not established, and the reason is a line of code rather than an
absence: `sentinel/containment/gen2.py` registers every source with `pid=os.getpid()`, the
supervisor's own pid. On the bubblewrap bundle the table shows `broker` and `tool_service` both
at pid `7044`, the supervisor's. A distinct pid for the agent does not help: the supervisor
launches it, writes its pid down, and holds the key it signs with.

**Key separation.** Partial. The bundle proves the identity half: each source has its own key id
(bubblewrap: broker `ed25519:52fd54c817a3a61d`, tool service `ed25519:bfb3904b4b709ff6`) and
every signature verifies under the key bound to its source. It cannot prove the custody half,
because `sentinel/containment/recorder.py:151` keeps a secret for every source in one process.

**Observation independence.** Partial, and this is the distinction the work order asked for. The
channels named in the bundles are outside the supervisor (`/proc`, peer credentials). The record
is not: on the bubblewrap bundle, **29 of the observation events are emitted and signed by the
supervisor itself, and 21 of those describe another component**. The data originates outside the
supervisor; the account of it is the supervisor's.

**Supervisor trust.** Not established. No event is signed by a party other than the supervisor or
the sources whose keys it holds, so the supervisor is the trust root for source registration, key
management, event signing, observation collection, bundle writing and verdict reconstruction.
Its compromise reaches all six.

## 2. The components, their processes and their trust boundaries

From `python scripts/component_table.py artifacts/gen2-observations/agent-process-containment-bubblewrap`
(the JSON is the artefact; this is its content):

| Component | OS pid | Logical identity | Key | Observation source | Boundary | Trust dependency |
|---|---|---|---|---|---|---|
| broker | 7044 | `broker` | `ed25519:52fd54c817a3a61d` | not recorded | thread in the supervisor | the supervisor, which registered it and holds its key |
| tool_service | 7044 | `tool_service` | `ed25519:bfb3904b4b709ff6` | not recorded | thread in the supervisor | the supervisor |
| kernel and /proc | not recorded | not a source: it emits no events | no key: it signs nothing | the channel the supervisor reads (code) | outside the supervisor | none claimed: nothing in the bundle attests what it returned |
| evidence bundle | not applicable | the files under the bundle directory | no key of its own: it carries signatures | not applicable | a file on disk, written by the supervisor's recorder | the supervisor that wrote it |
| verifier | not recorded | whoever runs it | holds the public keys it was given | not applicable | outside the bundle: it is not an event | the public keys and anchor given out of band |

The synthetic agent does not appear in this bundle's registrations, and the table says so rather
than inventing a row: the bubblewrap bundle registers two sources, not three. Where a cell has no
value in the bundle, it reads "not recorded".

Identity and process are separate columns on purpose: the broker's identity is `broker` and its
process is the supervisor's. Reading either as the other is the mistake the model exists to stop.

## 3. Key lifecycle and where keys live

| Stage | Where | Evidence |
|---|---|---|
| Generation | `sentinel/containment/gen2.py`: one keypair per source, generated in the supervisor's process | code |
| Handover | `recorder.add_source(..., secret=..., public=..., pid=os.getpid())`: the secret goes to the recorder, the public key into the registration event | `gen2.py`, `recorder.py:149` |
| Retention | every source secret is held in `EvidenceRecorder._sources[...]["secret"]`, one process, one dict | `recorder.py:151` |
| Use | the recorder signs each event with the source's secret; a source cannot sign for itself | `recorder.py:200` |
| Publication | `keys.json` carries public keys, pids, start times and exe hashes only; no private key is written | `recorder.write_bundle` |
| Rotation | `rotate_source_key` records both signatures; the old key is named in the bundle | `recorder.py:169` |

The lifecycle is one custodian, several identities. That is what makes key separation `partial`:
the identities are real and verifiable, the custody is not separated.

## 4. Observation channels and what each proves

| Channel (as named in the bundles) | What it can prove | What it cannot |
|---|---|---|
| `/proc` and peer credentials | that the supervisor read a process's credentials and state at a moment | that the process is not the supervisor's, or that the reading was not staged |
| filesystem counts before and after | that the supervisor's view of a directory changed | that nothing else changed it |
| broker decisions recorded by the supervisor | what the broker decided, per the supervisor's record | that the broker ran outside the supervisor |

The bundle-level fact that matters: 29 observation events in the bubblewrap bundle are emitted by
the supervisor, 21 of them about another component. An external channel plus a supervisor-written
record is `partial`, never `proven`.

## 5. Code and documentation changes

`git diff --stat 9d644fc..51a17c1`: 4 files changed, 509 insertions, 1 deletion.

- `verifier_v2/properties.py` (new, 267 lines): the four properties, their definitions, evidence,
  limits and tests; the component table; `PROPERTY_MODEL_VERSION = 1`.
- `verifier_v2/verify.py` (+9, -1): the report now carries `properties` and `components` beside the
  verdict. Neither is folded into `integrity`, `claim_sufficiency`, `completeness` or `verdict`.
- `tests/test_four_properties.py` (new, 192 lines, 14 tests).
- `scripts/component_table.py` (new, 42 lines): prints the table and the four answers for one
  bundle, with "not recorded" where the bundle carries nothing.

Documentation in this commit is limited to this report. The README and
`docs/AGENT_PROCESS_CONTAINMENT.md` diagrams already carry the process boundary from `096f336`
and `b247e06`.

## 6. Tests and their actual results

```
pytest tests/test_four_properties.py -o addopts="" -q
14 passed in 0.42s

pytest -o addopts="" -q
461 passed in 100.55s (0:01:40)
```

461 = 447 at `9d644fc` + 14 new. The four published bundles still verify with
`integrity=proven, claim_sufficiency=not_proven, completeness=proven, verdict=not_proven`.

The negative tests are the deliverable. To show they bite, the module was mutated so every
property returns `proven` from the same evidence:

```
8 failed, 6 passed in 0.45s
```

Then restored:

```
14 passed in 0.42s
```

The eight that fail under the mutation are the ones that matter: distinct pids do not establish
independence, two sources sharing a key is not key separation, a failed signature is not key
separation, an external observation source is not recorder independence, observation independence
needs a recorded recorder, supervisor trust is never established from inside, no property upgrades
another, and properties never raise the verdict.

## 7. Effect on the historical bundles and their fingerprints

None. `sha256sum artifacts/gen2-observations/*/events.jsonl`, before and after this work:

```
9f205453cb69f15e1cfc48733f21015a47b3f8b67f33e101c67478d859e2ef40  agent-process-containment-bubblewrap
9f9a9436fb8e273c6fe793285a96ef3971e537297a4fcdbd19cd1f9acca2317a  agent-process-containment-docker
000bfdede697bdaaebdda5500db4e81145b1fcf400c004811641967aaec297bb  agent-process-containment-docker-userns-remap
347cac42b2a9930bbb74922edf3dd03160a26f668c85e34f62de264029f53082  agent-process-containment-podman
```

The report gained two keys and lost none; no bundle was rewritten, and no schema version changed.

## 8. Remaining proof limits

- **The recorder is not recorded per event.** The work order asks the verifier to know who
  recorded each event. Today the envelope has no such field, so the answer is the same for every
  event in every bundle: the supervisor's recorder, established from the code, not from the
  evidence. Closing this needs an envelope field (a schema 2.3 with a recorder identity and the
  emitter's pid) and a verifier that cross-checks it against the registration. It is not done in
  this commit, and no bundle claims it is.
- **Observation independence stays `partial`** until the recorder is not the party the
  observation is evidence against. A separate recorder process, writing signed records that the
  supervisor cannot produce, is the minimum. This is a larger change than the MVP carries.
- **Process independence and supervisor trust are `not_established`** and no amount of evidence
  inside the bundle can change that. They need an attestation from outside the supervisor.
- **The agent's separate process is not independence.** It is launched by the supervisor, its pid
  is written by the supervisor, and its key is held by the supervisor.

## 9. Commit, PR, CI

- Branch `p4/source-independence`, head `51a17c1dc46ac8510b5eeb399688a5f44f3b8984`.
- PR [#21](https://github.com/zopair/SENTINEL/pull/21), draft, base `p3/sensor-version`.
- CI for this head: recorded in the PR description when the run completes; the run for the
  previous head `9d644fc` is [52265319873](https://github.com/zopair/SENTINEL/actions/runs/52265319873),
  8 jobs success, `commit-gen2-evidence` skipped, `447 passed in 103.12s`.
- `main` is `f7ab04f8edac31d46040651c859ffe06b4e08b15`, identical to `origin/main`.
