# B-04, part two: the four properties as a proof model

Draft, on `p4/source-independence` only. `main` is `f7ab04f8edac31d46040651c859ffe06b4e08b15`,
identical to `origin/main`. No merge, no tag, no release. AEGIS and NEXVITA untouched, MIT
unchanged, the A–F specification not reopened.

**Every number below was measured at commit `0ff00ee6d7ecad0e24a35b128165329f87dfb5b6`**, which
carries the code and the tests. The commit that carries this report sits directly on top of it and
is the delivered head; PR #21 and the delivery message name that single SHA. Where a figure was
not read from a command or a CI log, the text says so.

The architecture reference is the README diagram: the broker and the tool service are threads
inside the supervisor's process, the kernel and `/proc` are outside it, the agent is a separate OS
process, and the bundle is a file.

---

## 1. The four properties and their results

| Property | Result | What would make it `proven` |
|---|---|---|
| Process independence | `not_established` | a source runs in an OS process the supervisor does not own, and a party the supervisor cannot forge says so |
| Key separation | `partial` | distinct keys **and** distinct custody: no single process able to sign as every source |
| Observation independence | `partial` | the channel is outside the supervisor **and** the record of it is not written by the party the observation is evidence against |
| Supervisor trust | `not_established` | an attestation produced outside the supervisor (TPM or remote attestation), verified without trusting the bundle |

Each property is computed independently in `verifier_v2/properties.py` and reported beside the
verdict. None is folded into `integrity`, `claim_sufficiency`, `completeness` or `verdict`, and
none may raise another. Every property carries a `scope` field saying what it is not about.

**What `not_established` means here.** It is about the processes of the evidence sources, measured
against the supervisor's process. It is not a claim that the agent is uncontained: the agent runs
in its own OS process, the bundle records that, and containment is a different question answered
elsewhere. The agent is not an evidence source, and its separation says nothing about whether the
records the sources produced are independent of the supervisor.

**Process independence — not established.** The decisive line is code, not an absence:
`sentinel/containment/gen2.py` registers every source with `pid=os.getpid()`, the supervisor's own
pid. The table in section 2 shows the broker and the tool service at pid 7044, the supervisor's.
A distinct pid for the agent does not help: the supervisor launches it, writes its pid down, and
holds the key it signs with.

**Key separation — partial.** The identity half is proven from the bundle: the broker's key is
`ed25519:52fd54c817a3a61d`, the tool service's `ed25519:bfb3904b4b709ff6`, and every signature
verifies under the key bound to its source. The custody half is not, because
`sentinel/containment/recorder.py` keeps a secret for every source in one process.

**Observation independence — partial.** The channels named in the bundle are outside the
supervisor (`/proc`, peer credentials). The record is not: on the bubblewrap bundle, **29 of the
observation events are emitted and signed by the supervisor itself, and 21 of those describe
another component**. The data originates outside the supervisor; the account of it is the
supervisor's. As of schema 2.3 that is now a recorded fact rather than an inference (section 3).

**Supervisor trust — not established.** No event is signed by a party other than the supervisor or
the sources whose keys it holds. The supervisor is the trust root for source registration, key
management, event signing, observation collection, bundle writing and verdict reconstruction, and
its compromise reaches all six.

## 2. The components, their processes and their trust boundaries

Printed from the model, not transcribed:
`python scripts/component_table.py artifacts/gen2-observations/agent-process-containment-bubblewrap --markdown`

| Component | OS pid | Logical identity | Key | Observation source | Boundary | Recorded by | Trust dependency |
|---|---|---|---|---|---|---|---|
| supervisor process | 7044 | supervisor | ed25519:ce1dc7f1943ef96e | broker, broker peer credentials + /proc of that pid, supervisor | its own OS process | not recorded | itself: it is the trust root, and nothing outside attests it |
| authorization broker (thread) | 7044 | broker | ed25519:52fd54c817a3a61d | not recorded | inside the supervisor process | not recorded | the supervisor, which registered it and holds its key |
| mediated tool service (thread) | 7044 | tool_service | ed25519:bfb3904b4b709ff6 | not recorded | inside the supervisor process | not recorded | the supervisor, which registered it and holds its key |
| synthetic agent process | 7071, 7124, 7178, 7231, 7284, 7443 | not registered as a source in this bundle | not recorded | broker peer credentials + /proc of that pid | a separate pid from the supervisor's 7044, observed by the kernel | not recorded | the supervisor, which recorded the observation |
| kernel and /proc | not recorded | not a source: it emits no events | not recorded | the channel the supervisor reads (code) | outside the supervisor process | not applicable: it records nothing | none claimed: nothing in the bundle attests what it returned |
| evidence bundle | not applicable | the files under the bundle directory | no key of its own: it carries signatures | not applicable | a file on disk | not recorded | the supervisor that wrote it |
| verifier | not recorded | whoever runs it | holds the public keys it was given | not applicable | outside the bundle: it is not an event | not applicable | the public keys and anchor it was given out of band |

Per-component proof levels are carried in the JSON the same script prints without `--markdown`,
under `components[].proof`.

Three cells are worth reading twice.

The supervisor's trust dependency is **itself**: it is the root, and stating that is the point of
the row. Its key id `ed25519:ce1dc7f1943ef96e` comes from the envelope `key_id` of the
supervisor-signed events, not from `keys.json`: that file carries the registered sources only
(`broker`, `tool_service`), so there is no supervisor entry to read it from. Every other key in the
table is a registration field.

The agent's pid is **observed, not registered**. The bubblewrap bundle registers two sources and no
agent, so the row cannot come from a registration. It comes from `namespace_observation`,
`details.network_view.peer_pid`: the pid the kernel reported, through peer credentials, for the
process that connected to the broker. There are six, and none of them is the supervisor's 7044.
That is the only real process boundary in the picture that the bundle shows rather than asserts,
which is why its proof level reads `partial` rather than `not_established`: the pid is observed
distinct, but the supervisor launched the process and wrote the observation down.

Six pids is not six launches, and the bundle says which is which. It records eight
`sandbox_process` events, that is eight launches of the agent in this run, with exit codes 0, 0, 0,
0, 0, 3, 3 and 137. Six of the eight `namespace_observation` events carry a peer pid; the other two
carry `null`, because those two launches failed before they ever connected to the broker. The
broker answers one request per connection (`sentinel/containment/broker.py`) and the agent opens a
connection per request (`sentinel/containment/agent_process.py`, `_call`), so a peer pid identifies
a process, not a request: one process that asks three times appears as one pid.

The row says so in its own column: every row carries a `pid_basis` cell, printed in the JSON, that
names the event type and field its pid came from or says why it has none.

## 3. Key lifecycle and where keys live

| Stage | Where | Evidence |
|---|---|---|
| Generation | `gen2.py`: one keypair per source, generated in the supervisor's process | code |
| Handover | `recorder.add_source(..., secret=..., public=..., pid=os.getpid())` | `gen2.py`, `recorder.py` |
| Retention | every source secret is held in `EvidenceRecorder._sources[...]["secret"]`, one process, one dict | `recorder.py` |
| Use | the recorder signs each event with the source's secret; a source cannot sign for itself | `recorder.py` |
| Publication | `keys.json` carries public keys, pids, start times and exe hashes only | `recorder.write_bundle` |
| Rotation | `rotate_source_key` records both signatures and names the old key in the bundle | `recorder.py` |
| Recording identity (2.3) | `recorded_by` on every event and on every source registration; `emitter_pid` on every event | `schema.py`, `recorder.py` |

One custodian, several identities. That is what makes key separation `partial`: the identities are
real and verifiable, the custody is not separated.

## 4. Observation channels and what each proves

| Channel, as the bundle names it | What it can prove | What it cannot |
|---|---|---|
| `/proc` and peer credentials | that the supervisor read a process's credentials and state at a moment | that the process is not the supervisor's, or that the reading was not staged |
| filesystem counts before and after | that the supervisor's view of a directory changed | that nothing else changed it |
| broker decisions recorded by the supervisor | what the broker decided, per the supervisor's record | that the broker ran outside the supervisor |

Two bundle-level facts carry the argument: 29 observation events are emitted by the supervisor and
21 of them describe another component; and, in schema 2.3, every event names the recorder and the
pid it was emitted at, so "who recorded this" is checkable instead of assumed.

**What `recorded_by` and `emitter_pid` are, and are not.** They are provenance data, signed by the
supervisor, about the supervisor's own work. They make the recorder question answerable and the
answer checkable against the registration; they are not an attestation from outside, and they do
not raise observation independence or any other property on their own. A supervisor that lied would
sign the lie as readily as the truth. The value they add is that the claim is now explicit and
falsifiable by a party that can check the bundle against something else.

## 5. Code and documentation changes

`git diff --stat 9d644fc..0ff00ee`:

```
 docs/DOCUMENTATION_INDEX.md       |   1 +
 docs/audit/FOUR_PROPERTIES_B04.md | 226 +++++++++++++++++++++
 scripts/component_table.py        |  55 +++++
 sentinel/containment/gen2.py      |  10 +-
 sentinel/containment/harness.py   |   6 +-
 sentinel/containment/recorder.py  |  18 +-
 sentinel/containment/schema.py    |  30 ++-
 tests/test_four_properties.py     | 228 +++++++++++++++++++++
 tests/test_schema_23.py           | 139 +++++++++++++
 verifier_v2/properties.py         | 412 ++++++++++++++++++++++++++++++++++++++
 verifier_v2/verify.py             |  75 ++++++-
 11 files changed, 1180 insertions(+), 20 deletions(-)
```

That range covers the code commit, and it includes an earlier draft of this report which this
commit rewrites; the stat for the delivered range (`9d644fc..head`) is printed next to the diff in
PR #21 and in the delivery message, from the command that produced it.

What changed, in words:

- `verifier_v2/properties.py` (new): the four properties with their definitions, evidence, limits
  and tests; the seven-component table; `PROPERTY_MODEL_VERSION = 1`.
- `verifier_v2/verify.py`: the report carries `properties`, `components`, `schema_version_read` and
  `recorder_identity`; a new rule cross-checks each event's recorder and emitter pid against the
  registration its source was given, as a sufficiency problem, never an integrity one.
- `sentinel/containment/schema.py`: schema 2.3 with `recorded_by` and `emitter_pid` on the
  envelope and `recorded_by` on a source registration. The schema stays closed: those fields are an
  error in a 2.2 event.
- `sentinel/containment/recorder.py`, `gen2.py`, `harness.py`: new runs emit 2.3.
- `tests/test_four_properties.py` (17 tests), `tests/test_schema_23.py` (6 tests).
- `scripts/component_table.py`: prints the table for a bundle, JSON or markdown.

### Scope of each change set

Two numbers are in circulation and they measure different things. Both are read, not estimated:

| Range | Files | What it is |
|---|---|---|
| `p3/sensor-version..p4/source-independence` | 32 files, 1823 insertions, 63 deletions | the whole B-04 branch, from the base the PR was opened against |
| `a4af522..9d644fc` | 24 files, 622 insertions, 43 deletions | B-04 before the four-property extension |
| `9d644fc..114ecb8` | 11 files, 1201 insertions, 20 deletions | the four-property extension alone |

`git merge-base p3/sensor-version p4/source-independence` is `a4af522`, the B-03 head, so PR #21's
base branch is `p3/sensor-version` and its diff carries every B-04 commit: 15 commits from
`e38be2b` to `114ecb8`. Three files appear in both B-04 ranges, which is why 24 + 11 - 3 = 32.
The 32 files are not B-02 and B-03 work: those are in the base branch, and the B-03 files that do
appear here appear because B-04 edited them, for example six added lines in
`docs/audit/SENSOR_VERSION_B03.md` from the documentation sweep.

So the review of the four-property model is the 11-file range, and the review of B-04 as a whole is
the 32-file range from the PR's base.

## 6. Tests and their actual results

```
pytest -o addopts="" -q
470 passed in 103.18s (0:01:43)
```

470 = 447 at `9d644fc` + 17 four-property tests + 6 schema 2.3 tests.

The schema 2.3 tests on their own:

```
pytest tests/test_schema_23.py -o addopts="" -q
6 passed in 1.55s
```

The four-property tests on their own:

```
pytest tests/test_four_properties.py -o addopts="" -q
17 passed in 0.41s
```

The negative tests are the deliverable, so here is what they do when the model lies. The properties
module was mutated to return `proven` for every property from the same evidence:

```
8 failed, 9 passed in 0.44s
```

Restored:

```
17 passed in 0.41s
```

The eight failures are: distinct pids do not establish independence; two sources sharing a key is
not key separation; a failed signature is not key separation; an external observation source is not
recorder independence; observation independence needs a recorded recorder; supervisor trust is
never established from inside; no property upgrades another; properties never raise the verdict.

Schema 2.3 has its own negative test: a bundle whose second event is recorded by
`supervisor:recorder-impostor` while the registration names `supervisor:recorder` yields
`integrity=proven` and `claim_sufficiency=not_proven` with the mismatch named in
`claim_sufficiency_problems`. Intact bytes, wrong account, and the verdict says so.

## 7. Effect on the historical bundles and their fingerprints

None. The four published bundles stay at 2.1, keep their bytes, and still verify with
`integrity=proven`, `claim_sufficiency=not_proven`, `completeness=proven`, `verdict=not_proven`.
Their `events.jsonl` hashes are pinned in `tests/test_schema_23.py` and were read again here:

```
9f205453cb69f15e1cfc48733f21015a47b3f8b67f33e101c67478d859e2ef40  agent-process-containment-bubblewrap
9f9a9436fb8e273c6fe793285a96ef3971e537297a4fcdbd19cd1f9acca2317a  agent-process-containment-docker
000bfdede697bdaaebdda5500db4e81145b1fcf400c004811641967aaec297bb  agent-process-containment-docker-userns-remap
347cac42b2a9930bbb74922edf3dd03160a26f668c85e34f62de264029f53082  agent-process-containment-podman
```

The verifier reads both generations: `schema_version_read` is `["2.1"]` for these four and
`["2.3"]` for a new run. `recorder_identity` reads `["not recorded"]` for the historical bundles,
which is the honest answer, and the four-property model states it as a limit rather than filling it
in from the code.

## 8. Remaining proof limits

- **Process independence and supervisor trust stay `not_established`.** No evidence inside the
  bundle can change that. They need an attestation produced outside the supervisor and verified
  without trusting it. Documented as a requirement, not implemented.
- **Observation independence stays `partial`.** The recorder is now named per event, which makes the
  question answerable, but the answer is the supervisor: a separate recorder process writing
  records the supervisor cannot produce is the minimum to change the level.
- **Key separation stays `partial`** while one process holds every secret.
- **The synthetic agent is observed but not registered in the 2.1 bundles.** Its pid comes from
  peer credentials, not from a registration, so its key and recorder read "not recorded". New 2.3
  runs register it and the row carries those fields too; the historical bundles were not touched.
- **The agent's separate process is not independence.** It is launched by the supervisor, its pid is
  written by the supervisor, and its key is held by the supervisor.

## 9. Commit, PR, CI

- Measurements at `0ff00ee6d7ecad0e24a35b128165329f87dfb5b6`; this report is the commit directly
  on top of it, and that commit is the delivered head.
- PR [#21](https://github.com/zopair/SENTINEL/pull/21), draft, base `p3/sensor-version`. The
  description names the head and the CI run for it.
- `main` is `f7ab04f8edac31d46040651c859ffe06b4e08b15`, identical to `origin/main`.
