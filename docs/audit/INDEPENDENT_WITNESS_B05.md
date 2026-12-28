# B-05: an independent witness and external attestation, assessed

Draft, on `p5/independent-witness`, cut from `114ecb871cb9e56b4d62995b5d5231216c188d64` as
instructed, not from the B-04 branch after its clarifications. `main` is
`f7ab04f8edac31d46040651c859ffe06b4e08b15`, unchanged. No merge, no tag, no release, no paid
service.

This is a feasibility assessment, not a build: what a free environment can prove about a witness
and about external attestation, what it cannot, and what that does to the four properties.

Every number below comes from a run whose command is printed next to it.

---

## 1. What was built, and why this small

`sentinel/containment/witness.py` (190 lines) and `tests/test_witness.py` (9 tests). The witness
keeps a signed, append-only list of the digests it was given: one entry per event, plus one for the
finalization. `witness_problems()` compares a bundle against that list. It is deliberately the
smallest thing that can answer the question, because the question is what a witness buys, not what
a service can be built around it.

Nothing else changed. No schema change, no bundle change, no new dependency, no network service.

## 2. What the experiments show

```
pytest tests/test_witness.py -o addopts="" -q
9 passed in 1.86s
```

| Tamper | Caught | By what |
|---|---|---|
| an event edited after witnessing | yes | the content no longer hashes to the witnessed digest |
| an event deleted | yes | witnessed but missing from the bundle |
| two events swapped | yes | the bundle's order is not the order the witness saw |
| the run stops reporting before finalization | yes, as a prefix | the witness never saw a finalization; later events were never witnessed |
| a forged bundle witnessed after the fact | **no** | the witness has nothing to compare the digests against |
| a bundle edited before the witness ever saw it | **no** | same |
| a witness killed mid-run | it leaves a prefix | a prefix is a valid prefix; completeness is not provable |

The last three are the limits, and they are tested as limits rather than described as caveats. The
fourth line is the one that matters for the four properties: **a witness does not put the record
beyond the reach of the party the record is evidence against.**

## 3. The alternatives, and what each would prove

| Option | Free? | What it would prove | Why it is not the answer here |
|---|---|---|---|
| Witness as a second process on the same host (built) | yes | edits, deletions and reordering after witnessing are detectable | the same party starts both processes and holds both keys; a different pid is not independence |
| Witness on a second machine over SSH | yes if one exists | the digest list survives the supervisor's disk | needs a second machine, a credential the supervisor does not hold, and an operator; the supervisor still supplies the digests, so it proves intactness, not truth |
| Public append-only log (a free public ledger or timestamping service) | free tier | a digest existed at a time, visible to a third party | discloses evidence metadata publicly; availability and terms are outside our control; still proves existence, not truth |
| RFC 3161 timestamp from a free timestamp authority | free tier | the digest existed at a stated time, signed by a third party | same as above, one degree stronger on time, nothing on independence of the recorder |
| TPM or remote attestation | hardware-dependent | the supervisor ran specific code in a measured state | no TPM on the machines this runs on; cloud attestation is not free at the scale this needs |
| Separating the recorder into its own process with its own key and permissions | yes | the recording is not done in the supervisor's address space | the supervisor still starts it, and it still receives the observations from the supervisor; it moves one of the four properties, not all of them, and needs the recorder to stop holding the sources' secrets |

The pattern is the same in every row: a witness makes **after-the-fact** change detectable. None of
them makes the **account itself** independent, because in each case the supervisor supplies what is
witnessed.

## 4. Before and after, property by property

| Property | B-04 | B-05 | Why it did not move |
|---|---|---|---|
| Process independence | `not_established` | `not_established` | the witness is a second process started by the same party; a different pid is not independence |
| Key separation | `partial` | `partial` | the witness holds its own key, but the supervisor generates it and could sign as it; custody is still one process |
| Observation independence | `partial` | `partial` | the witness receives digests of the supervisor's records; it does not observe the agent, and it does not record anything the supervisor did not hand it |
| Supervisor trust | `not_established` | `not_established` | nothing attests the supervisor; a witness it starts and feeds is not an attestation |

No grade was raised, and the model's own rule is why: a property is raised only by evidence a party
the supervisor does not control produces. The witness is not that party, and the report says so
rather than dressing a second process as one.

## 5. The decision

**What is proven, by a run:** a witness in a free configuration detects editing, deletion,
reordering and truncation of a bundle after the fact, and detects nothing about whether the account
is true.

**What remains unproven:** everything the four properties were already missing. Independence needs
the record to be produced by a party the supervisor cannot sign for; external attestation needs
hardware or a third party, and neither is available free here.

**What would close it, and what it would cost:** a recorder in its own process, holding its own
key, started by something other than the supervisor, plus an attestation of that process from
outside (TPM or a remote service). That is an architectural change beyond the MVP, and the
requirement is recorded here rather than implemented as a second process that looks independent
and is not.

## 6. Tests and results

```
pytest tests/test_witness.py -o addopts="" -q
9 passed in 1.86s

pytest -o addopts="" -q
479 passed in 102.29s (0:01:42)
```

479 = 470 at `114ecb8` + 9 witness tests. The four published bundles are untouched by this branch
and their hashes are pinned in `tests/test_schema_23.py`.

One number needs explaining before someone finds it. The first CI run for this branch
(52276292744) reported `480 passed`, one more than the 479 collected here. It was a
`pull_request` run whose merge base was `p4/source-independence` as it stood when PR #22 was
opened, so its checkout carried B-04's clarification commit `91d609a` as well: 470 + 9 + 1 = 480.
The PR's base was moved to `p3/sensor-version` afterwards, for the reason given in section 7, and
the run for the head after this note is measured against that base.

## 7. Commit, PR, CI

- Branch `p5/independent-witness`, cut from `114ecb871cb9e56b4d62995b5d5231216c188d64`.
- The head SHA and the CI run for it are named in the delivery message and in the PR, from the
  command output that produced them.
- `main` is `f7ab04f8edac31d46040651c859ffe06b4e08b15`, identical to `origin/main`.
