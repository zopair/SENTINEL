# B-07: final integration, verification and MVP closure

Branch `p7/mvp-closure`, cut from `1fa57484d299025395b36b7598309bb281b1224c` as instructed.
`main` is `f7ab04f8edac31d46040651c859ffe06b4e08b15`, identical to `origin/main`. No merge, no tag,
no release, no paid service. AEGIS and NEXVITA untouched; B-01 to B-06 not re-reviewed.

Every number in this report was read from a command or a CI log, and each is printed with the
command that produced it. Where a figure was not read, the text says so.

---

## 1. The architecture, and where the trust boundary is

```mermaid
flowchart LR
    subgraph S["Supervisor process — the trust root"]
        H[harness]
        R["in-process recorder<br/>holds every source secret<br/>signs as every source"]
        M["independent_mirror<br/>optional, off by default<br/>no CI job enables it"]
    end
    subgraph I["Independent Recorder Process"]
        K["Ed25519 key<br/>generated inside,<br/>never written to disk"]
        L["append-only log<br/>signed digests,<br/>provenance per record"]
    end
    KRN["kernel and /proc<br/>outside both processes"]
    V["verifier<br/>public keys supplied out of band"]
    KRN -->|"reads /proc and peer credentials"| H
    R -->|"events, signed per source"| B["evidence bundle<br/>events.jsonl, schema 2.3"]
    H ~~~ K
    H -->|"one digest per event<br/>over a Unix socket"| K
    M -.->|"when enabled"| K
    K --> L
    L -->|"records + signatures"| V
    B --> V
    K -->|"public key only"| V
```

**Independent Recorder Process:** started by the supervisor with `spawn`, running as the same user
on the same machine, holding its own key. Separation of control is not proven, and the optional
`independent_mirror` that would feed it is off by default with no CI job producing a bundle through
it.

The left box is the supervisor's process; the box on its right is the **Independent Recorder
Process**, started by the supervisor with `spawn`, running as the same user on the same machine and
holding its own key. Separation of control is not proven. The optional `independent_mirror` that
would feed it is off by default, and no CI job produces a bundle through it. The one channel that
does not originate with the supervisor is the kernel and `/proc` on the far left, which the harness
reads. The boundary that matters is the dashed truth rather than the solid picture: the supervisor is
the trust root, and the recorder adds a second signature over the supervisor's account rather than
moving that boundary. It does not move the boundary.

## 2. What is implemented and tested, and what is not

| Item | Status | Evidence |
|---|---|---|
| Recorder started with `spawn`, not `fork` | implemented and tested | `multiprocessing.get_start_method()` on this platform returns `fork`; the recorder starts with an explicit `spawn` context and reports it in `recorder_start.json` |
| No inheritance of the supervisor's memory or keys | tested | a probe set in the parent before start reads `not-set` in the child; the private key is never written to disk |
| Recorder's own key, public half published only | implemented and tested | `recorder_public.hex` is the only key material on disk |
| Signed, append-only log with chain | implemented and tested | digest, signature and chain checks in `verify_recorder_log` |
| Every record says whether it was observed or relayed | implemented and tested | `provenance: relayed` on every record this integration can produce, and the verifier reports that none is an independent observation |
| Integration with the main recording path | implemented, opt-in, **not enabled by default** | `EvidenceRecorder.independent_mirror`, `None` unless set; a real published bundle replays into the recorder and verifies |
| A run in CI that produces a bundle through the mirror | **not done** | no CI job sets the mirror, so no published bundle was produced through it. Enabling it changes what a run writes, and the four published bundles must stay byte-identical |
| Recorder under its own UID, started by init | design only | needs provisioning and root; documented in section 7 |
| Public key delivered out of band | design only | the PoC reads the key from the recorder's directory, which the supervisor can read |
| External attestation (TPM or remote) | not possible here | no TPM on the machines this runs on; no free remote attestation at this scale |

## 3. The four properties

| Property | State | What would move it |
|---|---|---|
| Process independence | `not_established` | a recorder started by something other than the supervisor, under its own UID, with an attestation the supervisor cannot forge |
| Key separation | `partial` | keys held by parties that cannot read each other's memory: a different UID or a different host |
| Observation independence | `partial` | observations the recorder makes itself, rather than digests of observations the supervisor made |
| Supervisor trust | `not_established` | an attestation of the supervisor's code and state from outside it |

No grade moved in B-06 or B-07, and `tests/test_mvp_closure.py` asserts that a different pid and a
different key change neither the properties nor the verdict.

## 4. Limits of each claim, and threats this cannot detect

| Claim | What it is worth | What defeats it |
|---|---|---|
| "the bundle's bytes are intact" | a run of the verifier over the bundle | a supervisor that recomputes hashes and re-signs with the source keys it holds |
| "the recorder signed these digests" | a signature check under a key supplied out of band | the supervisor reading the recorder's memory as the same user, or rewriting the log |
| "no event was added or removed after recording" | the recorder's log versus the bundle | a supervisor that never tells the recorder, or that stops it |
| "the recorder did not inherit the supervisor's secrets" | `spawn` plus the probe | nothing in this design; it is a property of the start method, and it is tested |
| "the observations are independent of the supervisor" | nothing yet | every observation is made by the supervisor |

Threats the system cannot detect, stated plainly: a supervisor that fabricates a whole run before
any recording begins; a supervisor that reads the recorder's private key from process memory; a
supervisor that replaces the recorder binary; a verifier given a public key by the same party that
wrote the log; and any event the supervisor chose never to report at all.

## 5. Tests, CI and reproducibility

```
pytest tests/test_mvp_closure.py -o addopts="" -q
11 passed in 3.43s

pytest tests/test_independent_recorder.py -o addopts="" -q
12 passed in 1.74s

pytest -o addopts="" -q
509 passed in 111.70s (0:01:51)
```

509 = 494 at `1fa5748` + 12 recorder tests + 11 closure tests, less the two recorder tests that were
rewritten in place. The CI run for the final head, its per-job conclusions and its test count are in
the delivery message, taken from the logs that produced them.

Reproducibility: the four published bundles still verify from a clean checkout with
`python scripts/verify_gen2_bundle_v2.py <bundle>`; their `events.jsonl` hashes are pinned in
`tests/test_schema_23.py` and `tests/test_mvp_closure.py`.

## 6. Integration status with the main SENTINEL path

The primary recording path is `sentinel/containment/recorder.py`: one in-process recorder that holds
every source secret and signs each event. The independent recorder is attached to it through a
single optional attribute, `independent_mirror`, which is `None` by default. When it is set, every
event the recorder appends is also handed to the mirror, which signs the digest in its own process.

That is a real integration point, and it is tested: `test_the_main_recorder_can_mirror_events_to_the_independent_one`
shows an event recorded through the main path appearing in the recorder's log, and
`test_a_real_published_bundle_replays_into_the_recorder_and_verifies` shows a published bundle's
events verifying against the recorder. What is **not** done, and is not claimed: no CI job sets the
mirror, so no published bundle has been produced through it. Turning it on by default would change
what a run writes and put the four published bundles' byte-identity at risk, which the standing
rules forbid. The minimum to enable it is a run configuration that sets the mirror and a decision
about whether bundles then carry the recorder's public key.

## 7. Deferred external requirements

1. A recorder under its own UID, owning its log directory, started by init or an operator. Free, but
   operational: it needs provisioning and root once per machine.
2. The recorder's public key delivered out of band, the way the supervisor's and policy keys already
   are.
3. An attestation the supervisor cannot forge: a TPM quote over the recorder's code, or a remote
   attestation service. Hardware or a third party.
4. Observations the recorder makes itself, which is an architectural change to how observations are
   produced.

None of the four can be satisfied by code in this repository alone, and none is simulated here.

## 8. Changelog and readiness

| Phase | Branch | Head | What it established |
|---|---|---|---|
| B-01 | `p1/read-effect-truth` | `3f6e6a8` | a read is an authorisation, not an effect |
| B-02 | `p2/sandbox-limits` | `aad06b6` | measured memory limits, unbounded-buffering regression test |
| B-03 | `p3/sensor-version` | `a4af522` | sensor versions resolved from the commit the bundle names |
| B-04 | `p4/source-independence` | `91d609a` | four properties answered separately; schema 2.3 provenance |
| B-05 | `p5/independent-witness` | `1c79b32` | a witness that catches edits, deletions, reordering, truncation |
| B-06 | `p6/independent-recorder` | `1fa5748` | a recorder in its own process with its own key |
| B-07 | `p7/mvp-closure` | this branch | integration point, acceptance tests, this report |

**PoC readiness:** a free-environment proof of concept that records, verifies and reports what it
proves. **Enterprise readiness:** not claimed. The four properties are what an enterprise reviewer
will read first, and three of them are `partial` or `not_established` for reasons that are
architectural and operational, not cosmetic.

**Intellectual property:** the licence is MIT and is unchanged by this branch; `LICENSE` and the
licensing history are untouched. No rights are asserted beyond what the repository already states.

## 9. Remaining issues

**Closure blockers: none.** Every closure condition is met by something in this branch or a previous
one, with the evidence named above.

**Future improvements, in the order they would matter:**

1. Enable the mirror in a run configuration and decide whether bundles then publish the recorder's
   public key (section 6).
2. Provision the recorder as a service under its own UID (section 7, item 1).
3. Deliver the recorder's public key out of band (item 2).
4. Attestation, when hardware is available (item 3).
5. Observations the recorder makes itself (item 4), which is the only one of the five that would
   move observation independence.

## 10. Verdict

**MVP CLOSED** — for the scope and limits stated in this report, and for no more than that.

The reasons, in the order of the closure conditions:

1. Tests and CI pass on the final head; the run and its counts are in the delivery message.
2. The `fork` problem is fixed: the recorder starts with `spawn` and the inheritance probe reads
   `not-set` in the child, which is a test rather than a claim.
3. The integration status is stated as it is: an opt-in mirror, tested, not enabled by any CI job,
   and no published bundle was produced through it.
4. All four properties and every trust boundary are documented without inflation; none was raised,
   and `tests/test_mvp_closure.py` asserts that a different pid or key cannot raise them.
5. Code, tests, report and README do not contradict each other; the README points at this report and
   states the same limits.
6. The remaining issues are listed and classified: none blocks closure, five are future
   improvements, four are external requirements.

The declared limits are not a failure of this phase: they are what a free environment cannot prove,
recorded where an enterprise reviewer will find them.
