# B-04 report: source independence, and separating integrity from sufficiency

Finding: B-04 of [BASELINE_AUDIT.md](https://github.com/zopair/SENTINEL/blob/audit/baseline-phase-0/docs/audit/BASELINE_AUDIT.md)
(PR #17, `63d199b1`), plus the owner's decision to separate the verifier's fields. Phase: P2 and P3.
Branch: `p4/source-independence`, cut from the B-03 head `a4af522`. No merge, no tag, no release,
`main` untouched.

Every number below comes from a command whose output is quoted next to it.

## 1. What was examined

`sentinel/containment/gen2.py` (key creation and source registration),
`sentinel/containment/recorder.py` (`add_source`, `record`, key storage),
`sentinel/containment/broker.py` (`_LineServer`, `BrokerServer`, `ToolServer`, the token signing
key), `sentinel/containment/harness.py` (which starts those servers and what it records about
them), and `verifier_v2/verify.py` (what the report says about all of it).

## 2. The key lifecycle, traced

| Step | Where | What actually happens |
|---|---|---|
| Supervisor and policy keys created | `gen2.py:55-56` | `generate_keypair()` twice, inside the process that will supervise the run |
| Source keys created | `gen2.py:78-81` | one `generate_keypair()` per source, in the same loop, in the same process |
| Storage | `recorder.py:153` | `self._sources[source] = {"secret": secret, ...}`: the recorder keeps every source's private key |
| Registration | `recorder.py:157-167` | a `source_registration` event signed **by the supervisor**, carrying `pid`, `start_time`, `exe_sha256` |
| Signing | `recorder.py:record` → `_append(secret=entry["secret"])` | each event is signed with the key the recorder holds, on behalf of the source |
| Destruction | process exit | no zeroization; the keys live until the interpreter exits |

The registration's `pid` is `os.getpid()` of the process that calls `add_source`, which is the
supervisor. Every source therefore registers with the supervisor's own process id.

## 3. Are the broker and the tool service separate processes?

No. `BrokerServer` and `ToolServer` are `_LineServer` instances, and `_LineServer.start()` runs
`threading.Thread(target=self._serve, name="sentinel-broker", daemon=True)`
(`broker.py:268-269`). The harness starts both in its own process (`harness.py:361-363`). The broker
also creates its token signing key in that process (`broker.py:170`, `self._secret = secrets.token_bytes(32)`).

So the sources are logical identities inside the supervisor's address space. Their keys are distinct;
the process is not. A compromised supervisor can sign as any of them, and it holds the broker's
token key in the same memory it holds everything else. The `secret_use` event used to describe that
key as "never visible to the supervisor"; it now says what is true: whether it is isolated from the
supervisor is not proven, because it is created in the supervisor's own process and its recorder
holds it.

## 4. What the verifier now reports about independence

`verify_bundle` returns `source_independence`: the state, each source's registered pid and whether it
has its own key, and the reasons the state is what it is. On the bubblewrap bundle:

    "state": "not_proven",
    "sources": {"broker": {"pid": 7044, "own_key": true, "registered_by": "supervisor"},
                "tool_service": {"pid": 7044, "own_key": true, "registered_by": "supervisor"}},
    "reasons": [
      "every source is registered with the supervisor's own pid (7044); a source inside the
       supervisor's process cannot be independent of it",
      "the sources share one process id",
      "no process attestation the supervisor could not produce: the registration is signed by the
       supervisor and the source keys are held by its recorder"]

The state is `not_proven` in every case, and that is deliberate rather than a placeholder. Nothing a
supervisor writes about itself can establish its own sources' independence, so the verifier states
the requirement that is missing instead of reading a distinct pid or a distinct key as proof. The
claim `source-independence` in `build_claims` says the same in words, with the registration events as
its evidence and the reasons as its gaps.

What proving it would take, stated so a later phase has a target and nothing here pretends to it:
each source in its own OS process, with a key generated there and never handed to the supervisor; a
registration the supervisor cannot author, for example one signed by the source itself and anchored
outside the supervisor; and an attestation channel the supervisor cannot forge. None of that is in
this MVP, and none of it is claimed.

## 5. The verifier's fields, separated by the owner's decision

The report used to have one `integrity` field that meant "no finding of any kind was recorded", so a
claim-level finding made a field named integrity read `not_proven` on bundles whose bytes were fine
(B-03 recorded the discrepancy). The owner decided to separate them. Report version 2:

| Field | Question it answers | What makes it `not_proven` |
|---|---|---|
| `integrity` | are the bytes, signatures, hash chain, counters and authenticity intact? | a hash, signature, chain, counter, schema or activation problem |
| `claim_sufficiency` | do the observations support the claim being made? | an unobserved execution, a read outside its coverage scope, a claim resting on the agent's own account |
| `completeness` | are the expected sources present within the declared scope? | a missing source, an unfinalized source, a finalization that disagrees with the log |
| `verdict` | the worst of the three, with `unverified` above `not_proven` | inherits the worst dimension |

The four published bundles, unchanged, at this branch:

    agent-process-containment-bubblewrap               integrity=proven sufficiency=not_proven completeness=proven verdict=not_proven
    agent-process-containment-docker                   integrity=proven sufficiency=not_proven completeness=proven verdict=not_proven
    agent-process-containment-docker-userns-remap      integrity=proven sufficiency=not_proven completeness=proven verdict=not_proven
    agent-process-containment-podman                   integrity=proven sufficiency=not_proven completeness=proven verdict=not_proven

That is the result the owner specified: the bytes are intact, the evidence does not carry the claim,
the record is complete, and the verdict stays `not_proven`. B-01's unobserved read is now a
`claim_sufficiency` problem and is no longer reported as damage to the bytes.

Compatibility, stated because it matters: the bundles are untouched, their hashes are the pinned
ones, and the verdict does not move. What moves is the `integrity` field on these four bundles, from
`not_proven` to `proven`, and that is the correction the owner asked for rather than a re-grading.
Any consumer that read the old field as "the claim holds" was reading it wrong before and must now
read `claim_sufficiency`; `report_version: 2` marks the change, and the historical values are kept in
`specs/sensor_version_resolution.json` under `states_before_b04`.

## 6. Negative controls

`tests/test_source_independence.py`, 17 tests, written before the change. The ones that matter here:

- separate logical keys in one process are still `not_proven`;
- a repeated pid is not independence;
- distinct pids without a process attestation are still `not_proven`;
- no registrations prove nothing;
- a bundle whose bytes are intact but whose claim is unsupported reads `integrity=proven`,
  `claim_sufficiency=not_proven`, `verdict=not_proven`;
- the unobserved read appears in `claim_sufficiency_problems` and not in `integrity_problems`;
- the independence claim is `not_proven` and says so in its statement.

## 7. The B-03 resolution, now checked against git

`tests/test_source_independence.py` reads `specs/sensor_version_resolution.json` and, for every
derived entry, runs `git show <commit>:<file>` and compares the declared version with the recorded
one. It fails if the commit does not exist, if the file is missing at that commit, if the version
differs, or if the recorded provenance is invalid. The bubblewrap bundle is handled explicitly: it
is `recorded`, it names no commit, and the test refuses to invent one for it. The tests job checks
out with `fetch-depth: 0` so the history is present in CI.

## 7a. The containment step that the field separation broke, and the test it was missing

The first CI run on this branch (52259867436) failed all four containment jobs while the test suite
passed. The step `scripts/verify_gen2_bundle_v2.py` requires that, on a 2.1 bundle, the second
verifier *names* the unobserved read, and it looked for that name only in `integrity_problems`.
After the separation the name is in `claim_sufficiency_problems`, so the step refused a bundle the
verifier had answered correctly:

    "v2_verdict": "not_proven",
    "v2_integrity_problems": [],
    "why": "schema 2.1 must name the unobserved read; the second verifier did not"

The step now reads both lists, and prints them both. The gap that let this through was in the tests:
`tests/test_verify_v2_ci_step.py` pinned the decision function with a list it built itself, so it
never noticed which list the real verifier writes to. It now also runs the script against a
published 2.1 bundle and requires exit 0, which is the check that would have failed in CI before.

## 7b. Every place the documents called the broker external, and what changed

B-04's finding makes a documentation sweep necessary: "external" reads as a separate process with its
own boundary, and that is not what the code does. Every occurrence found, with what it said and what
it says now.

| Where | Before | After | Why |
|---|---|---|---|
| `README.md:69` | "an external broker authorizes requests, and a tool service executes permitted effects" | the broker and tool service are "components **inside the supervisor's process**", with independence reported `not_proven` | it was the sentence an enterprise reader would take as a process boundary |
| `README.md`, the Mermaid diagram | three sibling boxes, one labelled "External authorization broker" | a subgraph boundary around supervisor, broker and tool service, each labelled "thread in this process", plus a caption: "The diagram is a dataflow, not a process boundary" | the picture said boundary; the code says thread |
| `docs/AGENT_PROCESS_CONTAINMENT.md:18-19` | `S[Supervisor process] -->\|owns\| B[External broker]` | `-->\|contains\| B[Authorization broker<br/>thread in the same process]`, with the same caption added | the arrow said "owns", the label said "external"; both were wrong in opposite directions |
| `docs/ENTERPRISE_TECHNICAL.md:43` | "a supervisor outside the sandbox, a broker that mediates tool requests, a tool service that executes permitted effects" | kept, with one sentence added: the broker and tool service are threads in the supervisor's process and independence is `not_proven` | "outside the sandbox" is true and is about the agent; the sentence never claimed a supervisor boundary |
| `docs/HISTORY_BOOK.md:17` | "an external authorization broker" | "external to the agent's sandbox and inside the supervisor's process" | the historical claim was about the sandbox, and now says so |
| `docs/HISTORY_BOOK.md:46` | "An external broker mediated requests" | same correction as above | same |
| `docs/PROJECT_INVENTORY.md:124` | "Separate agent process, external broker, supervisor and verifier" | "Separate agent process; broker and tool service inside the supervisor's process; verifier" | the row listed the broker as a separate thing from the supervisor |
| `docs/TECHNICAL_WRITEUP.md:37` | "Evidence counts only from sources outside the sandbox: the supervisor, the broker and the tool service" | kept unchanged | the sense is outside the *agent's* sandbox, which is true, and the sentence makes no claim about the supervisor's boundary |
| `artifacts/*/report.html` (four bundles) | "a broker outside the sandbox" | kept unchanged | published evidence, not edited; the sense is correct for the agent's sandbox |
| `docs/AGENT_RUNTIME.md:25` | "Future external-agent adapters must be separate out-of-process implementations" | kept unchanged | it is about future adapters, not this broker |

The rule applied: correct the wording where it describes the broker or the tool service as outside
the supervisor; keep it where it describes them as outside the agent's sandbox, and say which sense is
meant when the sentence could be read either way.

## 8. Tests and CI

    $ pytest tests/test_source_independence.py -o addopts="" -q
    17 passed in 2.53s

    $ pytest tests/test_verify_v2_ci_step.py -o addopts="" -q
    7 passed in 2.75s

    $ pytest -o addopts="" -q                                  # at 0a5b913
    447 passed in 100.47s (0:01:40)

    $ pytest -o addopts="" -q                                  # at 096f336, docs only
    447 passed in 99.26s (0:01:39)

429 before this branch: 17 new tests and one added to the CI-step file. Numbers are locally measured; the CI run for the branch head is
linked from the pull request.

The four published bundles' `events.jsonl` hashes, before and after this branch, are the pinned ones
(`9f205453cb69f15e…`, `9f9a9436fb8e273c…`, `000bfdede697bdaa…`, `347cac42b2a9930b…`), and
`tests/test_reference_bundles.py` pins every file of every published bundle.

## 9. What is proven, what is inferred, what is not tested

- **Proven by a run:** the four bundles' four dimensions above; the independence state and its
  reasons; the 447-test suite at `0a5b913`, re-run at `096f336` after the documentation
  commit with the same result; the version check against git.
- **Inference, stated as such:** that the broker and tool service share the supervisor's address
  space is read from the code (`threading.Thread` in `_LineServer.start`) and from their registrations
  carrying one pid. It is not proven by an external observer of a live process.
- **Not tested:** a run with sources in genuinely separate processes, because the MVP has none. The
  verifier's `not_proven` is therefore correct for every bundle this repository can produce today.
- **Not claimed:** that separating the fields makes any claim stronger. It makes the report honest
  about which question failed.

## 10. Findings

- **Closed:** B-04's reporting half. Independence is no longer inferable from the bundle: it is
  reported as `not_proven` with reasons, and the claim says so. The false statement about the broker
  key is gone from the events this code writes.
- **Open, stated:** operational independence itself. It needs process separation, keys the supervisor
  never holds, and an attestation it cannot forge.
- **Closed:** the field overload B-03 found, by the owner's decision, with `report_version: 2`.

## 11. Links

- Branch: `p4/source-independence`, cut from `a4af522`.
- Tests: `tests/test_source_independence.py`.
- Resolution record: `specs/sensor_version_resolution.json`.
- Baseline: PR #17, `63d199b1`.
