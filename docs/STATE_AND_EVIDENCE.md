# Verified state and evidence, 2026-12-29

What this page is: the state of this repository as measured on 29 December 2026, with the source
for every line. Each number below was produced by a command run against a clone of this
repository or read from a live service on that date; the command or the URL is given beside it.
Where something could not be established, the line says so.

What this page is not: a conformance claim, a certification, an audit result, or a statement that
any part of this project is production software. It is a proof of concept. The scope of what the
evidence can support is in [WHAT_EVIDENCE_CAN_PROVE.md](WHAT_EVIDENCE_CAN_PROVE.md) and
[LIMITATIONS_AND_ROADMAP.md](LIMITATIONS_AND_ROADMAP.md).

Measured at: `main` = `89c919eb0021614d78c4f5bc5f439594e4e02a21`
("Merge pull request #37 from zopair/state-and-evidence-2026-12-29").

---

## 1. Licence and authorship

| Fact | Value | Source |
|---|---|---|
| Licence in force | Proprietary — all rights reserved | [LICENSE](../LICENSE), [LICENSING_HISTORY.md](legal/LICENSING_HISTORY.md) |
| Copyright holder | ALY HUSSEIN ZOPAIR and SENTINEL contributors | [LICENSE](../LICENSE), [COPYRIGHT.md](COPYRIGHT.md) |
| Package metadata | `license = "LicenseRef-Proprietary"`, version `1.0.0-rc.1` | [pyproject.toml](../pyproject.toml) |
| Git tag or GitHub release | None. `1.0.0-rc.1` is a release candidate named in the files, not a published release | [CHANGELOG.md](../CHANGELOG.md), [PUBLISHING.md](PUBLISHING.md) |

## 2. Test count, measured from a clean clone

| Fact | Value |
|---|---|
| Tests passed | **608** |
| Tests failed | 0 |
| Command | `python3 -m pytest -q` |
| Environment | Python 3.10.12, pytest 9.2.0, hypothesis installed, no network |
| Clone | fresh `git clone https://github.com/zopair/SENTINEL.git`, full history (553 commits), checked out at `89c919eb` |
| Measured on | 2026-12-29 |

The suite was run in four file groups and the totals summed (158 + 156 + 152 + 142 = 608), because
one uninterrupted run exceeded the 120 second limit of the shell it was started from. No test was
skipped by the runner and no failure was ignored.

The same command on `e9905da` on the same day gave 561 (153 + 146 + 121 + 141). The two numbers
differ because tests were added between those commits: #36 (the brokered model path) and #40 (the
real-model run) added `tests/test_model_broker.py` and `tests/test_model_path.py` and extended
`tests/test_event_schema.py`, 769 lines of test code in total. 608 is also the number the README
states.

One environment note, recorded because it changes the number: in a **shallow** clone
(`--depth 50`) two tests in `tests/test_source_independence.py` fail, because they read git
history that a shallow clone does not contain. With full history the same file passes 17 of 17.
Both counts above are full-history runs.

## 3. CI on `main`

All four workflows on `e9905da`, read from `https://api.github.com/repos/zopair/SENTINEL/actions/runs`
on 2026-12-29:

| Workflow | Run | Result |
|---|---|---|
| tests-and-security | [52385754785](https://github.com/zopair/SENTINEL/actions/runs/52385754785) | success, 6m 25s, 9 jobs: 8 success, 1 skipped by design (`commit-gen2-evidence`) |
| CodeQL | [52385754642](https://github.com/zopair/SENTINEL/actions/runs/52385754642) | success |
| Deploy SENTINEL presentation to GitHub Pages | [52385754574](https://github.com/zopair/SENTINEL/actions/runs/52385754574) | success |
| Scorecard supply-chain security | [52385754589](https://github.com/zopair/SENTINEL/actions/runs/52385754589) | success |

The skipped job is not a failure: `commit-gen2-evidence` is written to run only where it is meant
to write evidence back, and it reports `skipped` elsewhere. The run page shows it as a job with a
grey check, which is visible in the CI image below.

## 4. Conformance suite against the ACS audit-record family

| Fact | Value |
|---|---|
| Assertions | 12 |
| Committed evidence bundles the suite reads | 13 |
| Results | 156 (12 x 13) |
| Outcome | **100 PASS, 32 FAIL, 24 INCONCLUSIVE** |
| Suite self-test | `selftest: PASS (12 assertions on a canonical chain, 6 broken chains rejected)` |
| Re-checked | 2026-12-29, on branch `conformance/acs-audit-record-suite-20261228` (tip `4c95318`), by running `python3 conformance/acs_audit/acs_audit.py report --root .`; the regenerated report was byte-identical to the committed one |
| Report | [`conformance/acs_audit/REPORT.md`](https://github.com/zopair/SENTINEL/blob/conformance/acs-audit-record-suite-20261228/conformance/acs_audit/REPORT.md) |
| Where the report lives | On that branch only. **It is not on `main`**; the branch is unmerged |

What the 32 failures are, from the report: they are absent fields, not broken chains.

- `A2` request-hash, 12 of 13 bundles: no `request_hash` field on 74 of 74 records, so a verifier
  cannot isolate the request digest.
- `A3b` single-chain, 8 of 13 bundles: four chains inside one session (`agent_claim`, `broker`,
  `supervisor`, `tool_service`), so no single hash commits to the whole sequence.
- `A5b` effect-linked-to-authorisation, 12 of 13 bundles: no field names the authorisation an
  effect belongs to, so effects and authorisations can only be matched on a repeating pair.

`A6` attribution is INCONCLUSIVE in all 13 bundles. Signatures verify (80 of 80, 93 of 93
depending on the bundle), but one party operates both ends, so a valid signature shows that a
holder of the key produced the record, not which holder.

This is a run of an external standard's questions against our own records. It is not an ACS
conformance claim, and SENTINEL is not an ACS implementation (no Guardian, no JSON-RPC envelope,
no `ContextEntry`). The report says so in its own opening paragraphs.

## 5. Published container images

Read anonymously from the GitHub Container Registry API on 2026-12-29 (`ghcr.io/v2/.../manifests/`,
with a pull token, no credentials for the repository):

| Image | Digest | Notes |
|---|---|---|
| `ghcr.io/zopair/sentinel:1.0.0-rc.1` | `sha256:456e576ac630a4074f90b72d167762e79ccc2a51dfa10107920ea3f0c580fe25` | OCI image index: one `linux/amd64` image plus one `unknown/unknown` build-provenance attestation |
| `ghcr.io/zopair/sentinel:sha-b822968` | `sha256:456e576ac630a4074f90b72d167762e79ccc2a51dfa10107920ea3f0c580fe25` | same digest as the version tag |
| `ghcr.io/zopair/sentinel:sha-ce0606a` | `sha256:249fdeb29d9ca026597cdab13364971dc903f6710453c60522523b5aae6190c0` | earlier build |
| `ghcr.io/zopair/sentinel-mcp:1.0.0-rc.1` | `sha256:85a07fdfbbd37b583692fc4dcd5cab2262e56e3473eb1371a72d9c20ae072646` | the image the MCP registry entry names |

A correction to record: [PUBLISHING.md](PUBLISHING.md) says `1.0.0-rc.1` and `sha-ce0606a` were
both built from commit `ce0606a`. That no longer holds. `1.0.0-rc.1` is a moving tag and a later
run re-pushed it, so today it resolves to the digest that also carries `sha-b822968`
(commit `b822968`). The two tags now name different digests. The digest above is the one to pin.

What the image is not: a sandbox. It ships the `sentinel` command, the containment verifier and
the independent verifier. The containment experiments need a Linux host with bubblewrap or
rootless Podman, which the image does not provide.

## 6. MCP registry entry

| Fact | Value |
|---|---|
| Name | `io.github.zopair/sentinel` |
| Version | `1.0.0-rc.1` |
| Status | `active`, `isLatest: true` |
| Published | 2026-12-28T20:55:43.259533Z |
| Package | `oci` `ghcr.io/zopair/sentinel-mcp:1.0.0-rc.1`, transport `stdio` |
| Record URL | https://registry.modelcontextprotocol.io/v0/servers/io.github.zopair%2Fsentinel/versions/1.0.0-rc.1 (HTTP 200 on 2026-12-29) |
| Repository metadata | [server.json](../server.json) |

The registry entry says the package exists and passes the registry's own checks. It says nothing
about whether the software works, is secure, or is used by anyone. As of this date it has no
known users.

## 7. OpenTimestamps priority proof, Bitcoin-confirmed

The priority-date manifest is stamped and the stamp is confirmed in a Bitcoin block.

| Fact | Value |
|---|---|
| Document stamped | SENTINEL priority-date manifest, 3,439 bytes, SHA-256 `df79521aba8b10fd45a9593ec53adbb7c4a9ca58848fc235c797c9022ec63d2e` |
| Proof file | [`docs/evidence/sentinel-priority-manifest.txt.ots`](evidence/sentinel-priority-manifest.txt.ots), 1,842 bytes |
| Bitcoin attestation | block **982056** |
| Block hash | `000000000000000000021da5af977b6c9fdf045032d5a6b909854c156aff238e` |
| Block time | 2026-12-28T19:57:08Z |
| Merkle root inside the proof | `37e2b1ec24794847c2372fd9cea1634c6a99760e9a4a38c042ebc44c673628e8` |
| Merkle root of block 982056 | the same value, read from the block's own 80-byte header |
| Checked | 2026-12-29, by reading the attestation out of the proof and the header out of a public block explorer |

What it proves: the manifest's exact bytes existed no later than 2026-12-28T19:57:08Z, without
having to trust GitHub or the owner. The manifest lists, and each line was re-read from the GitHub
API on 2026-12-29 and matches:

- the repository, `https://github.com/zopair/SENTINEL`;
- the first commit, `4d85bd215ec53886501805b79e0fd33370adb30f`, 2026-11-04T01:58:48Z;
- the head of `main` when the manifest was written, `a9febece5402842d68a6468a432b7c8b3082f950`,
  2026-12-28T15:48:44Z;
- the five conformance commits: `c05e62f` 17:06:50Z, `9d2dd9b` 17:12:27Z, `d2a1f2c` 17:15:26Z,
  `2c867f8` 17:15:56Z, `4c95318` 17:24:17Z, all on 2026-12-28;
- the public comment on issue #311 in `GenAI-Security-Project/agent-control-standard`,
  https://github.com/GenAI-Security-Project/agent-control-standard/issues/311#issuecomment-8158275985,
  posted by `zopair` at 2026-12-28T17:18:47Z.

The manifest is committed beside the proof, at
[`docs/evidence/sentinel-priority-manifest.txt`](evidence/sentinel-priority-manifest.txt), exactly as
it was stamped and unedited, so its SHA-256 still matches and the proof can be re-verified end to
end from this repository alone (`ots verify docs/evidence/sentinel-priority-manifest.txt.ots`).

What it does not prove: not legal title, not a patent claim, and not that the facts listed are true
beyond what each line's own source says.

A separate, older stamp covers
[`docs/legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md`](legal/OWNER_INTELLECTUAL_PROPERTY_DECLARATION.md)
(`.ots`, 945 bytes, SHA-256 of the document
`f36970172c8e29daf5d92342e50e7ca80a664cbede4c09e2383998b6125f1957`). That one holds four
**pending** calendar attestations and no Bitcoin attestation, and
[DOCUMENTATION_INDEX.md](DOCUMENTATION_INDEX.md) describes it as pending. The two proofs cover
different documents and should not be confused.

## 8. The published research result

The six-policy comparison over seeds 1 to 30 is a null result and is documented as one
([RESULTS.md](RESULTS.md)):

- Adaptive, the project's own heuristic, is not distinguishable from the Static Decoy control on
  any metric: all raw and Holm-adjusted p-values are 1.0.
- BFS and DFS reach a shallower deepest level (mean -0.8 levels, 95% CI -0.94 to -0.66,
  Holm-adjusted p = 0.003). That says the metrics respond to traversal order, not that deception
  works.
- All policies create and visit identical numbers of nodes with identical step use.

The raw output is committed at `results/compare_seeds1-30_steps20.jsonl` (11,777 records).

## 9. Containment evidence and the four properties

Eight containment scenarios run on four backend configurations. Three pass under recorded flags;
the fourth, rootful Docker without `userns-remap`, fails in exactly the way the missing user
namespace predicts, and CI asserts that shape rather than ignoring it
([AGENT_PROCESS_CONTAINMENT.md](AGENT_PROCESS_CONTAINMENT.md),
[PUBLICATION_QA.md](PUBLICATION_QA.md)).

Thirteen evidence bundles (79 files) are pinned byte for byte in
[`specs/reference_bundles.json`](../specs/reference_bundles.json). Twelve named tamper cases plus
a control are in `tests/test_evidence_tamper.py`, and the verdict is rebuilt by a second verifier
written from the frozen specification (`verifier_v2/`), which shares no module with the first.

The four properties, as computed in `verifier_v2/properties.py` and reported in
[audit/FOUR_PROPERTIES_B04.md](audit/FOUR_PROPERTIES_B04.md):

| Property | Status | What would make it proven |
|---|---|---|
| Process independence | `not_established` | a source runs in an OS process the supervisor does not own, and a party the supervisor cannot forge says so |
| Key separation | `partial` | distinct keys **and** distinct custody |
| Observation independence | `partial` | the channel is outside the supervisor **and** the record is not written by the party the observation is evidence against |
| Supervisor trust | `not_established` | an attestation produced outside the supervisor (TPM or remote attestation), verified without trusting the bundle |

## 10. What is proven, and what is not

Proven, with the source above:

- The licence and copyright holder.
- 608 tests pass on `main` at `89c919eb` from a clean clone (561 at `e9905da`, see section 2), and
  CI is green on the same commit.
- 13 evidence bundles verify, and a second independent verifier rebuilds the verdict from the
  event log.
- The ACS audit-record suite runs and produces 100 PASS, 32 FAIL, 24 INCONCLUSIVE over 156
  results, reproducibly.
- Two images are published, with the digests above, and one registry entry is active.

Not proven, and not claimed anywhere in this repository:

- That a real language model has ever run inside the sandbox. The agent under test is a scripted
  process. The plan to change that is [REAL_LLM_VALIDATION_PLAN.md](REAL_LLM_VALIDATION_PLAN.md),
  unexecuted.
- That containment resists an attacker. Namespace separation is observed, not attacked. A kernel
  or runtime bug, a hostile daemon or a privileged co-tenant is outside what these flags contain.
- That the evidence is attributable to an independent party. One party holds the keys, which is
  why `A6` is INCONCLUSIVE and two of the four properties are `not_established`.
- That the project has a certification, an audit, users, funding or an academic publication. None
  of those exists as of 2026-12-29.
- That the OpenTimestamps priority proof is Bitcoin-confirmed. It is: block 982056, with the merkle
  root above matching the block header. What that proof does not establish is legal title or a
  patent claim, and the manifest it covers is not committed in this repository.

## 11. Evidence images

Captured 2026-12-29 from the live pages named in each caption. Each image is a screenshot of the
page as it rendered at capture time; the underlying URL is given so the claim can be re-checked
against the live source.

### CI on `main`, green

![GitHub Actions run 52385754785 on commit e9905da, success, 9 jobs with 8 green and one skipped by design](evidence/ci-run-main.png)

`https://github.com/zopair/SENTINEL/actions/runs/52385754785`, captured 2026-12-29 00:27 EET.
Shows the workflow `tests-and-security` on `main` at `e9905da`, status Success, 6m 25s, and the
job list: eight jobs with green checks and `commit-gen2-evidence` skipped.

### The conformance suite's result matrix

![Result matrix of the ACS audit-record suite: 12 assertions across three outcome groups](evidence/conformance-report.png)

`https://github.com/zopair/SENTINEL/blob/conformance/acs-audit-record-suite-20261228/conformance/acs_audit/REPORT.md`,
captured 2026-12-29 00:27 EET. Shows the 12 x 3 matrix the totals in section 4 come from, on the
unmerged branch where the report lives.

### The container package page

![GitHub Container Registry package page for sentinel, showing tag sha-b822968 and 1.0.0-rc.1 with the digest](evidence/container-package.png)

`https://github.com/zopair/SENTINEL/pkgs/container/sentinel`, captured 2026-12-29 00:27 EET.
Shows the package, the tag `sha-b822968` carrying `1.0.0-rc.1`, and the expanded digest
`sha256:456e576a...c580fe25` that matches section 5.

### Bitcoin block 982056, the block the priority proof commits to

![Block explorer page for Bitcoin block 982056 showing its height, confirmed status and time](evidence/bitcoin-block-982056.png)

![The same block page showing the block hash and the merkle root the proof attests](evidence/bitcoin-block-982056-merkle-root.png)

`https://blockstream.info/block/000000000000000000021da5af977b6c9fdf045032d5a6b909854c156aff238e`,
captured 2026-12-29 00:32 EET. The first image shows the height (982,056), the confirmed status and
the block time. The second, the same page scrolled, shows the block hash and the merkle root
`37e2b1ec24794847c2372fd9cea1634c6a99760e9a4a38c042ebc44c673628e8`, which is the value the proof's
Bitcoin attestation points at.

### The MCP registry record

![JSON record from the official MCP registry for io.github.zopair/sentinel version 1.0.0-rc.1](evidence/mcp-registry-record.png)

`https://registry.modelcontextprotocol.io/v0/servers/io.github.zopair%2Fsentinel/versions/1.0.0-rc.1`,
captured 2026-12-29 00:27 EET. Shows the record itself: name, version, the OCI package, transport
`stdio`, and `status: active` with `publishedAt` 2026-12-28T20:55:43Z.

## 12. How to re-check each line

```bash
git clone https://github.com/zopair/SENTINEL.git && cd SENTINEL
git checkout 89c919eb0021614d78c4f5bc5f439594e4e02a21
python3 -m pip install -e ".[dev]"
python3 -m pytest -q                     # 608 passed

git fetch origin conformance/acs-audit-record-suite-20261228
git checkout conformance/acs-audit-record-suite-20261228
python3 conformance/acs_audit/acs_audit.py selftest
python3 conformance/acs_audit/acs_audit.py report --root . | diff - conformance/acs_audit/REPORT.md

curl -s https://api.github.com/repos/zopair/SENTINEL/actions/runs/52385754785 | jq '{conclusion,head_sha}'
curl -s 'https://registry.modelcontextprotocol.io/v0/servers/io.github.zopair%2Fsentinel/versions/1.0.0-rc.1' | jq '.server.version'
```

For the image digests, pull the manifest anonymously:

```bash
TOKEN=$(curl -s 'https://ghcr.io/token?scope=repository:zopair/sentinel:pull&service=ghcr.io' | jq -r .token)
curl -sI -H "Authorization: Bearer $TOKEN" \
  -H 'Accept: application/vnd.oci.image.index.v1+json' \
  https://ghcr.io/v2/zopair/sentinel/manifests/1.0.0-rc.1 | grep -i docker-content-digest
```
