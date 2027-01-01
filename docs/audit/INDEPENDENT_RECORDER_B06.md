# B-06: a recorder independent of the supervisor, designed and tested

Draft, on `p6/independent-recorder`, cut from `1c79b3231511eafaf9f00642f79137a5865c3692` as
instructed. `main` is `f7ab04f8edac31d46040651c859ffe06b4e08b15`, unchanged. No merge, no tag, no
release, no paid service, no new operational dependency. AEGIS and NEXVITA untouched; B-01 to B-05
not re-reviewed.

**The finding, first.** On one free machine the recording can be moved into its own OS process with
its own key, and that is what the proof of concept does. Separation of **control** is not achieved
and is not claimed: the supervisor starts the recorder, runs as the same user, owns the directory,
and can stop it or rewrite its log. No property grade moves. What would close it is listed in
section 6, with the exact requirements.

Every number below was read from a command printed next to it.

---

## 1. The design

```mermaid
flowchart LR
    subgraph S["Supervisor process (unchanged)"]
        H[harness]
        R[in-process recorder<br/>holds every source secret]
    end
    subgraph W["Recorder process (new)"]
        K["Ed25519 key<br/>generated inside this process,<br/>never written to disk"]
        L["append-only log<br/>signed records"]
    end
    V["Verifier<br/>holds the recorder's public key"]
    H -->|"one JSON line per event<br/>over a Unix socket"| K
    K --> L
    L -->|"records + signatures"| V
    K -->|"public key only"| V
    R -.->|"today's path:<br/>same process as the supervisor"| V
```

The dotted edge is what B-04 and B-05 measured. The solid edges are what this branch adds: a second
process that holds its own key, signs what it receives, and publishes only the public half.

## 2. Who starts it, and how it receives events without being a copier

**Who starts it.** The supervisor does, with `multiprocessing.Process` in
`sentinel/containment/independent_recorder.py`. That is the design's weakest point and it is stated
as such: whoever starts a process can stop it, and this supervisor can.

**How it receives events.** Over a Unix socket, one JSON line per event, carrying the sequence, the
event hash, the source and the source counter. The recorder signs the line it received and appends
it to its own log.

**Why that is not merely a copier.** A copier stores what it is given and can be replaced by a
`cp`. This recorder is given the *digests*, not the events, and it signs them with a key the
supervisor never sees in a file. Two things follow that a copy cannot give:

- an event in the bundle that the recorder never signed is detectable, because the log is the only
  place a record can come from and it must verify under the recorder's key;
- an edit to the log after the fact is detectable, for the same reason.

What it does **not** give: the recorder cannot tell a faithful event from an invented one, because
it has nothing to compare the digest against. It signs what it is handed. That limit is in the
module's docstring and in the tests.

## 3. External attestation, evaluated for a free environment

| Mechanism | Free? | What it would prove | Why it is not in this branch |
|---|---|---|---|
| Second OS process on the same host (built) | yes | the recording is a separate act with a separate key | same user, same directory tree, same machine: the supervisor can stop it and rewrite its log |
| Recorder under a different UID | yes, with root at setup | the supervisor cannot read or write the recorder's files | needs a second account provisioned on every machine that runs this, and root once; the supervisor could still stop the process if it can signal it |
| Recorder on a second machine over SSH | yes if a second machine exists | the log survives the supervisor's disk and its user | needs a second host, a key the supervisor cannot use, and an operator; the supervisor still supplies the digests |
| Public append-only log or RFC 3161 timestamp | free tier | a digest existed at a time, witnessed by a third party | discloses evidence metadata publicly; terms and availability outside our control; proves existence, not truth |
| TPM or remote attestation | hardware | which code the recorder ran, in a measured state | no TPM on the machines this runs on; cloud attestation is not free at this scale |
| A recorder started by something other than the supervisor (init, systemd, a separate operator) | yes | the supervisor does not control the recorder's lifecycle | needs a service unit and an operator on each host; not something a repository can assert about a run |

**Public-key trust, the part that matters most.** A signature check is only as good as the source of
the public key. In this PoC the key file sits next to the log, written by the recorder, readable by
the supervisor. A verifier that reads the key from there is checking that the recorder agrees with
itself. A real deployment needs the public key delivered out of band, the way the supervisor's and
policy keys already are in `provenance.json`.

## 4. The proof of concept, and its negative tests

`sentinel/containment/independent_recorder.py` (200 lines) and `tests/test_independent_recorder.py`
(8 tests). The recorder runs in its own process, generates its key in that process, publishes only
the public half, signs each record, and keeps the log append-only in its own directory.

| Attack | Caught | By what |
|---|---|---|
| the supervisor adds an event the recorder never saw | yes | "in the bundle but never recorded" |
| a record edited after the fact | yes | the digest and the signature both fail |
| a record deleted | yes | the chain does not link |
| records reordered | yes | the chain does not link |
| the supervisor stops the recorder mid-run | yes, as a prefix | the events after the stop were never recorded |
| the supervisor rewrites the recorder's log | **no** | same user, same directory: the test does it in one line and the check reports the loss |
| the supervisor feeds invented events | **no** | the recorder signs what it is given |

The last two are the boundary, and they are tests rather than prose so they cannot quietly become
claims.

## 5. The four properties, before and after

| Property | B-05 | B-06 | Why |
|---|---|---|---|
| Process independence | `not_established` | `not_established` | a recorder the supervisor starts, on the supervisor's machine, as the supervisor's user, is not independent of it |
| Key separation | `partial` | `partial` | the recorder has a key of its own and never writes the private half, but the supervisor can read the process's memory as the same user, and the key's provenance is still the supervisor's machine |
| Observation independence | `partial` | `partial` | the recorder signs digests of observations the supervisor made; the observation is still the supervisor's, and the record is now a second party's signature over the supervisor's account |
| Supervisor trust | `not_established` | `not_established` | no attestation of the recorder or of the supervisor exists; the public key's provenance is the same disk |

No grade moved. The evidence for each row is in the module, the tests, and this table, and the
model in `verifier_v2/properties.py` does not read any of it: a separate process is not an input to
a property, only an attestation is.

## 6. What is achieved, what is design, what is unprovable

**Achieved, by a run:** a recorder in its own OS process with a key generated inside it and never
written to disk; signed records; detection of an added event, an edited record, a deleted record, a
reordered log, and a recorder stopped mid-run.

**Design, not implemented:** a recorder started by something other than the supervisor (a service
unit or an operator); a recorder under a different UID; a recorder on a second host; the public key
delivered out of band.

**Assumption:** that the verifier can obtain the recorder's public key through a channel the
supervisor does not control. Nothing in this branch provides that channel.

**Unprovable here:** that the recorder ran the code it says it ran. That needs attestation
hardware or a third party, and neither is available free at this scale.

**What it would take, exactly:**

1. the recorder as a service started by init or by an operator, with its own UID, owning its log
   directory, and a key generated at provisioning time and never readable by the run's user;
2. the recorder's public key distributed out of band to the verifier, the way the supervisor's and
   policy keys are;
3. an attestation the supervisor cannot forge: a TPM quote over the recorder's code, or a remote
   attestation service;
4. the supervisor's own account signed by the recorder only if the recorder can observe the events
   itself (for example as the sandbox's logging endpoint), not when it is told about them.

Items 1 and 2 are free but operational: they change how the software is deployed, not how it is
written. Item 3 is hardware. Item 4 is an architectural change to how observations are produced.
Until all four exist, the honest answer to "is the recording independent of the supervisor" is no,
and that is what the model reports.

## 7. Cost, complexity and protection

| | Today (B-05) | This branch (B-06) |
|---|---|---|
| Components | 1 process | 2 processes, one socket, one key |
| Lines added | 0 | 200 + 8 tests |
| Detects | edit, delete, reorder, truncation | the same, plus an event the recorder never signed |
| Protects against | an attacker without the file | an attacker without the recorder's key, on the same machine |
| Does not protect against | the supervisor | the supervisor |

The gain is real and small: an event the supervisor invents is now visible as an event no recorder
signed. The loss is a second process to start, stop and keep alive, and a key to distribute. It does
not move any of the four properties, and the report does not pretend otherwise.

## 8. Tests, commit, PR, CI

```
pytest tests/test_independent_recorder.py -o addopts="" -q
8 passed in 0.97s
```

The full suite, the head SHA, the PR link and the CI run with its test count are named in the
delivery message and in the PR, from the logs that produced them. `main` is `f7ab04f`, identical to
`origin/main`.
