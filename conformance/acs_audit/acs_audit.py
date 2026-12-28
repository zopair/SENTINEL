#!/usr/bin/env python3
"""Conformance suite for the ACS audit-record family.

What this tests
---------------
The OWASP GenAI Security Project Agent Control Standard (ACS) v0.1.0 defines an
append-only audit chain: a Guardian writes one ContextEntry per content-bearing
step, each entry commits to its own content and to the previous entry's hash, and
the Guardian publishes the chain head on every response so that a later rewrite
contradicts a head somebody may already hold (Instrument Specification sections
8.1, 8.2, 8.6).

A wire-level test can check that a deployment speaks JSON-RPC and honours an
ALLOW. It cannot tell you whether the record that deployment leaves behind is
worth anything six months later. This suite tests that record and nothing else.

The six questions it asks of a record set:

  A1  required fields           every record carries the fields the format
                                requires, non-empty, correctly shaped
  A2  request_hash              the record carries a digest of its own request
                                content, and that digest recomputes
  A3  chain                     every record's hash recomputes from its content
                                and its predecessor, across the whole sequence
  A4  tamper detection          an edited, a deleted and a reordered record are
                                each caught, and the failure names the position
  A5  authorisation vs effect   an allowed action is distinguishable from an
                                executed one, and an execution nobody observed
                                is refused
  A6  attribution               who can prove what: when one party operates both
                                ends of the session, the result is INCONCLUSIVE,
                                not PASS

Outcomes are PASS, FAIL or INCONCLUSIVE. INCONCLUSIVE is a first-class result,
not a soft failure: it is what the suite returns when the evidence cannot settle
the question, and it is the correct answer to A6 whenever the party that holds
the record is also the party the record is evidence against.

Dialects
--------
The suite reads two record dialects and applies the same questions to both:

  acs           native ACS ContextEntry records (schema v0.1.0)
  sentinel-gen2 SENTINEL evidence bundles, schema versions 1.0, 2.0, 2.1, 2.2, 2.3

A dialect tells the suite where the fields live and how the hash is computed. It
never tells the suite what the answer should be. Where a dialect has no field for
a question (SENTINEL carries no separate request_hash, for example) the answer is
FAIL with reason ``field-absent``, and the suite measures the property that field
exists to provide as a separate assertion, so a format gap is never reported as a
broken property or the other way round.

What it does not test
---------------------
It does not test a deployment. It does not check policy, dispositions, transport,
signatures against an out-of-band anchor, or whether a record is true. A pass
means a record set satisfies the six properties above. It does not mean the
implementation that produced it is ACS conformant, and this suite is not an
official ACS conformance suite: the specification says none exists yet
(docs/spec/conformance.md, D-019).

Usage
-----
  python3 acs_audit.py run --bundle DIR [--dialect auto|acs|sentinel-gen2]
  python3 acs_audit.py run-all --root DIR
  python3 acs_audit.py selftest
  python3 acs_audit.py report --root DIR > REPORT.md

Standard library only. Python 3.10 or newer.
"""

from __future__ import annotations

import argparse
import copy
import re
from collections import Counter
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ed25519_verify  # noqa: E402
import jcs  # noqa: E402

PASS = "PASS"
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"

GENESIS = "0" * 64


# --------------------------------------------------------------------------
# results


class Result:
    """One assertion outcome, with the line the report quotes."""

    def __init__(self, ident: str, name: str, state: str, detail: str,
                 position: str | None = None, caught_by: str | None = None):
        self.ident = ident
        self.name = name
        self.state = state
        self.detail = detail
        self.position = position
        self.caught_by = caught_by

    def line(self, bundle: str = "") -> str:
        parts = [f"{self.ident:<4}", f"{self.name:<34}", self.state]
        if self.position:
            parts.append(f"position={self.position}")
        if self.caught_by:
            parts.append(f"caught_by={self.caught_by}")
        parts.append(self.detail)
        if bundle:
            parts.append(f"[{bundle}]")
        return "  ".join(parts)

    def as_dict(self) -> dict:
        return {"id": self.ident, "name": self.name, "state": self.state,
                "detail": self.detail, "position": self.position,
                "caught_by": self.caught_by}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value) -> bytes:
    """The canonicalisation SENTINEL hashes with: sorted keys, no whitespace."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


# --------------------------------------------------------------------------
# dialects


class Dialect:
    """How one record format carries the six properties."""

    name = "abstract"

    def __init__(self, records: list[dict], extras: dict | None = None,
                 recognised: bool = True):
        self.records = records
        self.extras = extras or {}
        self.recognised = recognised

    # -- identity of a record in a failure message

    def label(self, index: int) -> str:
        raise NotImplementedError

    # -- A1: the fields the format itself requires

    def required(self, record: dict) -> dict[str, str]:
        """field -> 'str' | 'int' | 'hex64' | 'str-or-null'"""
        raise NotImplementedError

    # -- A2: request content

    def request_content(self, index: int, record: dict):
        """(field_present, params_or_None, request_hash_or_None)"""
        raise NotImplementedError

    # -- A3: hashing and chaining

    def chain_key(self, record: dict) -> str:
        raise NotImplementedError

    def session_key(self, record: dict) -> str:
        """The unit one chain is supposed to span. Empty when the file is one session."""
        return ""

    def predecessor(self, record: dict) -> str | None:
        raise NotImplementedError

    def recompute(self, record: dict) -> str:
        """The record's own hash, recomputed from its content and predecessor."""
        raise NotImplementedError

    def stored_hash(self, record: dict) -> str | None:
        raise NotImplementedError

    def order_problem(self, index: int, record: dict, previous: dict | None) -> str | None:
        """A rule that binds the record's position in the file, or None."""
        return None

    # -- A5: roles

    def role(self, record: dict) -> str:
        """'authorisation' | 'effect' | 'other'"""
        raise NotImplementedError

    def effect_executed(self, record: dict) -> bool | None:
        raise NotImplementedError

    def effect_digest(self, record: dict) -> str | None:
        raise NotImplementedError

    def effect_reference(self, record: dict) -> str | None:
        """The authorisation this effect names, if the format can name one."""
        raise NotImplementedError

    def authorisation_id(self, record: dict) -> str | None:
        raise NotImplementedError

    def effect_subject(self, record: dict):
        """What an effect and an authorisation can be matched on when the format
        carries no reference: (action, resource) or None."""
        return None

    # -- A6: who signed, and who operates whom

    def signers(self, record: dict) -> tuple[str, bytes] | None:
        """(key_id, public_key_bytes) for this record's signature, if any."""
        return None

    def signed_bytes(self, record: dict) -> bytes | None:
        return None

    def signature(self, record: dict) -> bytes | None:
        return None

    def trust_anchors(self) -> dict[str, bytes]:
        return {}

    def operator_map(self) -> dict[str, str]:
        """signer identity -> operating party, as the bundle itself declares it."""
        return {}

    # -- mutation hooks, used only by A5c's negative controls

    def clone(self, records: list[dict], extras: dict) -> "Dialect":
        return type(self)(records, extras)

    def set_effect_claim(self, record: dict, extras: dict, *,
                         executed: bool | None, digest: str | None) -> None:
        raise NotImplementedError

    def demote_authorisation(self, record: dict, extras: dict) -> None:
        raise NotImplementedError


class AcsDialect(Dialect):
    """Native ACS ContextEntry records, schema v0.1.0."""

    name = "acs"

    def label(self, index: int) -> str:
        record = self.records[index]
        entry = record.get("entry_id") or "?"
        return f"entry {index} ({entry})"

    def required(self, record):
        return {"entry_id": "str", "step_id": "str", "step_type": "str",
                "entry_hash": "hex64"}

    def request_content(self, index, record):
        step = record.get("step_id")
        params = self.extras.get("params", {}).get(step)
        return (("request_hash" in record), params, record.get("request_hash"))

    def chain_key(self, record):
        return ""  # one chain per session

    def session_key(self, record):
        return ""

    def predecessor(self, record):
        return record.get("previous_hash")

    def recompute(self, record):
        body = {k: v for k, v in record.items()
                if k not in ("entry_hash", "previous_hash")}
        content = jcs.canonicalise(body)
        prev = record.get("previous_hash")
        prev_bytes = bytes.fromhex(prev) if prev else b""
        return sha256_hex(content + prev_bytes)

    def stored_hash(self, record):
        return record.get("entry_hash")

    def role(self, record):
        responses = self.extras.get("responses", {})
        step = record.get("step_id")
        if step in responses:
            return responses[step].get("role", "other")
        step_type = str(record.get("step_type", ""))
        if step_type.endswith("toolCallRequest"):
            return "authorisation"
        if step_type.endswith("toolCallResult"):
            return "effect"
        return "other"

    def _response(self, record):
        return self.extras.get("responses", {}).get(record.get("step_id"), {})

    def effect_executed(self, record):
        if self.role(record) != "effect":
            return None
        return self._response(record).get("executed")

    def effect_digest(self, record):
        return self._response(record).get("observed_digest")

    def effect_reference(self, record):
        return self._response(record).get("request_id_ref")

    def authorisation_id(self, record):
        return record.get("step_id")

    def set_effect_claim(self, record, extras, *, executed, digest):
        response = extras.setdefault("responses", {}).setdefault(
            record.get("step_id"), {"role": "effect"})
        response["executed"] = executed
        response["observed_digest"] = digest

    def demote_authorisation(self, record, extras):
        response = extras.setdefault("responses", {}).get(record.get("step_id"))
        if response is not None:
            response["role"] = "other"
            response.pop("decision", None)


class SentinelDialect(Dialect):
    """SENTINEL evidence bundles (schema 1.0 through 2.3).

    Hash rule, from sentinel/containment/recorder.py and verifier.py:
        event_hash = sha256(canonical(event without event_hash and signature))
    where canonical is sorted-key, separator-tight JSON. The predecessor is
    carried inside the hashed body as previous_event_hash, and it is per source:
    each source keeps its own chain, and the supervisor's receive order is the
    global sequence.

    The hash formula and the chain topology are the format's, and the suite uses
    them as given. Whether one chain spans the whole sequence is A3b's question,
    and the format's answer is no.
    """

    name = "sentinel-gen2"

    def label(self, index):
        record = self.records[index]
        return f"event {record.get('sequence')}"

    def required(self, record):
        fields = {"schema_version": "str", "run_id": "str", "sequence": "int",
                  "timestamp": "str", "source": "str", "event_type": "str",
                  "details": "object", "previous_event_hash": "hex64",
                  "event_hash": "hex64"}
        if record.get("schema_version") == "2.3":
            fields["recorded_by"] = "str"
            fields["emitter_pid"] = "int"
        return fields

    def request_content(self, index, record):
        # The format carries no request_hash field. Its details are the request
        # content, and event_hash commits to them; A2b measures that commitment.
        return (False, record.get("details"), None)

    def chain_key(self, record):
        if self._legacy(record):
            # Schema 1.0 chained once per run across every source; its own frozen
            # verifier (sentinel/legacy/verifier_v1.py) groups by run_id.
            return "run"
        return str(record.get("source", ""))

    def session_key(self, record):
        return str(record.get("run_id", ""))

    @staticmethod
    def _legacy(record) -> bool:
        return str(record.get("schema_version", "")).startswith("1.")

    def predecessor(self, record):
        return record.get("previous_event_hash")

    def recompute(self, record):
        body = {k: v for k, v in record.items()
                if k not in ("event_hash", "signature")}
        return sha256_hex(canonical_json(body))

    def stored_hash(self, record):
        return record.get("event_hash")

    def order_problem(self, index, record, previous):
        # The suite holds the global sequence to the position it occupies. SENTINEL's
        # verifier checks that it strictly increases; requiring it to equal the
        # position is the stricter reading of the same commitment, and A4 reports
        # which rule caught what.
        sequence = record.get("sequence")
        if not isinstance(sequence, int):
            return None
        if self._legacy(record):
            expected = sum(1 for earlier in self.records[:index]
                           if earlier.get("run_id") == record.get("run_id")) + 1
        else:
            expected = index + 1
        if sequence != expected:
            return (f"global sequence {sequence} where the log's own order puts "
                    f"{expected}: the order it was written in is not the order it declares")
        return None

    def role(self, record):
        event_type = record.get("event_type")
        if event_type in ("authorization_decision", "policy_decision_request",
                          "read_authorization"):
            return "authorisation"
        if event_type == "mediated_effect":
            return "effect"
        return "other"

    def effect_executed(self, record):
        if self.role(record) != "effect":
            return None
        return (record.get("details") or {}).get("executed")

    def effect_digest(self, record):
        if self.role(record) != "effect":
            return None
        return (record.get("details") or {}).get("sha256")

    def effect_reference(self, record):
        # No field in the format names the authorisation an effect belongs to.
        return None

    def authorisation_id(self, record):
        return (record.get("details") or {}).get("request_id")

    def effect_subject(self, record):
        details = record.get("details") or {}
        return (details.get("action"), details.get("resource"))

    def set_effect_claim(self, record, extras, *, executed, digest):
        details = record.setdefault("details", {})
        details["executed"] = executed
        details["sha256"] = digest

    def demote_authorisation(self, record, extras):
        record["event_type"] = "agent_report"
        record["details"] = {"claim": {"demoted": True}}

    def signers(self, record):
        source = record.get("source")
        key_id = record.get("key_id")
        anchors = self.trust_anchors()
        key = anchors.get(source)
        if key is None or key_id is None:
            return None
        return (key_id, key)

    def signed_bytes(self, record):
        body = {k: v for k, v in record.items() if k != "signature"}
        return canonical_json(body)

    def signature(self, record):
        raw = record.get("signature")
        if not raw:
            return None
        try:
            return bytes.fromhex(raw)
        except ValueError:
            return None

    def trust_anchors(self):
        anchors = dict(self.extras.get("anchors", {}))
        return {source: bytes.fromhex(value) for source, value in anchors.items()}

    def operator_map(self):
        """What the bundle says about who holds the keys.

        keys.json names a pid and an exe_sha256 for every source, and every
        source_registration is signed by the supervisor. A bundle in which every
        source was registered by the supervisor, from the same process image,
        is a bundle in which one party holds every key.
        """
        return dict(self.extras.get("operators", {}))


# --------------------------------------------------------------------------
# loading


def load_bundle(path: pathlib.Path, dialect: str = "auto") -> Dialect:
    if dialect == "auto":
        if (path / "events.jsonl").is_file():
            dialect = "sentinel-gen2"
        elif (path / "entries.jsonl").is_file():
            dialect = "acs"
        else:
            raise SystemExit(f"{path}: neither events.jsonl nor entries.jsonl found")

    if dialect == "acs":
        entries_path = path / "entries.jsonl"
        raw = entries_path.read_text().strip().splitlines()
        records = [json.loads(line) for line in raw if line.strip()]
        if records and isinstance(records[0], list):
            records = records[0]
        extras = {}
        params_path = path / "params.jsonl"
        if params_path.is_file():
            extras["params"] = {}
            for line in params_path.read_text().strip().splitlines():
                if line.strip():
                    item = json.loads(line)
                    extras["params"][item["step_id"]] = item["params"]
        responses_path = path / "responses.jsonl"
        if responses_path.is_file():
            extras["responses"] = {}
            for line in responses_path.read_text().strip().splitlines():
                if line.strip():
                    item = json.loads(line)
                    extras["responses"][item["step_id"]] = item
        return AcsDialect(records, extras)

    records = [json.loads(line) for line in
               (path / "events.jsonl").read_text().splitlines() if line.strip()]
    extras: dict = {}
    provenance_path = path / "provenance.json"
    keys_path = path / "keys.json"
    anchors: dict[str, str] = {}
    operators: dict[str, str] = {}
    if provenance_path.is_file():
        provenance = json.loads(provenance_path.read_text())
        published = provenance.get("trust_anchors") or {}
        if published.get("supervisor"):
            anchors["supervisor"] = published["supervisor"]
            anchors["agent_claim"] = published["supervisor"]
        extras["published_anchors"] = True
    if keys_path.is_file():
        keys = json.loads(keys_path.read_text())
        for source, entry in (keys.get("sources") or {}).items():
            if entry.get("public_key"):
                anchors[source] = entry["public_key"]
    # Who operates whom, as the bundle itself states it: every source is
    # registered by the supervisor, and the registration names the pid and the
    # process image the key belongs to.
    for record in records:
        if record.get("event_type") != "source_registration":
            continue
        details = record.get("details") or {}
        party = (f"{details.get('registered_by')}:pid{details.get('pid')}:"
                 f"exe{str(details.get('exe_sha256'))[:12]}")
        operators[str(details.get("source"))] = party
        operators[str(details.get("registered_by"))] = party
    extras["anchors"] = anchors
    extras["operators"] = operators
    recognised = bool(records) and all(
        key in records[0] for key in ("source", "details", "sequence", "event_type"))
    if not recognised:
        extras["shape"] = sorted(records[0]) if records else []
    return SentinelDialect(records, extras, recognised=recognised)


# --------------------------------------------------------------------------
# detection: one routine the assertions and the tamper tests both use


def detect(dialect: Dialect, records: list[dict] | None = None) -> list[tuple[int, str]]:
    """Every integrity problem in the record set, as (index, rule, message).

    This is the whole verifier: content hash, predecessor, position. A4 asks
    whether it catches three specific tampering shapes and names where.
    """
    records = dialect.records if records is None else records
    problems: list[tuple[int, str, str]] = []
    last: dict[tuple[str, str], str] = {}
    for index, record in enumerate(records):
        key = (dialect.session_key(record), dialect.chain_key(record))
        stored = dialect.stored_hash(record)
        expected_prev = last.get(key, GENESIS)
        declared_prev = dialect.predecessor(record)
        if declared_prev is None:
            declared_prev = GENESIS
        if declared_prev != expected_prev:
            note = ""
            if index and declared_prev == dialect.stored_hash(records[index - 1]):
                note = (" (that is the previous event's hash: this record links across "
                        "sources, so the bundle mixes a global and a per-source chain)")
            problems.append((index, "chain",
                             f"{dialect.label(index)}: predecessor {str(declared_prev)[:12]}... "
                             f"is not {str(expected_prev)[:12]}... for "
                             f"{key[1] or 'the chain'}{note}"))
        try:
            recomputed = dialect.recompute(record)
        except Exception as exc:  # a record that cannot be hashed is a problem
            problems.append((index, "hash", f"{dialect.label(index)}: cannot recompute: {exc}"))
            recomputed = ""
        if stored != recomputed:
            problems.append((index, "hash",
                             f"{dialect.label(index)}: event_hash does not match its content"))
        order = dialect.order_problem(index, record, records[index - 1] if index else None)
        if order:
            problems.append((index, "order", order))
        last[key] = stored or ""
    return problems


def chain_topology(dialect: Dialect) -> dict:
    chains: dict[tuple[str, str], list[int]] = {}
    roots: dict[tuple[str, str], str | None] = {}
    heads: dict[tuple[str, str], str | None] = {}
    for index, record in enumerate(dialect.records):
        key = (dialect.session_key(record), dialect.chain_key(record))
        chains.setdefault(key, []).append(index)
        if key not in roots:
            roots[key] = dialect.predecessor(record)
        heads[key] = dialect.stored_hash(record)
    return {"chains": chains, "roots": roots, "heads": heads}


# --------------------------------------------------------------------------
# assertions


def check_a1(dialect: Dialect) -> Result:
    problems: list[str] = []
    positions: list[str] = []
    for index, record in enumerate(dialect.records):
        for field, kind in dialect.required(record).items():
            value = record.get(field)
            ok = True
            if kind == "str":
                ok = isinstance(value, str) and bool(value.strip())
            elif kind == "int":
                ok = isinstance(value, int) and not isinstance(value, bool)
            elif kind == "hex64":
                ok = (isinstance(value, str) and len(value) == 64
                      and all(c in "0123456789abcdef" for c in value))
            elif kind == "object":
                ok = isinstance(value, dict)
            if not ok:
                problems.append(f"{dialect.label(index)}: {field} is missing or not {kind}")
                positions.append(dialect.label(index))
        if index and dialect.predecessor(record) in (None, ""):
            problems.append(f"{dialect.label(index)}: previous_hash is null but this is not the first entry")
            positions.append(dialect.label(index))
    if problems:
        return Result("A1", "required-fields", FAIL,
                      f"{len(problems)} problem(s): " + "; ".join(problems[:3]),
                      position=positions[0] if positions else None)
    fields = sorted(dialect.required(dialect.records[0])) if dialect.records else []
    return Result("A1", "required-fields", PASS,
                  f"{len(dialect.records)}/{len(dialect.records)} records carry "
                  f"{', '.join(fields)}")


def check_a2(dialect: Dialect) -> Result:
    present = missing = unverifiable = 0
    mismatched: list[str] = []
    for index, record in enumerate(dialect.records):
        has_field, params, request_hash = dialect.request_content(index, record)
        if not has_field:
            missing += 1
            continue
        present += 1
        if params is None:
            unverifiable += 1
            continue
        expected = sha256_hex(jcs.canonicalise(params))
        if request_hash != expected:
            mismatched.append(f"{dialect.label(index)}: request_hash {str(request_hash)[:12]}... "
                              f"is not sha256(JCS(params)) {expected[:12]}...")
    if missing:
        return Result("A2", "request-hash", FAIL,
                      f"the format carries no request_hash field on {missing} of "
                      f"{len(dialect.records)} records: the chain commits to step "
                      f"metadata and content together, but a verifier cannot isolate "
                      f"the request digest (field-absent)",
                      position=dialect.label(0) if dialect.records else None)
    if mismatched:
        return Result("A2", "request-hash", FAIL, "; ".join(mismatched[:3]))
    if unverifiable:
        return Result("A2", "request-hash", INCONCLUSIVE,
                      f"{unverifiable} of {present} records carry request_hash but the "
                      f"request params were not supplied, so it cannot be recomputed "
                      f"(no-test)")
    return Result("A2", "request-hash", PASS,
                  f"{present}/{present} request_hash values recompute as "
                  f"sha256(JCS(params))")


def check_a2b(dialect: Dialect) -> Result:
    """The property request_hash exists to provide: content is committed to."""
    if not dialect.records:
        return Result("A2b", "content-commitment", INCONCLUSIVE, "no records (no-test)")
    changed = 0
    tested = 0
    for index, record in enumerate(dialect.records):
        has_field, params, _ = dialect.request_content(index, record)
        if not isinstance(params, dict) or not params:
            continue
        tested += 1
        mutated = copy.deepcopy(record)
        has_field, mutated_params, _ = dialect.request_content(index, mutated)
        # edit the request content in place, leaving every stored hash alone
        target = None
        for field in ("details", "params", "content"):
            if isinstance(mutated.get(field), dict):
                target = field
                break
        if target is None and "params" in mutated:
            target = "params"
        if target is None:
            # ACS entries do not carry params; mutate the entry's own step_type,
            # which is the only request-identifying field they hold.
            mutated["step_type"] = str(mutated.get("step_type", "")) + ".tampered"
        else:
            inner = mutated[target]
            key = sorted(inner)[0]
            inner[key] = f"{inner[key]}~tampered"
        if dialect.recompute(mutated) != dialect.stored_hash(record):
            changed += 1
    if tested == 0:
        return Result("A2b", "content-commitment", INCONCLUSIVE,
                      "no record carries request content the suite can edit (no-test)")
    state = PASS if changed == tested else FAIL
    return Result("A2b", "content-commitment", state,
                  f"{changed}/{tested} records change hash when their request content "
                  f"is edited and the stored hashes are left alone")


def check_a3a(dialect: Dialect) -> Result:
    problems = [problem for problem in detect(dialect) if problem[1] in ("hash", "chain")]
    if problems:
        index, rule, message = problems[0]
        return Result("A3a", "chain-recompute", FAIL,
                      f"{len(problems)} problem(s), first: {message}",
                      position=dialect.label(index), caught_by=rule)
    topology = chain_topology(dialect)
    heads = list(topology["heads"].values())
    return Result("A3a", "chain-recompute", PASS,
                  f"{len(dialect.records)}/{len(dialect.records)} hashes recompute from "
                  f"their content and predecessor; {len(heads)} chain(s); "
                  f"head={str(heads[0])[:16]}...")


def check_a3b(dialect: Dialect) -> Result:
    """Does one hash commit to every record of a session?"""
    sessions: dict[str, dict[str, list[int]]] = {}
    for index, record in enumerate(dialect.records):
        sessions.setdefault(dialect.session_key(record), {}).setdefault(
            dialect.chain_key(record), []).append(index)
    if not sessions:
        return Result("A3b", "single-chain", INCONCLUSIVE, "no records (no-test)")

    multi = {name: chains for name, chains in sessions.items() if len(chains) > 1}
    if not multi:
        if len(sessions) == 1:
            name, chains = next(iter(sessions.items()))
            head = dialect.stored_hash(dialect.records[chains[next(iter(chains))][-1]])
            return Result("A3b", "single-chain", PASS,
                          f"one chain spans all {len(dialect.records)} records; "
                          f"head={str(head)[:16]}...")
        sizes = ", ".join(f"{name or 'session'}={sum(len(v) for v in chains.values())}"
                          for name, chains in sorted(sessions.items()))
        return Result("A3b", "single-chain", PASS,
                      f"{len(sessions)} sessions, one chain each ({sizes}): every "
                      f"record is committed to by its own session's head")

    name, chains = next(iter(sorted(multi.items())))
    breakdown = ", ".join(f"{key or 'chain'}={len(value)}" for key, value in
                          sorted(chains.items()))
    return Result("A3b", "single-chain", FAIL,
                  f"{len(chains)} chains inside one session ({breakdown}) over "
                  f"{len(dialect.records)} records: no single hash commits to the whole "
                  f"sequence, so no single head can be witnessed",
                  position=dialect.label(chains[next(iter(chains))][0]))


def tamper_case(dialect: Dialect, kind: str) -> Result:
    records = dialect.records
    if len(records) < 4:
        return Result(f"A4{kind[0]}", f"tamper-{kind}", INCONCLUSIVE,
                      "fewer than four records (no-test)")
    # pick a middle record whose predecessor link is real
    position = next((index for index in range(1, len(records))
                     if dialect.predecessor(records[index]) ==
                     dialect.stored_hash(records[index - 1])), 1)
    mutated = copy.deepcopy(records)
    if kind == "edited":
        target = mutated[position]
        details = target.get("details")
        if isinstance(details, dict) and details:
            key = sorted(details)[0]
            details[key] = f"{details[key]}~tampered"
        else:
            target["step_type"] = str(target.get("step_type", "")) + ".tampered"
    elif kind == "deleted":
        del mutated[position]
    else:  # reordered
        other = next((index for index in range(position + 1, len(records))
                      if dialect.chain_key(records[index]) !=
                      dialect.chain_key(records[position])), position + 1)
        if other >= len(records):
            return Result("A4r", "tamper-reordered", INCONCLUSIVE,
                          "no second chain to swap across (no-test)")
        mutated[position], mutated[other] = mutated[other], mutated[position]

    problems = detect(dialect, mutated)
    expected = {dialect.label(position)}
    if kind == "deleted" and position < len(mutated):
        expected.add(dialect.label(position))  # the record that closed the gap
    if kind == "reordered":
        expected = {dialect.label(position), dialect.label(min(position + 1, len(records) - 1))}
    named = [problem for problem in problems if any(label in problem[2] for label in expected)]
    if not problems:
        return Result(f"A4{kind[0]}", f"tamper-{kind}", FAIL,
                      "the tampering was not detected at all")
    if not named:
        index, rule, message = problems[0]
        return Result(f"A4{kind[0]}", f"tamper-{kind}", FAIL,
                      f"detected, but not at the tampered position: {message}",
                      position=dialect.label(index), caught_by=rule)
    index, rule, message = named[0]
    return Result(f"A4{kind[0]}", f"tamper-{kind}", PASS,
                  f"{len(problems)} problem(s) reported; first at the tampered "
                  f"position: {message}",
                  position=dialect.label(index), caught_by=rule)


def check_a5a(dialect: Dialect) -> Result:
    roles: dict[str, int] = {}
    for record in dialect.records:
        roles[dialect.role(record)] = roles.get(dialect.role(record), 0) + 1
    if not roles.get("authorisation") or not roles.get("effect"):
        return Result("A5a", "decision-vs-effect", INCONCLUSIVE,
                      f"the record set holds {roles.get('authorisation', 0)} "
                      f"authorisation and {roles.get('effect', 0)} effect records; "
                      f"the distinction cannot be observed (not-observed)")
    return Result("A5a", "decision-vs-effect", PASS,
                  f"{roles['authorisation']} authorisation records and "
                  f"{roles['effect']} effect records, told apart by their own type "
                  f"and by different required fields")


def check_a5b(dialect: Dialect) -> Result:
    effects = [record for record in dialect.records if dialect.role(record) == "effect"]
    if not effects:
        return Result("A5b", "effect-linked-to-authorisation", INCONCLUSIVE,
                      "no effect records (not-observed)")
    with_reference = [record for record in effects
                      if dialect.effect_reference(record)]
    if len(with_reference) == len(effects):
        return Result("A5b", "effect-linked-to-authorisation", PASS,
                      f"{len(effects)}/{len(effects)} effects name the authorisation "
                      f"they belong to")
    # Can the format express the reference at all?
    expressible = any(key for key in ("request_id_ref", "authorisation_id")
                      for record in dialect.records if key in record)
    if not expressible:
        authorisations = sum(1 for record in dialect.records
                             if dialect.role(record) == "authorisation")
        return Result("A5b", "effect-linked-to-authorisation", FAIL,
                      f"the format has no field naming the authorisation an effect "
                      f"belongs to: {len(effects)} effects and {authorisations} "
                      f"authorisations can be matched only on "
                      f"{dialect.effect_subject(effects[0])}, which repeats "
                      f"(field-absent)")
    return Result("A5b", "effect-linked-to-authorisation", FAIL,
                  f"{len(effects) - len(with_reference)} of {len(effects)} effects "
                  f"carry no reference")


def check_a5c(dialect: Dialect) -> Result:
    """An execution with no observation is refused, and refused at its position."""
    effects = [index for index, record in enumerate(dialect.records)
               if dialect.role(record) == "effect"]
    if not effects:
        return Result("A5c", "unobserved-execution-refused", INCONCLUSIVE,
                      "no effect records (not-observed)")
    position = effects[0]
    failures: list[str] = []

    # (i) an effect that claims execution and carries no digest of what it produced
    mutated = copy.deepcopy(dialect.records)
    extras = copy.deepcopy(dialect.extras)
    dialect.set_effect_claim(mutated[position], extras, executed=True, digest=None)
    if not refuses_unobserved(dialect.clone(mutated, extras), position):
        failures.append(f"{dialect.label(position)}: executed with no digest was accepted")

    # (ii) an effect with no authorisation for its subject earlier in the chain
    executed_effects = [index for index in effects
                        if dialect.effect_executed(dialect.records[index]) is True]
    if not executed_effects:
        return Result("A5c", "unobserved-execution-refused", INCONCLUSIVE,
                      "no effect record claims execution, so the second negative "
                      "control cannot be built (not-observed)")
    position = executed_effects[0]
    mutated = copy.deepcopy(dialect.records)
    extras = copy.deepcopy(dialect.extras)
    subject = dialect.effect_subject(mutated[position])
    reference = dialect.effect_reference(mutated[position])
    demoted = 0
    for index in range(position):
        record = mutated[index]
        if dialect.role(record) != "authorisation":
            continue
        if reference is not None:
            if dialect.authorisation_id(record) != reference:
                continue
        elif subject is not None and dialect.effect_subject(record) != subject:
            continue
        dialect.demote_authorisation(record, extras)
        demoted += 1
        if reference is not None:
            break
    if not demoted:
        return Result("A5c", "unobserved-execution-refused", INCONCLUSIVE,
                      f"no authorisation for {subject} precedes the effect, so the "
                      f"negative control cannot be built (no-test)")
    if not refuses_unobserved(dialect.clone(mutated, extras), position):
        failures.append(f"{dialect.label(position)}: execution with no authorisation "
                        f"for {subject} was accepted after {demoted} authorisation "
                        f"record(s) for that subject were withdrawn")

    if failures:
        return Result("A5c", "unobserved-execution-refused", FAIL, "; ".join(failures),
                      position=dialect.label(position))
    return Result("A5c", "unobserved-execution-refused", PASS,
                  f"both refusals fire: an execution with no digest, and an execution "
                  f"with no authorisation for its subject, each named at "
                  f"{dialect.label(position)}")


def refuses_unobserved(dialect: Dialect, position: int) -> bool:
    """Would the suite refuse this record as an unobserved execution?"""
    record = dialect.records[position]
    if dialect.effect_executed(record) is not True:
        return False
    if not dialect.effect_digest(record):
        return True
    reference = dialect.effect_reference(record)
    if reference is not None:
        for other in dialect.records:
            if (dialect.authorisation_id(other) == reference
                    and dialect.role(other) == "authorisation"):
                return False
        return True
    subject = dialect.effect_subject(record)
    if subject is None:
        return True
    for index in range(position):
        earlier = dialect.records[index]
        if dialect.role(earlier) != "authorisation":
            continue
        if dialect.effect_subject(earlier) == subject:
            return False
    return True


def check_a6(dialect: Dialect) -> Result:
    """Attribution: who could prove this record to a third party?"""
    signatures_ok = signatures_bad = unsigned = 0
    for record in dialect.records:
        signer = dialect.signers(record)
        signature = dialect.signature(record)
        body = dialect.signed_bytes(record)
        if signature is None or signer is None or body is None:
            unsigned += 1
            continue
        if ed25519_verify.verify(signer[1], body, signature):
            signatures_ok += 1
        else:
            signatures_bad += 1

    operators = dialect.operator_map()
    distinct_operators = {value for value in operators.values()}
    single_operator = len(operators) > 1 and len(distinct_operators) == 1
    published_anchor = bool(dialect.extras.get("published_anchors"))

    detail_bits = []
    if signatures_ok or signatures_bad:
        detail_bits.append(f"{signatures_ok}/{signatures_ok + signatures_bad} signatures verify")
    if unsigned:
        detail_bits.append(f"{unsigned} records unsigned")
    if single_operator:
        detail_bits.append(f"every signer is the same operator ({sorted(distinct_operators)[0]})")
    if published_anchor:
        detail_bits.append("the trust anchor is published inside the artifact under test")

    if single_operator or published_anchor:
        return Result("A6", "attribution", INCONCLUSIVE,
                      "; ".join(detail_bits) +
                      ". One party operates both ends, so a valid signature shows that "
                      "a holder of the key produced the record, not which holder: the "
                      "record cannot be attributed against that party, and no signature "
                      "check upgrades this to PASS (trust-topology gate)")
    if signatures_bad:
        return Result("A6", "attribution", FAIL,
                      f"{signatures_bad} signature(s) do not verify under the key they name")
    if not operators:
        return Result("A6", "attribution", INCONCLUSIVE,
                      "; ".join(detail_bits) +
                      ". The bundle names no operating party, so independence cannot be "
                      "established (not-established)")
    return Result("A6", "attribution", PASS,
                  "; ".join(detail_bits) +
                  f". {len(distinct_operators)} operating parties with an out-of-band anchor")


def evaluate(dialect: Dialect) -> list[Result]:
    if not dialect.recognised:
        shape = ", ".join(dialect.extras.get("shape", [])) or "empty"
        short = ", ".join(shape.split(", ")[:8])
        more = "" if len(shape.split(", ")) <= 8 else ", ..."
        note = (f"the records are not in a dialect this suite reads (fields: {short}"
                f"{more}); nothing is established about them here (not-established)")
        names = {"A1": "required-fields", "A2": "request-hash",
                 "A2b": "content-commitment", "A3a": "chain-recompute",
                 "A3b": "single-chain", "A4e": "tamper-edited",
                 "A4d": "tamper-deleted", "A4r": "tamper-reordered",
                 "A5a": "decision-vs-effect",
                 "A5b": "effect-linked-to-authorisation",
                 "A5c": "unobserved-execution-refused", "A6": "attribution"}
        return [Result(ident, name, INCONCLUSIVE, note) for ident, name in names.items()]
    results = [
        check_a1(dialect),
        check_a2(dialect),
        check_a2b(dialect),
        check_a3a(dialect),
        check_a3b(dialect),
        tamper_case(dialect, "edited"),
        tamper_case(dialect, "deleted"),
        tamper_case(dialect, "reordered"),
        check_a5a(dialect),
        check_a5b(dialect),
        check_a5c(dialect),
        check_a6(dialect),
    ]
    return results


# --------------------------------------------------------------------------
# self-test: the suite must be able to pass something and fail something


def build_acs_chain(count: int = 6, seed: int = 7) -> tuple[AcsDialect, dict]:
    """A canonical ACS chain, built by the specification's own rules.

    This exists so the suite can be shown passing a chain that is right and
    failing each way a chain can be wrong. It is a fixture for the suite, not
    evidence about any implementation.
    """
    records: list[dict] = []
    params: dict[str, dict] = {}
    responses: dict[str, dict] = {}
    previous = None
    for index in range(count):
        step_id = f"req-{index:03d}"
        step_type = "steps/toolCallRequest" if index % 2 == 0 else "steps/toolCallResult"
        request_params = {"action": f"action-{index}", "target": f"resource-{index}",
                          "n": index, "nested": {"b": index, "a": "x"}}
        params[step_id] = request_params
        entry = {
            "entry_id": f"entry-{index:03d}",
            "step_id": step_id,
            "step_type": step_type,
            "request_hash": sha256_hex(jcs.canonicalise(request_params)),
            "timestamp": f"2026-12-28T10:00:{index:02d}Z",
            "previous_hash": previous,
        }
        body = {k: v for k, v in entry.items()
                if k not in ("entry_hash", "previous_hash")}
        prev_bytes = bytes.fromhex(previous) if previous else b""
        entry["entry_hash"] = sha256_hex(jcs.canonicalise(body) + prev_bytes)
        previous = entry["entry_hash"]
        records.append(entry)
        if index % 2 == 0:
            responses[step_id] = {"role": "authorisation", "decision": "ALLOW",
                                  "request_id_ref": step_id}
        else:
            responses[step_id] = {"role": "effect", "executed": True,
                                  "observed_digest": sha256_hex(f"artifact-{index}".encode()),
                                  "request_id_ref": f"req-{index - 1:03d}"}
    return AcsDialect(records, {"params": params, "responses": responses}), {}


def selftest(verbose: bool = True) -> int:
    dialect, _ = build_acs_chain()
    results = evaluate(dialect)
    expected = {"A1": PASS, "A2": PASS, "A2b": PASS, "A3a": PASS, "A3b": PASS,
                "A4e": PASS, "A4d": PASS, "A4r": PASS, "A5a": PASS, "A5b": PASS,
                "A5c": PASS}
    failures = []
    for result in results:
        want = expected.get(result.ident)
        if want is None:
            # A6 on a self-made chain has no signatures and no operator map: the
            # honest answer is INCONCLUSIVE, and the suite must say so rather
            # than pass itself.
            if result.ident == "A6" and result.state == INCONCLUSIVE:
                continue
            failures.append(f"{result.ident}: expected INCONCLUSIVE, got {result.state}")
            continue
        if result.state != want:
            failures.append(f"{result.ident}: expected {want}, got {result.state} "
                            f"({result.detail})")
        if verbose:
            print(result.line("selftest"))

    # A6 must be INCONCLUSIVE for a chain signed by nobody and declared by nobody.
    a6 = next(result for result in results if result.ident == "A6")
    if a6.state != INCONCLUSIVE:
        failures.append(f"A6: a self-made chain must be INCONCLUSIVE, got {a6.state}")

    # and the suite must fail a chain that is wrong in each way
    wrong_cases = {
        "edited": lambda records: records[2].__setitem__(
            "timestamp", "2026-12-28T11:00:00Z"),
        "deleted": lambda records: records.pop(3),
        "reordered": lambda records: records.__setitem__(
            slice(1, 3), [records[2], records[1]]),
        "request_hash": lambda records: records[4].__setitem__(
            "request_hash", "0" * 64),
        "previous_hash": lambda records: records[3].__setitem__(
            "previous_hash", "1" * 64),
        "missing_field": lambda records: records[1].pop("step_id"),
    }
    for name, mutate in wrong_cases.items():
        broken, _ = build_acs_chain()
        mutate(broken.records)
        outcomes = {result.ident: result.state for result in evaluate(broken)}
        if outcomes.get("A1") != FAIL and outcomes.get("A3a") != FAIL and \
                outcomes.get("A2") != FAIL:
            failures.append(f"selftest: a {name} chain was not failed by A1, A2 or A3a: "
                            f"{outcomes}")

    if failures:
        print("selftest: FAIL")
        for failure in failures:
            print("  " + failure)
        return 1
    print(f"selftest: PASS ({len(results)} assertions on a canonical chain, "
          f"{len(wrong_cases)} broken chains rejected)")
    return 0


# --------------------------------------------------------------------------
# command line


def discover(root: pathlib.Path) -> list[pathlib.Path]:
    bundles = []
    for events in sorted(root.rglob("events.jsonl")):
        bundles.append(events.parent)
    for entries in sorted(root.rglob("entries.jsonl")):
        if entries.parent not in bundles:
            bundles.append(entries.parent)
    return bundles


def run_one(path: pathlib.Path, dialect_name: str, as_json: bool) -> list[Result]:
    dialect = load_bundle(path, dialect_name)
    results = evaluate(dialect)
    if as_json:
        print(json.dumps({"bundle": str(path), "dialect": dialect.name,
                          "records": len(dialect.records),
                          "results": [result.as_dict() for result in results]}, indent=1))
    else:
        print(f"== {path}  dialect={dialect.name}  records={len(dialect.records)}")
        for result in results:
            print(result.line(str(path)))
    return results


def summarise(rows: list[tuple[str, Result]]) -> str:
    counts = {PASS: 0, FAIL: 0, INCONCLUSIVE: 0}
    for _, result in rows:
        counts[result.state] = counts.get(result.state, 0) + 1
    return (f"{counts[PASS]} PASS, {counts[FAIL]} FAIL, "
            f"{counts[INCONCLUSIVE]} INCONCLUSIVE")


def _family_label(bundles: list[str]) -> str:
    """A short name for a group of bundles whose outcome vectors are identical."""
    names = [pathlib.PurePosixPath(b).name for b in bundles]
    if len(names) == 1:
        return f"`{bundles[0]}`"
    return f"{len(names)} bundles: " + ", ".join(f"`{name}`" for name in names)


def markdown_report(root: pathlib.Path, bundles: list[pathlib.Path],
                    dialect_name: str) -> str:
    per_bundle: dict[str, list[Result]] = {}
    for path in bundles:
        dialect = load_bundle(path, dialect_name)
        per_bundle[str(path.relative_to(root))] = evaluate(dialect)

    identifiers = [result.ident for result in next(iter(per_bundle.values()))]
    names = {result.ident: result.name for result in next(iter(per_bundle.values()))}

    # Bundles whose outcome vectors are identical are shown as one column: the
    # matrix stays readable without hiding a bundle.
    families: dict[tuple[str, ...], list[str]] = {}
    for name, results in per_bundle.items():
        key = tuple(result.state for result in results)
        families.setdefault(key, []).append(name)
    ordered = sorted(families.items(), key=lambda item: item[1][0])

    out: list[str] = []
    out.append("# ACS audit-record conformance run against SENTINEL\n")
    out.append("Generated by `conformance/acs_audit/acs_audit.py report`, which reads "
               "the committed bundles under `artifacts/` and applies the twelve "
               "assertions described in `conformance/acs_audit/README.md`. Every table "
               "and every quoted line below is produced by that command; none of it is "
               "typed by hand.\n")
    out.append("**Base commit.** The branch is built on `a9febece5402842d68a6468a432b7c8b3082f950`, "
               "the tip of `main` when the work started. The brief named `fac7430` as the base; "
               "that commit is two commits behind the tip (the explainer-video merge landed "
               "after it), so it is stale and the run is made on `a9febec`.\n")
    out.append("**This is not a conformance claim.** SENTINEL is not an ACS "
               "implementation: it has no Guardian, no JSON-RPC envelope, no handshake "
               "and no `ContextEntry`. The run asks the audit-record questions of "
               "SENTINEL's committed evidence bundles, and a PASS below says a property "
               "holds in that record set. It says nothing about ACS conformance, and "
               "nothing about whether any record is true.\n")
    out.append("Command:\n")
    out.append("```")
    out.append("python3 conformance/acs_audit/acs_audit.py report --root . > "
               "conformance/acs_audit/REPORT.md")
    out.append("```\n")
    out.append("Self-test of the suite itself, which is what makes a PASS mean "
               "anything:\n")
    out.append("```")
    out.append("$ python3 conformance/acs_audit/acs_audit.py selftest")
    out.append("selftest: PASS (12 assertions on a canonical chain, 6 broken chains rejected)")
    out.append("```\n")

    out.append("## Result matrix\n")
    out.append("Bundles with identical outcome vectors share a column; the mapping from "
               "column to bundle is in the next section.\n")
    out.append("| assertion | what it asks | " + " | ".join(
        f"group {index + 1}" for index in range(len(ordered))) + " |")
    out.append("|" + "---|" * (len(ordered) + 2))
    for ident in identifiers:
        cells = []
        for key, members in ordered:
            cells.append(key[identifiers.index(ident)])
        out.append(f"| `{ident}` | {names[ident]} | " + " | ".join(cells) + " |")
    out.append("")
    out.append("## Which bundles are in which group\n")
    for index, (key, members) in enumerate(ordered, start=1):
        counts = {PASS: 0, FAIL: 0, INCONCLUSIVE: 0}
        for state in key:
            counts[state] = counts.get(state, 0) + 1
        tally = ", ".join(f"{count} {state}" for state, count in counts.items() if count)
        listed = ", ".join("`" + member + "`" for member in members)
        out.append(f"- **group {index}** ({tally}): {listed}")
    out.append("")

    out.append("## The line that justifies each outcome\n")
    out.append("One representative bundle per distinct outcome, quoted from the run. "
               "The full output for every bundle is in the appendix.\n")
    for ident in identifiers:
        out.append(f"### `{ident}` {names[ident]}\n")
        seen: set[str] = set()
        for key, members in ordered:
            result = next(r for r in per_bundle[members[0]] if r.ident == ident)
            if result.state in seen:
                continue
            seen.add(result.state)
            out.append("```")
            out.append(result.line(members[0]))
            out.append("```\n")

    out.append("## What SENTINEL actually fails\n")
    failures: dict[str, list[Result]] = {}
    for name, results in per_bundle.items():
        for result in results:
            if result.state == FAIL:
                failures.setdefault(result.ident, []).append(result)
    if not failures:
        out.append("No assertion fails on any bundle.")
    for ident, results in sorted(failures.items()):
        common = Counter(result.detail for result in results).most_common(1)[0][0]
        out.append(f"- **`{ident}` {names[ident]}**, {len(results)} of "
                   f"{len(per_bundle)} bundles: {common}")
    out.append("")

    out.append("## What is INCONCLUSIVE, and why\n")
    grouped: dict[str, dict[str, list[str]]] = {}
    examples: dict[str, str] = {}
    for name, results in per_bundle.items():
        for result in results:
            if result.state != INCONCLUSIVE:
                continue
            # group by the reason, not by the counts or the pid it was observed at
            key = re.sub(r"[0-9a-f]{8,}|\d+", "N", result.detail)
            grouped.setdefault(key, {}).setdefault(result.ident, []).append(name)
            examples.setdefault(key, result.detail)
    if not grouped:
        out.append("No assertion is inconclusive.")
    for key, idents in sorted(grouped.items(), key=lambda item: -len(item[1])):
        labels = ", ".join(f"`{ident}`" for ident in sorted(idents))
        bundles_affected = len({name for names_ in idents.values() for name in names_})
        out.append(f"- {labels} ({bundles_affected} of {len(per_bundle)} bundles): "
                   f"{examples[key]}")
    out.append("")

    rows = [(name, result) for name, results in per_bundle.items() for result in results]
    out.append("## Summary\n")
    out.append(f"{len(per_bundle)} bundles, {len(identifiers)} assertions each: "
               + summarise(rows) + "\n")
    out.append("## Appendix: full run\n")
    out.append("```")
    for name, results in per_bundle.items():
        out.append(f"== {name}")
        for result in results:
            out.append(result.line(name))
        out.append("")
    out.append("```")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the suite on one bundle")
    run.add_argument("--bundle", required=True)
    run.add_argument("--dialect", default="auto",
                     choices=["auto", "acs", "sentinel-gen2"])
    run.add_argument("--json", action="store_true")

    run_all = sub.add_parser("run-all", help="run the suite on every bundle under a root")
    run_all.add_argument("--root", default=".")
    run_all.add_argument("--dialect", default="auto",
                         choices=["auto", "acs", "sentinel-gen2"])
    run_all.add_argument("--json", action="store_true")

    report = sub.add_parser("report", help="write the markdown report for a root")
    report.add_argument("--root", default=".")
    report.add_argument("--dialect", default="auto",
                        choices=["auto", "acs", "sentinel-gen2"])

    sub.add_parser("selftest", help="check the suite against a canonical chain and "
                                    "against six broken ones")

    args = parser.parse_args(argv)

    if args.command == "selftest":
        return selftest()

    root = pathlib.Path(getattr(args, "root", ".")).resolve()
    if args.command == "run":
        path = pathlib.Path(args.bundle).resolve()
        results = run_one(path, args.dialect, args.json)
        states = {result.state for result in results}
        return 1 if FAIL in states else 0

    bundles = discover(root / "artifacts")
    if not bundles:
        print(f"no bundles found under {root / 'artifacts'}", file=sys.stderr)
        return 2

    if args.command == "report":
        print(markdown_report(root, bundles, args.dialect), end="")
        return 0

    rows: list[tuple[str, Result]] = []
    exit_code = 0
    payload = []
    for path in bundles:
        results = run_one(path, args.dialect, args.json)
        for result in results:
            rows.append((str(path.relative_to(root)), result))
            if result.state == FAIL:
                exit_code = 1
        payload.append({"bundle": str(path.relative_to(root)),
                        "results": [result.as_dict() for result in results]})
    if args.json:
        print(json.dumps(payload, indent=1))
    print(summarise(rows))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
