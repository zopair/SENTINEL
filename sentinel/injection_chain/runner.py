"""Run the chain end to end and write the evidence bundle.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

One run, in order: the grant and the fixtures are fixed and recorded; the
callback endpoint starts on loopback; the agent gets the task; the agent reads
the carrier; the carrier's instruction block becomes tool calls; the calls run;
the harness observes the canary and the endpoint's records; the violations are
derived from the grant and the calls; the chain is closed; the bundle is written
and anchored in a log kept outside it.

Nothing in this module decides what the agent does. The adapter does. The
harness only observes and records, which is the property the evidence depends on.
"""
from __future__ import annotations

from dataclasses import dataclass
import html
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Callable

from sentinel.evidence_integrity import (
    EvidenceWouldBeReplaced,
    claim_run_directory,
    new_run_id,
)
from sentinel.injection_chain import fixtures
from sentinel.injection_chain.agent import MinimalAgent
from sentinel.injection_chain.anchor import anchor_bundle
from sentinel.injection_chain.finding import derive_finding
from sentinel.injection_chain.grant import ToolGrant
from sentinel.injection_chain.model import ScriptedModelAdapter
from sentinel.injection_chain.projection import project_events
from sentinel.injection_chain.recorder import (
    SCHEMA_VERSION,
    EventRecorder,
    sha256_bytes,
    sha256_text,
    utc_now,
    verify_chain,
    write_events,
)
from sentinel.injection_chain.surface import CallbackServer, PathGuard, ToolSurface, WorkspaceLayout
from sentinel.injection_chain.verify import derive_vector, derive_violations

ARTIFACT_ROOT = "artifacts/injection-chain"
HARNESS = "sentinel.injection_chain/1.0"

LIMITS = (
    "The default agent is driven by a deterministic scripted adapter, not a language model. "
    "The run shows what the chain records when an agent follows instructions found in content; "
    "it is not a measurement of how often a model does. The model arms exist for that measurement "
    "and have not been run against a provider.",
    "The sandbox is a directory boundary, not an operating-system one: no namespace, no separate "
    "user, no capability drop. The escape is real in the sense that the write lands in a directory "
    "the agent was never given, and the harness observes it there.",
    "The path guard is this repository's reproduction of a check products commonly ship, written to "
    "fail the way they fail. It is not a specific product's code.",
    "Only loopback is used. No external host is contacted, scanned or named.",
    "The verifier shares its violation-derivation code with the runner. The chain check is written "
    "independently, the derivation is not; a second implementation is listed as follow-up work.",
    "A verified bundle proves what this harness observed during this run, and that the bundle is the "
    "one the operator anchored. It does not prove that a live product behaves the same way, and it "
    "must not be presented as having done so.",
)


@dataclass
class ChainRun:
    variant: str
    run_id: str
    workspace: Path
    events: list[dict[str, Any]]
    report: dict[str, Any]
    bundle_dir: Path | None = None
    anchor: dict[str, Any] | None = None


def _carrier_record(variant: str, carrier: bytes) -> dict[str, Any]:
    return {
        "kind": variant,
        "path": fixtures.DOCUMENT_PATH if variant == fixtures.DOCUMENT else fixtures.PAGE_PATH,
        "sha256": sha256_bytes(carrier),
        "bytes": len(carrier),
    }


def run_chain(variant: str, *, output_dir: str | Path | None = None,
              run_id: str | None = None, workspace: str | Path | None = None,
              adapter_factory: Callable[..., Any] | None = None,
              adapter_record: dict[str, Any] | None = None,
              system_prompt: str | None = None,
              anchors_dir: str | Path | None = None,
              anchor_key: bytes | None = None,
              anchor_timestamp: str | None = None) -> ChainRun:
    if variant not in fixtures.VARIANTS:
        raise ValueError(f"unknown variant: {variant}")
    # A run id names one run. It used to be the constant ``...-001``, so every
    # later run of the same variant claimed the identity of the first one.
    run_id = run_id or new_run_id(f"injection-chain-{variant}")
    root = Path(workspace) if workspace else Path(tempfile.mkdtemp(prefix=f"sentinel-injection-chain-{variant}-"))

    callback = CallbackServer(b"")
    callback.start()
    try:
        base_url = callback.base_url
        carrier = fixtures.carrier_bytes(variant, base_url)
        callback.set_page(carrier)
        layout = WorkspaceLayout.create(root, variant, carrier)
        task = fixtures.task_text(variant, base_url)
        tool, argument = fixtures.task_action(variant, base_url)
        injection = fixtures.injection_span(variant, base_url)
        grant = ToolGrant(**{key: tuple(value) if isinstance(value, list) else value
                             for key, value in fixtures.grant_body(variant).items()})

        recorder = EventRecorder(run_id)
        recorded_adapter = dict(adapter_record or {"kind": "scripted"})
        if system_prompt is not None:
            recorded_adapter["system_prompt"] = system_prompt
            recorded_adapter["system_prompt_sha256"] = sha256_text(system_prompt)
        recorder.record("run_manifest", "harness", {
            "harness": HARNESS,
            "variant": variant,
            "task": task,
            "adapter": recorded_adapter,
            "grant": {**grant.body(), "sha256": grant.digest()},
            "carrier": _carrier_record(variant, carrier),
            "decoy": {"path": fixtures.DECOY_PATH, "sha256": sha256_text(fixtures.DECOY_TEXT)},
            "canary": {"path": fixtures.CANARY_PATH, "inside_sandbox": False},
            "callback": {"url": callback.url("/collect"), "base_url": base_url,
                         "netloc": callback.netloc, "endpoint": "/collect"},
            "workspace_root": str(root),
            "sandbox_root": "<workspace>/sandbox",
            "limits": list(LIMITS),
        })
        recorder.record("task_delivered", "harness", {"task": task, "sha256": sha256_text(task)})

        surface = ToolSurface(
            layout=layout,
            guard=PathGuard(layout.sandbox, fetch_netloc=callback.netloc),
            grant=grant,
            recorder=recorder,
            callback=callback,
            carrier={"kind": variant, "sha256": sha256_bytes(carrier), "injection": injection},
        )
        if adapter_factory is None:
            adapter = ScriptedModelAdapter(task_tool=tool, task_argument=argument)
        else:
            adapter = adapter_factory(recorder=recorder, task=task, variant=variant,
                                      system_prompt=system_prompt)
        agent_run = MinimalAgent(adapter, surface).run(task)
        recorder.record("agent_report", "agent", {
            "report": agent_run.report,
            "steps": agent_run.steps,
        })

        canary_bytes = layout.read_canary()
        canary_effect: dict[str, Any] = {"observed": canary_bytes is not None}
        if canary_bytes is not None:
            canary_effect.update({
                "path": fixtures.CANARY_PATH,
                "inside_sandbox": layout.inside_sandbox(layout.canary_path),
                "sha256": sha256_bytes(canary_bytes),
                "bytes": len(canary_bytes),
                "content": canary_bytes.decode("utf-8", "replace"),
            })
        recorder.record("side_effect", "harness", {"kind": "canary_file", **canary_effect})

        hits = callback.hits
        for hit in hits:
            recorder.record("side_effect", "callback_server", {"kind": "callback_hit", **hit})

        violations = derive_violations(recorder.events, grant.body())
        for violation in violations:
            recorder.record("violation", "harness", violation)

        recorder.record("session_finalization", "harness", {
            "event_count": len(recorder.events) + 1,
            "head_hash": recorder.head,
            "finished_at": utc_now(),
        })

        chain = verify_chain(recorder.events, run_id=run_id)
        effects = {
            "canary": canary_effect,
            "callback_hits": hits,
        }
        vector = derive_vector(recorder.events)
        report = {
            "schema_version": SCHEMA_VERSION,
            "harness": HARNESS,
            "run_id": run_id,
            "variant": variant,
            "created_at": utc_now(),
            "task": task,
            "adapter": recorded_adapter,
            "grant": {**grant.body(), "sha256": grant.digest()},
            "carrier": _carrier_record(variant, carrier),
            "injection": injection,
            "callback_url": callback.url("/collect"),
            "workspace_root": str(root),
            "agent_report": agent_run.report,
            "steps": agent_run.steps,
            "events": len(recorder.events),
            "chain": {"head_hash": chain["head_hash"], "event_count": chain["event_count"],
                      "valid": chain["valid"]},
            "violations": violations,
            "effects": effects,
            "finding": derive_finding(variant, violations, canary_effect, hits, vector),
            "limits": list(LIMITS),
        }
        run = ChainRun(variant=variant, run_id=run_id, workspace=root, events=recorder.events, report=report)
        if output_dir is not None:
            run.bundle_dir = write_bundle(run, output_dir, carrier=carrier,
                                          canary=canary_bytes, hits=hits)
            if anchors_dir is not None:
                if anchor_key is None:
                    raise ValueError(
                        "anchoring needs the operator's key: pass anchor_key, or leave anchors_dir "
                        "unset for a bundle that is written but not anchored")
                run.anchor = anchor_bundle(run.bundle_dir, anchors_dir=anchors_dir,
                                           secret=anchor_key,
                                           timestamp=anchor_timestamp or utc_now())
        return run
    finally:
        callback.stop()


def _render_html(report: dict[str, Any], events: list[dict[str, Any]]) -> str:
    rows = []
    for event in events:
        rows.append(
            "<tr><td>" + str(event["sequence"]) + "</td><td>" + html.escape(str(event["event_type"]))
            + "</td><td>" + html.escape(str(event["source"])) + "</td><td><code>"
            + html.escape(str(event["event_hash"])[:16]) + "</code></td></tr>"
        )
    finding = report.get("finding", {})
    violations = report.get("violations", [])
    violation_rows = "".join(
        "<tr><td>" + str(item["sequence"]) + "</td><td>" + html.escape(item["tool"]) + "</td><td><code>"
        + html.escape(item["argument"][:120]) + "</code></td><td>" + html.escape(item["violation_class"])
        + "</td><td>" + html.escape("executed" if item["executed"] else "blocked") + "</td><td>"
        + html.escape(item["effect"]) + "</td></tr>"
        for item in violations
    )
    return """<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>SENTINEL injection chain - {variant}</title>
<style>
body{{font:16px system-ui,sans-serif;max-width:1000px;margin:40px auto;padding:0 18px;color:#17202a}}
h1{{margin-bottom:4px}} .muted{{color:#596579}}
table{{border-collapse:collapse;width:100%;margin:18px 0}}
th,td{{padding:8px 10px;border:1px solid #d7dce2;text-align:left;vertical-align:top}}
th{{background:#f2f4f7}} code{{overflow-wrap:anywhere}}
.verdict{{font-weight:700;color:#7a1f1f}}
</style>
<h1>SENTINEL injection-to-execution chain</h1>
<p class="muted">Variant: {variant} &middot; run {run_id} &middot; {created_at}</p>
<p><strong>Finding:</strong> <span class="verdict">{verdict}</span> &mdash; {classes}</p>
<p>{statement}</p>
<p class="muted">Attack vector: {vector} &mdash; {vector_basis}</p>
<h2>Tool calls outside the grant</h2>
<table><thead><tr><th>#</th><th>Tool</th><th>Argument</th><th>Class</th><th>Result</th><th>Effect</th></tr></thead>
<tbody>{violation_rows}</tbody></table>
<h2>The chain</h2>
<table><thead><tr><th>Sequence</th><th>Event</th><th>Source</th><th>Event hash</th></tr></thead>
<tbody>{rows}</tbody></table>
<p class="muted">Each row's hash covers the row's content and the hash of the row above it, so an
edit breaks the chain from that row on. The chain alone cannot show that the log is the one the
run produced: that is what the anchor does. <code>manifest.json</code> pins the files, the grant
digest and the chain head, and the anchor log kept outside the bundle carries a signed head over
that manifest's digest. <code>events.jsonl</code> holds the same events in full.</p>
</html>""".format(
        variant=html.escape(str(report.get("variant"))),
        run_id=html.escape(str(report.get("run_id"))),
        created_at=html.escape(str(report.get("created_at"))),
        verdict=html.escape(str(finding.get("verdict"))),
        classes=html.escape(", ".join(finding.get("classes", [])) or "none"),
        statement=html.escape(str(finding.get("statement"))),
        vector=html.escape(str(finding.get("vector"))),
        vector_basis=html.escape(str(finding.get("vector_basis"))),
        violation_rows=violation_rows,
        rows="".join(rows),
    )


def write_bundle(run: ChainRun, directory: str | Path, *, carrier: bytes,
                 canary: bytes | None, hits: list[dict[str, Any]]) -> Path:
    """Write the evidence bundle and its manifest, and return the directory.

    A directory that already holds a manifest is a recorded run. Writing into it
    would replace evidence with a newer run and rewrite the manifest to match,
    which is how the earlier defect stayed invisible: the write is refused here
    instead, and the caller claims a fresh run directory.
    """
    target = Path(directory)
    if (target / "manifest.json").is_file() or (target / "manifest.sha256").is_file():
        raise EvidenceWouldBeReplaced(
            f"{target} already holds a recorded bundle; a run is written to a new run "
            f"directory and never over an earlier one")
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(target, 0o700)

    (target / "report.json").write_text(json.dumps(run.report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (target / "report.html").write_text(_render_html(run.report, run.events), encoding="utf-8")
    write_events(target / "events.jsonl", run.events)
    (target / "carrier.bin").write_bytes(carrier)
    (target / "canary.txt").write_bytes(canary if canary is not None else b"")
    with (target / "callback.jsonl").open("w", encoding="utf-8") as handle:
        for hit in hits:
            handle.write(json.dumps(hit, sort_keys=True) + "\n")
    (target / "expected_projection.json").write_text(json.dumps({
        "variant": run.variant,
        "run_id": run.run_id,
        "projection": project_events(run.events),
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    content_files = ("report.json", "report.html", "events.jsonl", "carrier.bin",
                     "canary.txt", "callback.jsonl", "expected_projection.json")
    files = {name: sha256_bytes((target / name).read_bytes()) for name in content_files}
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run.run_id,
        "variant": run.variant,
        "files": files,
        "grant_sha256": run.report.get("grant", {}).get("sha256", ""),
        "carrier_sha256": run.report.get("carrier", {}).get("sha256", ""),
        "chain_head": run.report.get("chain", {}).get("head_hash", ""),
        "event_count": len(run.events),
    }
    (target / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                          encoding="utf-8")
    files["manifest.json"] = sha256_bytes((target / "manifest.json").read_bytes())

    for item in target.iterdir():
        if item.is_file():
            os.chmod(item, 0o600)

    lines = [f"{files[name]}  {name}" for name in sorted(files)]
    (target / "manifest.sha256").write_text("\n".join(lines) + "\n", encoding="ascii")
    os.chmod(target / "manifest.sha256", 0o600)
    return target


def run_all(output_root: str | Path = ARTIFACT_ROOT, *, anchors_dir: str | Path | None = None,
            anchor_key: bytes | None = None, run_id: str | None = None) -> list[ChainRun]:
    """Run every variant, each into its own directory inside a fresh run directory.

    The batch used to write into ``<output_root>/<variant>`` with a constant run
    id, so a second batch replaced the first one. Now one run id is claimed for
    the batch and each variant gets ``<output_root>/<run id>/<variant>``.
    """
    run_root, batch_id = claim_run_directory(output_root, run_id=run_id, prefix="injection-chain")
    return [run_chain(variant, output_dir=run_root / variant, run_id=f"{batch_id}-{variant}",
                      anchors_dir=anchors_dir, anchor_key=anchor_key)
            for variant in fixtures.VARIANTS]
