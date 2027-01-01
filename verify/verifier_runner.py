"""Run the repository's own verification script inside the browser.

This module is loaded by ``verify/app.js`` into Pyodide (CPython compiled to
WebAssembly). The page fetches the repository files from the same deployment that
served it, so the code this runs is the code at the commit that published the
page. Nothing here re-implements a check: it adds those files to ``sys.path``,
runs ``scripts/verify_gen2_bundle_v2.py`` exactly as the command line runs it,
and reads the same verifier function the script calls for the per-check detail
and the rebuilt model transcript.

The browser has no ``multiprocessing``, ``resource`` or ``select``, which the
containment package's ``__init__`` imports for the sandbox runners. Verification
does not use those modules, so the package is registered with its directory and
the submodules verification needs are imported directly. No check is skipped and
no code is replaced.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import sys
import time
import traceback
import types
import zipfile

REPO = pathlib.Path("/repo")
INPUT = pathlib.Path("/input")

#: The files this page shows it ran, hashed from the bytes it loaded.
HASHED = ("verifier_v2/verify.py", "sentinel/containment/verifier.py",
          "scripts/verify_gen2_bundle_v2.py")

#: What a dropped zip may contain. A verification bundle is a few hundred
#: kilobytes of JSON and a small manifest; a drop that declares far more than
#: this is not a bundle, and the page extracts it in the browser's own memory,
#: so the limits are what stops a zip bomb from taking the tab down.
MAX_MEMBERS = 2000
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100


def clear_input() -> str:
    """Empty the drop area between runs.

    The page calls this before it writes a new drop, so a second bundle in the same
    page session is never verified against leftovers from the first. It lives here
    rather than in JavaScript because the browser's filesystem shim does not expose
    a recursive remove in every Pyodide version.
    """
    if INPUT.exists():
        shutil.rmtree(INPUT)
    INPUT.mkdir(parents=True, exist_ok=True)
    return str(INPUT)


def _prepare_imports() -> None:
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))
    # The script records the source tree from GITHUB_SHA or from `git rev-parse`.
    # In a browser there is neither, and the script reports "unknown", which is true.
    os.environ.pop("GITHUB_SHA", None)
    import sentinel  # noqa: F401  its __init__ declares the version and nothing else

    if "sentinel.containment" not in sys.modules:
        package = types.ModuleType("sentinel.containment")
        package.__path__ = [str(REPO / "sentinel" / "containment")]
        sys.modules["sentinel.containment"] = package
        setattr(sentinel, "containment", package)


def _check_member(member: zipfile.ZipInfo, *, total: int) -> int:
    """Refuse one member the limits do not allow, and return the new running total."""
    name = member.filename
    parts = pathlib.PurePosixPath(name).parts
    if name.startswith("/") or ".." in parts or (parts and parts[0].endswith(":")):
        raise ValueError(f"the zip carries an unsafe path: {name!r}")
    if member.flag_bits & 0x1:
        raise ValueError(f"the zip carries an encrypted member, which is not a bundle: {name!r}")
    mode = (member.external_attr >> 16) & 0o170000
    if mode and mode not in (0o040000, 0o100000):
        raise ValueError(f"the zip carries a member that is not a file or a folder: {name!r}")
    size = int(member.file_size)
    packed = int(member.compress_size)
    if size > MAX_MEMBER_BYTES:
        raise ValueError(
            f"the zip member {name!r} unpacks to {size} bytes, over the "
            f"{MAX_MEMBER_BYTES}-byte limit for one file")
    total += size
    if total > MAX_TOTAL_BYTES:
        raise ValueError(
            f"the zip unpacks to more than {MAX_TOTAL_BYTES} bytes in total, which is not a bundle")
    if size and packed and size / max(packed, 1) > MAX_COMPRESSION_RATIO:
        raise ValueError(
            f"the zip member {name!r} is compressed {size / max(packed, 1):.0f}:1, over the "
            f"{MAX_COMPRESSION_RATIO}:1 limit; this is the shape of a zip bomb")
    return total


def _safe_extract(archive: pathlib.Path, target: pathlib.Path) -> None:
    """Extract a zip, refusing unsafe paths and anything outside the stated limits."""
    target.mkdir(parents=True, exist_ok=True)
    root = target.resolve()
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if len(members) > MAX_MEMBERS:
            raise ValueError(
                f"the zip carries {len(members)} members, over the {MAX_MEMBERS}-member limit")
        total = 0
        for member in members:
            total = _check_member(member, total=total)
            destination = (target / member.filename).resolve()
            if destination != root and root not in destination.parents:
                raise ValueError(f"the zip carries a path outside the bundle: {member.filename!r}")
        # extract() rather than extractall(): each member is checked above, and
        # extracting one at a time keeps a failure from leaving a partial tree
        # that a second check could be run against.
        for member in members:
            bundle.extract(member, target)


def _find_bundle(root: pathlib.Path) -> pathlib.Path | None:
    """The folder holding events.jsonl: the drop itself, or one folder inside it."""
    if (root / "events.jsonl").is_file():
        return root
    if root.is_dir():
        for child in sorted(root.iterdir()):
            if child.is_dir() and (child / "events.jsonl").is_file():
                return child
    return None


def _file_hashes(bundle: pathlib.Path) -> dict:
    hashes = {}
    for path in sorted(bundle.rglob("*")):
        if path.is_file():
            hashes[str(path.relative_to(bundle))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def _digest(hashes: dict) -> str:
    """One hash over the bundle's file list, so a report names the exact bytes checked."""
    running = hashlib.sha256()
    for name in sorted(hashes):
        running.update(name.encode() + b"\0" + hashes[name].encode() + b"\n")
    return running.hexdigest()


def _anchors(bundle: pathlib.Path, supervisor_hex: str, policy_hex: str):
    """Which keys to verify under: the ones supplied, or the bundle's own published ones."""
    if supervisor_hex.strip():
        return "supplied", supervisor_hex.strip(), (policy_hex.strip() or None)
    provenance = bundle / "provenance.json"
    published = {}
    if provenance.is_file():
        try:
            published = json.loads(provenance.read_text()).get("trust_anchors") or {}
        except (json.JSONDecodeError, OSError):
            published = {}
    if published.get("supervisor"):
        return "from-bundle", published["supervisor"], published.get("policy")
    return None, None, None


def verify_bundle_in_browser(request_json: str) -> str:
    """Verify what was dropped, and return everything the page needs as JSON."""
    started = time.time()
    request = json.loads(request_json)
    out = {"ok": False, "error": None, "error_detail": None, "record": None, "detail": None,
           "detail_error": None, "anchors": None, "files": {}, "digest": "", "bundle_name": "",
           "exit_code": None, "elapsed_ms": 0, "verifier_files": {}, "script_error": None,
           "verdict_source": None}
    try:
        _prepare_imports()
        # The page clears and fills /input itself; only the extraction target is this
        # function's to remove, so a folder drop is never deleted from under it.
        if request.get("mode") == "zip":
            target = INPUT / "extracted"
            if target.exists():
                shutil.rmtree(target)
            _safe_extract(pathlib.Path(request["zip"]), target)
            root = target
        else:
            root = INPUT / "files"

        bundle = _find_bundle(root)
        if bundle is None:
            out["error"] = "No evidence bundle found in what you dropped."
            out["error_detail"] = (
                "A SENTINEL bundle is a folder that contains events.jsonl, manifest.json and "
                "provenance.json. Nothing with events.jsonl was found at the top level or one "
                "folder down. If you dropped a zip, check that the bundle folder is inside it.")
            return json.dumps(out)

        missing = [name for name in ("events.jsonl", "manifest.json", "provenance.json")
                   if not (bundle / name).is_file()]
        if missing:
            out["error"] = "This folder is missing files a SENTINEL bundle needs."
            out["error_detail"] = f"Missing: {', '.join(missing)}."
            return json.dumps(out)

        out["bundle_name"] = bundle.name
        out["files"] = _file_hashes(bundle)
        out["digest"] = _digest(out["files"])
        for relative in HASHED:
            path = REPO / relative
            if path.is_file():
                out["verifier_files"][relative] = hashlib.sha256(path.read_bytes()).hexdigest()

        mode, supervisor, policy = _anchors(bundle, str(request.get("supervisor_key") or ""),
                                            str(request.get("policy_key") or ""))
        out["anchors"] = mode
        if mode is None:
            out["error"] = "This bundle publishes no trust anchor, and none was supplied."
            out["error_detail"] = (
                "provenance.json carries no trust_anchors.supervisor, so there is no key to "
                "verify it against. The command line refuses this bundle for the same reason.")
            return json.dumps(out)

        from scripts import verify_gen2_bundle_v2 as cli

        arguments = ["--bundle-dir", str(bundle)]
        if mode == "supplied":
            arguments += ["--supervisor-key", supervisor]
            if policy:
                arguments += ["--policy-key", policy]
        else:
            arguments += ["--allow-unanchored"]

        captured = io.StringIO()
        code = 0
        try:
            with contextlib.redirect_stdout(captured):
                code = cli.main(arguments)
        except SystemExit as exit_request:
            code = int(exit_request.code or 0)
        except Exception as exc:
            # A log edited into unparseable JSON stops the script before it reaches the
            # verifier. The verifier answers that case itself, so the page still gets a
            # verdict, and says which of the two produced it.
            out["script_error"] = f"{type(exc).__name__}: {exc}"
            code = None
        out["exit_code"] = code
        printed = captured.getvalue().strip()
        if printed:
            try:
                out["record"] = json.loads(printed)
            except json.JSONDecodeError:
                out["raw_output"] = printed

        # The same verifier function the script calls, for the checks it ran and the
        # transcript it rebuilt. The verdict stays the script's own when it printed one.
        if mode is not None:
            try:
                from verifier_v2 import verify_bundle

                supervisor_bytes = bytes.fromhex(supervisor)
                out["detail"] = verify_bundle(
                    bundle,
                    supervisor_public_key=supervisor_bytes,
                    activation_public_key=supervisor_bytes,
                    policy_public_key=bytes.fromhex(policy) if policy else None,
                )
            except Exception as exc:  # a detail failure must not hide the CLI's verdict
                out["detail_error"] = f"{type(exc).__name__}: {exc}"

        if out["record"] and out["record"].get("v2_verdict"):
            out["verdict_source"] = "cli"
        elif out["detail"] and out["detail"].get("verdict"):
            out["verdict_source"] = "verifier"
        out["ok"] = True
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        out["error_detail"] = traceback.format_exc()[-3000:]
    finally:
        out["elapsed_ms"] = int((time.time() - started) * 1000)
    return json.dumps(out)
