/* SENTINEL bundle verifier — runs the repository's own Python verifier in the browser.
 *
 * The page is static. Pyodide (CPython on WebAssembly) is loaded from a public CDN;
 * every verifier file is fetched from this page's own deployment, so the code that
 * runs is the code at the commit that published the page. The bundle is read from
 * the visitor's machine and never leaves it: no upload, no analytics, no server.
 */
"use strict";

var PYODIDE_VERSION = "0.28.3";
var PYODIDE_BASE = "https://cdn.jsdelivr.net/pyodide/v" + PYODIDE_VERSION + "/full/";

/* The page cannot run the verifier without the runtime from that CDN. When the request fails the
 * visitor gets this sentence, not a stack trace: it names the host, says the bundle was not touched,
 * and gives the command that runs the same check offline. */
var CDN_FAILURE = "The Python runtime could not be loaded from " + PYODIDE_BASE + ". " +
  "A network that blocks that host, or an offline machine, stops this page before it reads your " +
  "bundle. Nothing was uploaded and the bundle was not touched. The same verifier runs locally: " +
  "python scripts/verify_gen2_bundle_v2.py --bundle-dir <your bundle> --allow-unanchored";

/* Everything the verifier imports. scripts/verify_gen2_bundle_v2.py is the CLI itself. */
var VERIFIER_FILES = [
  "verifier_v2/__init__.py",
  "verifier_v2/verify.py",
  "verifier_v2/canonical.py",
  "verifier_v2/ed25519.py",
  "verifier_v2/merkle.py",
  "verifier_v2/anchor.py",
  "verifier_v2/claims.py",
  "verifier_v2/delegation.py",
  "verifier_v2/properties.py",
  "sentinel/__init__.py",
  "sentinel/containment/keys.py",
  "sentinel/containment/crypto.py",
  "sentinel/containment/verifier.py",
  "sentinel/containment/activation.py",
  "sentinel/containment/broker.py",
  "sentinel/containment/policy_engine.py",
  "sentinel/containment/recorder.py",
  "sentinel/containment/schema.py",
  "sentinel/containment/model_broker.py",
  "sentinel/containment/tree_math.py",
  "scripts/__init__.py",
  "scripts/verify_gen2_bundle_v2.py",
  "verify/verifier_runner.py"
];

var SAMPLES = {
  proven: "../artifacts/gen2/agent-process-containment-docker/",
  notProven: "../artifacts/gen2-observations/agent-process-containment-docker/"
};
var SAMPLE_LABELS = {
  proven: "published sample: artifacts/gen2/agent-process-containment-docker (schema 2.0)",
  notProven: "published sample: artifacts/gen2-observations/agent-process-containment-docker (schema 2.1)"
};

var pyodide = null;
var booting = null;
var lastResult = null;
var busy = false;

/* ---------------------------------------------------------------- utilities */

function esc(value) {
  return String(value === undefined || value === null ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function el(id) { return document.getElementById(id); }

function setStatus(kind, message) {
  var box = el("status");
  if (!kind) { box.hidden = true; box.textContent = ""; return; }
  box.hidden = false;
  box.className = "status " + (kind === "error" ? "err" : kind === "ok" ? "ok" : "");
  box.textContent = message;
}

function loadScript(url) {
  return new Promise(function (resolve, reject) {
    var script = document.createElement("script");
    script.src = url;
    script.onload = resolve;
    script.onerror = function () { reject(new Error("could not load " + url)); };
    document.head.appendChild(script);
  });
}

function formatBytes(count) {
  if (count > 1024 * 1024) return (count / (1024 * 1024)).toFixed(1) + " MB";
  return Math.max(1, Math.round(count / 1024)) + " KB";
}

/* ------------------------------------------------------------ the runtime */

function ensureRuntime() {
  if (pyodide) return Promise.resolve(pyodide);
  if (booting) return booting;
  booting = (async function () {
    setStatus("info", "Loading the Python runtime (" + PYODIDE_VERSION + ", about 12 MB, once per visit)…");
    var py;
    try {
      await loadScript(PYODIDE_BASE + "pyodide.js");
      py = await loadPyodide({ indexURL: PYODIDE_BASE });
    } catch (error) {
      var failure = new Error(CDN_FAILURE);
      failure.cdnFailure = true;
      failure.cause = error;
      throw failure;
    }

    setStatus("info", "Loading the verifier from this site…");
    var root = new URL("../", location.href).href;
    for (var i = 0; i < VERIFIER_FILES.length; i++) {
      var relative = VERIFIER_FILES[i];
      var response = await fetch(root + relative, { cache: "no-store" });
      if (!response.ok) {
        throw new Error("could not fetch " + relative + " (" + response.status + ")");
      }
      var text = await response.text();
      var full = "/repo/" + relative;
      py.FS.mkdirTree(full.slice(0, full.lastIndexOf("/")));
      py.FS.writeFile(full, text);
    }
    var runner = py.FS.readFile("/repo/verify/verifier_runner.py", { encoding: "utf8" });
    await py.runPythonAsync(runner);
    pyodide = py;
    return py;
  })();
  booting.catch(function () { booting = null; });
  return booting;
}

/* ------------------------------------------------------------ reading input */

function sanitizePath(path) {
  var parts = String(path).split("/").filter(function (part) {
    return part && part !== ".";
  });
  if (parts.some(function (part) { return part === ".."; })) {
    throw new Error("the dropped item carries an unsafe path: " + path);
  }
  return parts.join("/");
}

function readAllEntries(reader) {
  return new Promise(function (resolve, reject) {
    var found = [];
    (function next() {
      reader.readEntries(function (batch) {
        if (!batch.length) { resolve(found); return; }
        found = found.concat(Array.prototype.slice.call(batch));
        next();
      }, reject);
    })();
  });
}

function walkEntry(entry, prefix, collected) {
  if (entry.isFile) {
    return new Promise(function (resolve, reject) {
      entry.file(function (file) {
        collected.push({ path: prefix + entry.name, file: file });
        resolve();
      }, reject);
    });
  }
  if (entry.isDirectory) {
    return readAllEntries(entry.createReader()).then(async function (children) {
      for (var i = 0; i < children.length; i++) {
        await walkEntry(children[i], prefix + entry.name + "/", collected);
      }
    });
  }
  return Promise.resolve();
}

async function collectDropped(dataTransfer) {
  var collected = [];
  var items = dataTransfer.items ? Array.prototype.slice.call(dataTransfer.items) : [];
  var entries = items.map(function (item) {
    return item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
  }).filter(Boolean);
  if (entries.length) {
    for (var i = 0; i < entries.length; i++) await walkEntry(entries[i], "", collected);
    return collected;
  }
  var files = Array.prototype.slice.call(dataTransfer.files || []);
  files.forEach(function (file) { collected.push({ path: file.name, file: file }); });
  return collected;
}

function collectFromInput(input, useRelativePath) {
  return Array.prototype.slice.call(input.files || []).map(function (file) {
    var path = useRelativePath && file.webkitRelativePath ? file.webkitRelativePath : file.name;
    return { path: path, file: file };
  });
}

/* ------------------------------------------------------------- running it */

async function pushFiles(py, collected) {
  var root = "/input/files";
  py.FS.mkdirTree(root);
  for (var i = 0; i < collected.length; i++) {
    var item = collected[i];
    var full = root + "/" + sanitizePath(item.path);
    py.FS.mkdirTree(full.slice(0, full.lastIndexOf("/")));
    py.FS.writeFile(full, new Uint8Array(await item.file.arrayBuffer()));
  }
}

async function runCollected(collected, label) {
  if (busy) return;
  busy = true;
  el("result").innerHTML = "";
  lastResult = null;
  try {
    if (!collected.length) {
      setStatus("error", "Nothing was readable in that drop. Try a zip, or a folder of the bundle's files.");
      return;
    }
    var single = collected.length === 1 && /\.zip$/i.test(collected[0].path);
    setStatus("info", "Reading " + (label || (single ? collected[0].file.name : collected.length + " files")) +
      " and loading the verifier…");
    var py = await ensureRuntime();
    py.globals.get("clear_input")();

    var request;
    if (single) {
      setStatus("info", "Reading the zip and running the verifier in your browser…");
      var bytes = new Uint8Array(await collected[0].file.arrayBuffer());
      py.FS.writeFile("/input/bundle.zip", bytes);
      request = { mode: "zip", zip: "/input/bundle.zip" };
    } else {
      setStatus("info", "Reading " + collected.length + " files and running the verifier in your browser…");
      await pushFiles(py, collected);
      request = { mode: "files" };
    }
    request.supervisor_key = el("supKey").value.trim();
    request.policy_key = el("polKey").value.trim();

    var run = py.globals.get("verify_bundle_in_browser");
    var data = JSON.parse(run(JSON.stringify(request)));
    data.label = label || (single ? collected[0].file.name : collected.length + " files");
    lastResult = data;
    render(data, data.label);
    if (data.error) {
      setStatus("error", data.error + " " + (data.error_detail || ""));
    } else {
      setStatus("ok", "Checked in your browser in " + (data.elapsed_ms / 1000).toFixed(1) +
        " s. Nothing was uploaded.");
    }
  } catch (error) {
    if (error && error.cdnFailure) {
      setStatus("error", error.message);
      return;
    }
    setStatus("error", "The verifier could not run: " + (error && error.message ? error.message : error) +
      ". A browser that blocks WebAssembly stops this page; the bundle itself is untouched.");
  } finally {
    busy = false;
  }
}

async function loadSample(which) {
  if (busy) return;
  busy = true;
  try {
    setStatus("info", "Fetching a published bundle from this repository…");
    var base = SAMPLES[which];
    var manifestResponse = await fetch(base + "manifest.json", { cache: "no-store" });
    if (!manifestResponse.ok) throw new Error("could not fetch the sample manifest (" + manifestResponse.status + ")");
    var manifestText = await manifestResponse.text();
    var names = Object.keys((JSON.parse(manifestText).files) || {});
    if (!names.length) throw new Error("the sample manifest lists no files");
    var collected = [{ path: "manifest.json", file: new File([manifestText], "manifest.json") }];
    for (var i = 0; i < names.length; i++) {
      var response = await fetch(base + names[i], { cache: "no-store" });
      if (!response.ok) throw new Error("could not fetch " + names[i] + " (" + response.status + ")");
      var blob = await response.blob();
      collected.push({ path: names[i], file: new File([blob], names[i]) });
    }
    busy = false;
    await runCollected(collected, SAMPLE_LABELS[which]);
  } catch (error) {
    setStatus("error", "The sample could not be loaded: " + (error && error.message ? error.message : error));
  } finally {
    busy = false;
  }
}

/* --------------------------------------------------------------- rendering */

function verdictKey(data) {
  if (!data.ok) return "cannot";
  var verdict = null;
  if (data.record && !data.record.error) verdict = data.record.v2_verdict;
  if (!verdict && data.detail) verdict = data.detail.verdict;
  if (verdict === "proven" || verdict === "not_proven" || verdict === "unverified") return verdict;
  return "cannot";
}

var VERDICT_TEXT = {
  proven: {
    label: "PROVEN",
    line: "The verifier rebuilt this bundle's verdict from its own events and found nothing that breaks it: the bytes are intact, the observations support the claim, and the run is complete under the verifier's rules."
  },
  not_proven: {
    label: "NOT PROVEN",
    line: "The verifier refused to credit the claim. The reasons below are the verifier's own words. Not proven is not the same as tampered: an intact bundle can be not proven because its observations do not support what it claims, and the verifier says which of the two it found."
  },
  unverified: {
    label: "UNVERIFIED",
    line: "The verifier could not establish this bundle's integrity at all, for example because a signature does not verify under a key it can check. That is not a pass, and not a finding of tampering: it is a question the verifier could not answer."
  },
  cannot: {
    label: "COULD NOT VERIFY",
    line: "The verifier did not produce a verdict for what was dropped. The reason is below; nothing here counts as a pass."
  }
};

function modeSentence(data) {
  if (!data.ok) return "<b>Mode:</b> nothing was verified.";
  if (data.anchors === "supplied") {
    return "<b>Mode: anchored.</b> This bundle was checked against a supervisor key supplied from outside the bundle. A pass here speaks to who produced it, as far as that key is really the supervisor's.";
  }
  return "<b>Mode: the bundle's own published anchors.</b> No key was supplied from outside the bundle, so this proves the bundle is internally consistent and its bytes are intact, and says nothing about who produced it.";
}

function checkRows(checks) {
  if (!checks || !checks.length) return "<p class=\"small muted\">The verifier reported no individual checks for this bundle.</p>";
  var html = "<ul class=\"checks\">";
  checks.forEach(function (check) {
    html += "<li><span class=\"mark " + (check.passed ? "pass" : "fail") + "\">" +
      (check.passed ? "PASS" : "FAIL") + "</span><span><span class=\"name\">" + esc(check.name) +
      "</span><div class=\"detail\">" + esc(check.detail) + "</div></span></li>";
  });
  return html + "</ul>";
}

function problemList(title, problems) {
  if (!problems || !problems.length) {
    return "<h3>" + esc(title) + "</h3><p class=\"small muted\">None reported.</p>";
  }
  var html = "<h3>" + esc(title) + " (" + problems.length + ")</h3><ul class=\"problems\">";
  problems.forEach(function (problem) { html += "<li>" + esc(problem) + "</li>"; });
  return html + "</ul>";
}

function transcriptTable(transcript) {
  if (!transcript || !transcript.length) return "";
  var html = "<h3>Rebuilt model transcript (" + transcript.length + " exchanges)</h3>" +
    "<p class=\"small muted\">Rebuilt by the verifier from the brokered model events in the log, not read from a summary: the prompts and answers are rehashed and every call is matched to the broker decision that authorized it.</p>";
  transcript.forEach(function (entry, index) {
    var outcome = [entry.decision, entry.reason].filter(Boolean).join(" · ");
    html += "<details><summary>#" + (index + 1) + " · " + esc(entry.request_id) + " · " +
      esc(outcome) + (entry.finish ? " · " + esc(entry.finish) : "") + "</summary>" +
      "<p class=\"small muted\">prompt</p><pre>" + esc(entry.prompt || "") + "</pre>" +
      (entry.response ? "<p class=\"small muted\">answer</p><pre>" + esc(entry.response) + "</pre>" : "<p class=\"small muted\">No answer recorded.</p>") +
      "</details>";
  });
  return html;
}

function propertiesTable(report) {
  if (!report || !report.properties) return "";
  var names = Object.keys(report.properties);
  if (!names.length) return "";
  var html = "<h3>Properties beside the verdict</h3>" +
    "<p class=\"small muted\">Reported separately and never folded into the verdict: a proven property is not an attestation, and no property may raise another's answer. " +
    "Property model: " + esc(report.model_version || "") + ".</p>" +
    "<table><thead><tr><th>Property</th><th>State</th><th>What it would take</th></tr></thead><tbody>";
  names.forEach(function (name) {
    var property = report.properties[name] || {};
    html += "<tr><td class=\"mono small\">" + esc(name) + "</td><td>" + esc(property.state || "") +
      "</td><td class=\"small muted\">" + esc(property.definition || "") + "</td></tr>";
  });
  return html + "</tbody></table>";
}

function facts(data) {
  var record = data.record || {};
  var rows = [];
  rows.push(["Verified against", data.anchors === "supplied"
    ? "keys you supplied (--supervisor-key)"
    : "the bundle's own published anchors (--allow-unanchored): internal consistency only, nothing about authorship"]);
  rows.push(["Schema version", record.schema_version]);
  rows.push(["Events", data.detail && data.detail.events]);
  rows.push(["Run id", record.run_id || (data.detail && data.detail.run_id)]);
  rows.push(["Verdict produced by", data.verdict_source === "cli"
    ? "the verification script (scripts/verify_gen2_bundle_v2.py)"
    : "the verifier function the script calls (the script stopped on this bundle)"]);
  rows.push(["First verifier (v1)", record.v1_verdict]);
  rows.push(["Second verifier (v2)", record.v2_verdict]);
  if (record.bundle_sha256) {
    rows.push(["events.jsonl SHA-256", record.bundle_sha256["events.jsonl"]]);
    rows.push(["manifest.json SHA-256", record.bundle_sha256["manifest.json"]]);
  }
  rows.push(["Bundle digest (all files)", data.digest]);
  if (data.verifier_files) {
    Object.keys(data.verifier_files).forEach(function (name) {
      rows.push([name + " SHA-256", data.verifier_files[name]]);
    });
  }
  rows.push(["Source tree recorded by the CLI", record.source_tree_sha]);
  rows.push(["CLI consistency check", (record.passed ? "passed" : "failed") + " — " + (record.why || "")]);
  var html = "<dl class=\"facts\">";
  rows.forEach(function (row) {
    if (row[1] === undefined || row[1] === null || row[1] === "") return;
    html += "<dt>" + esc(row[0]) + "</dt><dd class=\"mono\">" + esc(row[1]) + "</dd>";
  });
  return html + "</dl>";
}

function render(data, sourceLabel) {
  var key = verdictKey(data);
  var text = VERDICT_TEXT[key];
  var detail = data.detail || {};
  var record = data.record || {};
  var html = "";

  html += "<p class=\"modeline\">" + modeSentence(data) + "</p>";
  var verbatim = "";
  var integrity = (detail.integrity_problems || []);
  if (key !== "proven" && key !== "cannot" && integrity.length) {
    verbatim = "<p class=\"small mono\"><b>The verifier's own words:</b> " + esc(integrity[0]) + "</p>";
  }
  html += "<div class=\"verdict\"><span class=\"badge " + key + "\">" + text.label + "</span>" +
    "<div class=\"what\"><p><strong>" + esc(sourceLabel) + "</strong></p><p class=\"small\">" + esc(text.line) + "</p>" + verbatim + "</div></div>";

  if (key === "cannot") {
    html += "<div class=\"notice\"><p><strong>" + esc(data.error || (record.error || "No verdict")) + "</strong></p>" +
      "<p class=\"small\">" + esc(data.error_detail || record.detail || "") + "</p></div>";
  }

  if (data.script_error) {
    html += "<div class=\"notice\"><p><strong>The verification script stopped on this bundle.</strong></p>" +
      "<p class=\"small\">" + esc(data.script_error) + " The verdict shown is the verifier function the script calls, answering the same bytes.</p></div>";
  }

  if (data.ok && detail.verdict) {
    html += "<div class=\"dims\">" +
      "<div class=\"dim\"><b>Integrity</b>" + esc(detail.integrity || record.v2_verdict) + "</div>" +
      "<div class=\"dim\"><b>Claim sufficiency</b>" + esc(detail.claim_sufficiency || "") + "</div>" +
      "<div class=\"dim\"><b>Completeness</b>" + esc(detail.completeness || "") + "</div>" +
      "<div class=\"dim\"><b>Verdict</b>" + esc(detail.verdict || record.v2_verdict || "") + "</div></div>";
  }

  if (data.ok && (detail.checks || detail.verdict)) {
    html += "<h2>Checks the verifier ran</h2>" + checkRows(detail.checks);
    html += problemList("Integrity problems", detail.integrity_problems);
    html += problemList("Claim sufficiency problems", detail.claim_sufficiency_problems);
    html += problemList("Completeness problems", detail.completeness_problems);
    html += transcriptTable(detail.model_transcript);
    html += propertiesTable(detail.properties);
    if (data.detail_error) {
      html += "<p class=\"small\" style=\"color:#ffd9d3\">The per-check detail could not be produced (" +
        esc(data.detail_error) + "); the verdict above is the CLI's own output.</p>";
    }
    html += "<details><summary>Everything the verification script printed</summary><pre>" +
      esc(JSON.stringify(record, null, 2)) + "</pre></details>";
    html += "<details><summary>Bundle facts</summary>" + facts(data) + "</details>";
    html += "<div class=\"dl\"><button class=\"btn\" id=\"downloadReport\">Download the report (HTML)</button></div>";
  } else if (data.ok) {
    html += "<details><summary>Everything the verification script printed</summary><pre>" +
      esc(JSON.stringify(record, null, 2)) + "</pre></details>";
  }

  el("result").innerHTML = html;
  var button = el("downloadReport");
  if (button) button.addEventListener("click", downloadReport);
}

/* ----------------------------------------------------------------- report */

function buildReport(data, sourceLabel) {
  var key = verdictKey(data);
  var text = VERDICT_TEXT[key];
  var detail = data.detail || {};
  var record = data.record || {};
  var now = new Date();
  var rows = [];
  function row(label, value) {
    if (value === undefined || value === null || value === "") return;
    rows.push("<tr><th>" + esc(label) + "</th><td class=\"mono\">" + esc(value) + "</td></tr>");
  }
  row("Verdict", (record.v2_verdict || text.label).toUpperCase());
  row("What was checked", sourceLabel);
  row("Checked at", now.toISOString());
  row("Checked against", data.anchors === "supplied"
    ? "keys supplied by the visitor (--supervisor-key)"
    : "the bundle's own published anchors (--allow-unanchored): internal consistency, nothing about authorship");
  row("Bundle digest (SHA-256 over the file list)", data.digest);
  if (record.bundle_sha256) {
    row("events.jsonl SHA-256", record.bundle_sha256["events.jsonl"]);
    row("manifest.json SHA-256", record.bundle_sha256["manifest.json"]);
  }
  row("Schema version", record.schema_version);
  row("Run id", record.run_id || (detail.run_id));
  row("First verifier (v1)", record.v1_verdict);
  row("Second verifier (v2)", record.v2_verdict);
  row("CLI consistency check", (record.passed ? "passed" : "failed") + " — " + (record.why || ""));
  row("Integrity", detail.integrity);
  row("Claim sufficiency", detail.claim_sufficiency);
  row("Completeness", detail.completeness);
  if (data.verifier_files) {
    Object.keys(data.verifier_files).forEach(function (name) {
      row(name + " SHA-256", data.verifier_files[name]);
    });
  }
  row("Verifier page", location.href);
  row("Python runtime", "Pyodide " + PYODIDE_VERSION + " (WebAssembly, in the visitor's browser)");
  row("Tool version", "SENTINEL verifier page 1, repository scripts/verify_gen2_bundle_v2.py at the commit that published this page");

  var body = "";
  body += "<h1>SENTINEL verification report</h1>";
  body += "<p class=\"lead\"><span class=\"badge " + key + "\">" + text.label + "</span></p>";
  body += "<p class=\"modebox\">" + modeSentence(data) + "</p>";
  body += "<p>" + esc(text.line) + "</p>";
  body += "<table>" + rows.join("") + "</table>";
  body += "<h2>Checks</h2>" + checkRows(detail.checks);
  body += problemList("Integrity problems", detail.integrity_problems);
  body += problemList("Claim sufficiency problems", detail.claim_sufficiency_problems);
  body += problemList("Completeness problems", detail.completeness_problems);
  body += transcriptTable(detail.model_transcript);
  body += propertiesTable(detail.properties);
  if (data.files && Object.keys(data.files).length) {
    body += "<h2>Files in the bundle</h2><table><tr><th>File</th><th>SHA-256</th></tr>";
    Object.keys(data.files).sort().forEach(function (name) {
      body += "<tr><td class=\"mono\">" + esc(name) + "</td><td class=\"mono small\">" + esc(data.files[name]) + "</td></tr>";
    });
    body += "</table>";
  }
  body += "<h2>What this report proves and does not prove</h2>" +
    "<p><strong>A pass proves</strong> that this bundle's bytes are intact under its own signed log, that the verifier rebuilt the verdict from the events rather than from a summary, and that the recorded observations support the claim under the verifier's rules.</p>" +
    "<p><strong>A pass does not prove</strong> that the supervisor did not fabricate the run (it is the trust root), that the evidence sources are independent of it, anything about authorship unless a key from outside the bundle was supplied, or that the machine was isolated. <strong>Not proven</strong> does not mean tampered.</p>" +
    "<p>This report was produced by a research prototype, not a certified product. It records what one verifier said about one bundle at one moment.</p>";
  body += "<h2>Raw record from the verification script</h2><pre>" + esc(JSON.stringify(record, null, 2)) + "</pre>";

  return "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">" +
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
    "<title>SENTINEL verification report — " + esc(text.label) + "</title><style>" +
    "body{margin:0;background:#0b1220;color:#e6ebf2;font:16px/1.6 -apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}" +
    ".wrap{max-width:900px;margin:0 auto;padding:40px 24px 72px}" +
    "h1{font-size:1.9rem;letter-spacing:-.015em;margin:0 0 14px;font-weight:650}" +
    "h2{font-size:1.05rem;margin:34px 0 10px;padding-bottom:8px;border-bottom:1px solid #1f2a3d;font-weight:650}" +
    ".lead{margin:0 0 12px}.badge{font:700 .82rem/1 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.09em;padding:11px 15px;border-radius:6px;display:inline-block}" +
    ".badge.proven{color:#07160f;background:#2e9e6b}.badge.not_proven{color:#1e0d08;background:#c0503f}" +
    ".badge.unverified{color:#1d1505;background:#b98a2e}.badge.cannot{color:#e6ebf2;background:#25324a}" +
    "table{width:100%;border-collapse:collapse;margin:12px 0;font-size:.88rem}th,td{text-align:left;border-bottom:1px solid #1f2a3d;padding:9px 12px;vertical-align:top}" +
    "th{color:#8f9db2;font-weight:600;font-size:.78rem;letter-spacing:.04em;text-transform:uppercase}" +
    "code,pre,.mono{font-family:ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,monospace}" +
    ".mono{word-break:break-all;font-size:.82rem;color:#c3cddb}pre{background:#0e1726;border:1px solid #1f2a3d;border-radius:8px;padding:12px;overflow:auto;font-size:.78rem}" +
    "ul.checks{list-style:none;padding:0;margin:12px 0;border:1px solid #1f2a3d;border-radius:10px;overflow:hidden}" +
    "ul.checks li{background:#111a2b;border-bottom:1px solid #1f2a3d;padding:10px 14px;display:grid;grid-template-columns:56px 1fr;gap:12px}" +
    "ul.checks li:last-child{border-bottom:0}" +
    "ul.checks .mark{font-size:.72rem;font-weight:700;letter-spacing:.08em;padding-top:2px}.pass{color:#2e9e6b}.fail{color:#c0503f}" +
    "ul.checks .name{font-family:ui-monospace,monospace;font-size:.84rem}.detail{color:#8f9db2;font-size:.82rem}" +
    "ul.problems{color:#e7bdb4;font-size:.86rem}th{background:none}" +
    ".small{font-size:.88rem}.muted{color:#8f9db2}a{color:#3d7bff}" +
    ".modebox{border:1px solid #1f2a3d;border-left:3px solid #3d7bff;border-radius:8px;padding:12px 15px;background:#0e1726;font-size:.87rem;color:#c3cddb}" +
    ".modebox b{color:#e6ebf2}" +
    "</style></head><body><div class=\"wrap\">" + body +
    "<p class=\"small muted\">Generated by the SENTINEL browser verifier. The bundle was never uploaded.</p>" +
    "</div></body></html>";
}

function downloadReport() {
  if (!lastResult) return;
  var html = buildReport(lastResult, lastResult.label || "the bundle you dropped");
  var blob = new Blob([html], { type: "text/html" });
  var url = URL.createObjectURL(blob);
  var link = document.createElement("a");
  var stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  link.href = url;
  link.download = "sentinel-verification-report-" + stamp + ".html";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
}

/* -------------------------------------------------------------- build info */

/* A deployment that knows its commit writes build.json next to the site; one that does not leaves
 * the footer's documented fallback in place. Neither case changes what the verifier does. */
function showBuildInfo() {
  var slot = el("build");
  if (!slot) return;
  fetch(new URL("../build.json", location.href).href, { cache: "no-store" })
    .then(function (response) { return response.ok ? response.json() : null; })
    .then(function (info) {
      if (!info || !info.commit) return;
      slot.textContent = "Deployed build: commit " + info.commit +
        (info.deployed_at ? ", published " + info.deployed_at : "") +
        "; the verifier runs the files from that commit.";
    })
    .catch(function () { /* the documented fallback stays */ });
}

/* ------------------------------------------------------------------ wiring */

(function () {
  var zone = el("dropzone");

  el("zipInput").addEventListener("change", function (event) {
    runCollected(collectFromInput(event.target, false));
    event.target.value = "";
  });
  el("dirInput").addEventListener("change", function (event) {
    runCollected(collectFromInput(event.target, true));
    event.target.value = "";
  });
  el("sampleProven").addEventListener("click", function () { loadSample("proven"); });
  showBuildInfo();
  el("sampleNotProven").addEventListener("click", function () { loadSample("notProven"); });

  ["dragenter", "dragover"].forEach(function (name) {
    zone.addEventListener(name, function (event) {
      event.preventDefault();
      zone.classList.add("over");
    });
  });
  ["dragleave", "drop"].forEach(function (name) {
    zone.addEventListener(name, function (event) {
      event.preventDefault();
      if (name === "dragleave" && zone.contains(event.relatedTarget)) return;
      zone.classList.remove("over");
    });
  });
  zone.addEventListener("drop", async function (event) {
    try {
      var collected = await collectDropped(event.dataTransfer);
      await runCollected(collected);
    } catch (error) {
      setStatus("error", "That drop could not be read: " + (error && error.message ? error.message : error));
    }
  });
})();
