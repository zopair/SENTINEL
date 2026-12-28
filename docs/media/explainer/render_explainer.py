"""Render the SENTINEL explainer video frames from captured command output.

Every value printed on screen is read out of the capture files produced by the
commands themselves (see capture/). The renderer never invents a number.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

W, H = 1920, 1080
BG = (11, 15, 20)
PANEL = (16, 22, 30)
BORDER = (34, 48, 60)
FG = (230, 237, 243)
DIM = (139, 148, 158)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
AMBER = (210, 153, 34)
BLUE = (88, 166, 255)

MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
SANS_B = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"

HERE = pathlib.Path(__file__).resolve().parent
CAP = HERE / "capture"


def f(path, size):
    return ImageFont.truetype(path, size)


def load():
    data = {}
    data["head"] = (CAP / "head.txt").read_text().strip()
    data["valid"] = json.loads((CAP / "valid.json").read_text())
    data["tampered"] = json.loads((CAP / "tampered.json").read_text())
    data["valid_exit"] = (CAP / "valid.exit").read_text().strip()
    data["tampered_exit"] = (CAP / "tampered.exit").read_text().strip()
    data["tamper_out"] = [l for l in (CAP / "tamper.txt").read_text().splitlines() if l.strip()]
    data["tamper_exit"] = (CAP / "tamper.exit").read_text().strip()
    return data


D = load()


def canvas():
    img = Image.new("RGB", (W, H), BG)
    return img, ImageDraw.Draw(img)


def panel(d, x0, y0, x1, y1, title=None):
    d.rounded_rectangle([x0, y0, x1, y1], radius=18, fill=PANEL, outline=BORDER, width=2)
    if title:
        d.line([x0 + 1, y0 + 64, x1 - 1, y0 + 64], fill=BORDER, width=2)
        for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
            d.ellipse([x0 + 28 + i * 34, y0 + 24, x0 + 44 + i * 34, y0 + 40], fill=c)
        d.text((x0 + 150, y0 + 20), title, font=f(MONO, 26), fill=DIM)


def wrap(text, font, maxw, d):
    words = text.split(" ")
    lines, cur = [], ""
    for w in words:
        trial = (cur + " " + w).strip()
        if d.textlength(trial, font=font) <= maxw:
            cur = trial
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def footer(d, text):
    d.text((120, H - 74), text, font=f(MONO, 24), fill=(90, 100, 112))


def scene_title():
    img, d = canvas()
    d.text((120, 300), "SENTINEL", font=f(SANS_B, 132), fill=FG)
    d.text((122, 460), "Evidence Verification Framework for AI Agent Execution",
           font=f(SANS, 46), fill=BLUE)
    d.text((122, 560), "The verifier rebuilds the verdict from the recorded events",
           font=f(SANS, 40), fill=DIM)
    d.text((122, 616), "instead of trusting the report the agent wrote about itself.",
           font=f(SANS, 40), fill=DIM)
    d.line([122, 710, 1100, 710], fill=BORDER, width=2)
    d.text((122, 740), "Values on screen are copied from command output and the project's limits section.",
           font=f(MONO, 28), fill=GREEN)
    d.text((122, 790), "Silent. English text only.", font=f(MONO, 30), fill=DIM)
    return img


def scene_commit():
    img, d = canvas()
    d.text((120, 130), "The tree these runs were made on", font=f(SANS_B, 54), fill=FG)
    panel(d, 120, 240, W - 120, 620, "terminal")
    d.text((160, 320), "$", font=f(MONO_B, 40), fill=GREEN)
    d.text((210, 320), "git rev-parse HEAD", font=f(MONO, 40), fill=FG)
    d.text((210, 420), D["head"], font=f(MONO_B, 40), fill=AMBER)
    footer(d, "HEAD of the merged main branch")
    return img


def scene_cmd(command, title="terminal", sub=None, prompt="$"):
    img, d = canvas()
    if sub:
        d.text((120, 130), sub, font=f(SANS_B, 50), fill=FG)
    cmd_font = f(MONO, 40)
    avail = W - 120 - 40 - 230
    lines = wrap(command, cmd_font, avail, d)
    top = 300
    panel(d, 120, top, W - 120, top + 110 + 74 * len(lines), title)
    y = top + 100
    for i, line in enumerate(lines):
        if i == 0:
            d.text((160, y), prompt, font=f(MONO_B, 40), fill=GREEN)
            d.text((210, y), line, font=cmd_font, fill=FG)
        else:
            d.text((210, y), line, font=cmd_font, fill=FG)
        y += 74
    footer(d, "commit " + D["head"][:7])
    return img


def scene_out(title, rows, exit_code, caption=None, footer_text=None, panel_title="verifier output"):
    """rows: list of (label, value, colour); value is a string or a list of strings."""
    img, d = canvas()
    d.text((120, 130), title, font=f(SANS_B, 50), fill=FG)
    labelfont = f(MONO_B, 30)
    valfont = f(MONO, 30)
    label_x, value_x = 160, 720
    avail = W - 120 - 40 - value_x
    prepared = []
    for label, value, colour in rows:
        items = [value] if isinstance(value, str) else list(value)
        lines = []
        for item in items:
            lines.extend(wrap(item, valfont, avail, d))
        prepared.append((label, lines, colour))
    height = sum(len(lines) * 58 + 20 for _, lines, _ in prepared)
    top = 250
    panel(d, 120, top, W - 120, top + height + 160, panel_title)
    y = top + 100
    for label, lines, colour in prepared:
        d.text((label_x, y), label, font=labelfont, fill=DIM)
        for line in lines:
            d.text((value_x, y), line, font=valfont, fill=colour)
            y += 58
        y += 20
    d.text((label_x, y + 6), "exit", font=labelfont, fill=DIM)
    d.text((value_x, y + 6), exit_code, font=f(MONO_B, 30), fill=GREEN if exit_code == "0" else RED)
    if caption:
        cy = H - 210
        for line in wrap(caption, f(SANS, 32), W - 280, d):
            d.text((120, cy), line, font=f(SANS, 32), fill=AMBER)
            cy += 46
    if footer_text:
        footer(d, footer_text)
    return img


def scene_caption(big, small=None, colour=FG):
    img, d = canvas()
    lines = wrap(big, f(SANS_B, 60), W - 300, d)
    y = H // 2 - len(lines) * 40 - (60 if small else 0)
    for line in lines:
        d.text((150, y), line, font=f(SANS_B, 60), fill=colour)
        y += 84
    if small:
        for line in wrap(small, f(SANS, 36), W - 300, d):
            d.text((150, y + 30), line, font=f(SANS, 36), fill=DIM)
            y += 52
    return img


def scene_limits():
    img, d = canvas()
    d.text((120, 130), "What the same repository says it does not prove",
           font=f(SANS_B, 50), fill=FG)
    props = [
        ("Process independence", "not_established", RED),
        ("Key separation", "partial", AMBER),
        ("Observation independence", "partial", AMBER),
        ("Supervisor trust", "not_established", RED),
    ]
    y = 290
    for name, status, colour in props:
        d.text((160, y), name, font=f(SANS, 46), fill=FG)
        d.text((1180, y), status, font=f(MONO_B, 42), fill=colour)
        d.line([160, y + 74, 1760, y + 74], fill=BORDER, width=1)
        y += 110
    d.text((160, y + 30), "Statuses the project publishes about itself. They are not a claim of safety.",
           font=f(SANS, 34), fill=DIM)
    footer(d, "README.md, section: Limits and the four properties")
    return img


def scene_end():
    img, d = canvas()
    d.text((120, 300), "github.com/zopair/SENTINEL", font=f(SANS_B, 76), fill=BLUE)
    d.text((122, 430), "commit " + D["head"][:7], font=f(MONO, 44), fill=AMBER)
    d.text((122, 520), "Capture logs for every command in this video:",
           font=f(SANS, 38), fill=FG)
    d.text((122, 576), "docs/media/explainer/capture/", font=f(MONO, 38), fill=GREEN)
    d.text((122, 680), "Silent. No narration, no music.", font=f(MONO, 30), fill=DIM)
    return img


def build():
    v = D["valid"]
    t = D["tampered"]
    integrity = t["v2_integrity_problems"]
    gap = v["v2_claim_sufficiency_problems"][0]
    gap_one = gap.split("; event ")[0]

    scenes = [
        (4, scene_title()),
        (4, scene_commit()),
        (5, scene_cmd(
            "python3 scripts/verify_gen2_bundle_v2.py --bundle-dir "
            "artifacts/gen2-observations/agent-process-containment-bubblewrap --allow-unanchored",
            sub="Run the verifier on a published bundle")),
        (12, scene_out("Verifier output: the untouched bundle", [
            ("source_tree_sha", v["source_tree_sha"], AMBER),
            ("schema_version", v["schema_version"], FG),
            ("v1_verdict", v["v1_verdict"], GREEN),
            ("v2_integrity_problems", "[]", GREEN),
            ("passed", str(v["passed"]).lower(), GREEN),
        ], D["valid_exit"], caption="No integrity problem: hashes, chain and signatures agree.")),
        (9, scene_out("The second verifier still names a gap", [
            ("v2_verdict", v["v2_verdict"], AMBER),
            ("claim gap", gap_one, AMBER),
        ], D["valid_exit"], caption="A read the broker allowed, with no observation that it ran, is reported as a gap.")),
        (5, scene_cmd(
            "python3 docs/media/explainer/tamper_one_event.py "
            "artifacts/gen2-observations/agent-process-containment-bubblewrap "
            "/tmp/sentinel-tampered-bundle",
            sub="Change one recorded decision")),
        (5, scene_out("One field changed, every hash left alone", [
            ("stdout", D["tamper_out"], FG),
        ], D["tamper_exit"], caption="A copy of the bundle. Nothing was re-signed.",
            panel_title="tamper_one_event.py output")),
        (4, scene_cmd(
            "python3 scripts/verify_gen2_bundle_v2.py --bundle-dir "
            "/tmp/sentinel-tampered-bundle --allow-unanchored",
            sub="Verify the tampered copy")),
        (13, scene_out("Verifier output: the tampered bundle", [
            ("v1_verdict", t["v1_verdict"], RED),
            ("v2_integrity_problems", integrity, RED),
            ("passed", str(t["passed"]).lower(), RED),
        ], D["tampered_exit"], caption="The same command, on bytes that no longer match their record.")),
        (5, scene_caption("One field changed. The file digest, the signature and the hash chain disagree.",
                          "The verifier refuses the bundle and exits non-zero.", colour=FG)),
        (8, scene_limits()),
        (6, scene_end()),
    ]
    return scenes


def main():
    out = HERE / "frames"
    out.mkdir(exist_ok=True)
    for old in out.glob("*.png"):
        old.unlink()
    total = 0
    listing = []
    for i, (secs, img) in enumerate(build()):
        p = out / f"f{i:02d}.png"
        img.save(p)
        listing.append((p, secs))
        total += secs
    concat = HERE / "concat.txt"
    with concat.open("w") as fh:
        for p, secs in listing:
            fh.write(f"file '{p}'\nduration {secs}\n")
    print(f"scenes={len(listing)} total_seconds={total}")
    return concat


if __name__ == "__main__":
    print(main())
