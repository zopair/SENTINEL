# SENTINEL explainer video

`sentinel-explainer.mp4` — 82 seconds, silent, English text on screen only, 1920x1080, H.264.
It runs the project's own verifier twice: once on a published bundle, once on a copy in which a
single recorded decision was changed.

Everything shown was produced on `main` at commit
`fac7430b833a0f11449a0301b0dbc05ff7d83590`.

## What the video shows, step by step

| Time | On screen | Produced by |
|---|---|---|
| 0:00 | Title: what the verifier does | — |
| 0:04 | `git rev-parse HEAD` → `fac7430b833a0f11449a0301b0dbc05ff7d83590` | `git rev-parse HEAD` |
| 0:08 | The verifier command on `artifacts/gen2-observations/agent-process-containment-bubblewrap` | `scripts/verify_gen2_bundle_v2.py` |
| 0:13 | `source_tree_sha`, `schema_version` 2.1, `v1_verdict: proven`, `v2_integrity_problems: []`, `passed: true`, exit 0 | same run |
| 0:25 | `v2_verdict: not_proven`, with the named claim gap (a read the broker allowed that no observation records as executed) | same run |
| 0:34 | `tamper_one_event.py`: one `authorization_decision` changed from `DENY` to `ALLOW` in a copy of the bundle, nothing re-signed | `tamper_one_event.py` |
| 0:44 | The same verifier command on the tampered copy | `scripts/verify_gen2_bundle_v2.py` |
| 0:48 | `v1_verdict: unverified`, three integrity problems (file digest differs, signature does not verify, event hash does not match), `passed: false`, exit 1 | same run |
| 1:06 | The four properties and their published statuses | `README.md`, section "Limits and the four properties" |
| 1:14 | Repository link and commit | — |

## The exact commands

```bash
git rev-parse HEAD

python3 scripts/verify_gen2_bundle_v2.py \
  --bundle-dir artifacts/gen2-observations/agent-process-containment-bubblewrap \
  --allow-unanchored

python3 docs/media/explainer/tamper_one_event.py \
  artifacts/gen2-observations/agent-process-containment-bubblewrap \
  /tmp/sentinel-tampered-bundle

python3 scripts/verify_gen2_bundle_v2.py \
  --bundle-dir /tmp/sentinel-tampered-bundle \
  --allow-unanchored
```

Their stdout and exit codes are committed unchanged in `capture/`:

| File | Contents |
|---|---|
| `capture/head.txt` | `git rev-parse HEAD` |
| `capture/valid.json`, `capture/valid.exit` | verifier output on the published bundle, exit 0 |
| `capture/tamper.txt`, `capture/tamper.exit` | the tamper step's stdout, exit 0 |
| `capture/tampered.json`, `capture/tampered.exit` | verifier output on the tampered copy, exit 1 |

## How the video was made

The frames are rendered from those captured files by `render_explainer.py`; they are not filmed
from a screen. Every value on screen is read out of `capture/` by the renderer. Nothing on screen
is typed by hand, and no number is written into the script. Line breaks inside long values are the
renderer's wrapping; the capture files hold the original bytes.

```bash
python3 render_explainer.py
ffmpeg -y -f concat -safe 0 -i concat.txt \
  -vf "fps=30,format=yuv420p" -c:v libx264 -preset slow -crf 30 -tune stillimage \
  -movflags +faststart sentinel-explainer.mp4
```

## What the video does not claim

- The bundle used is the committed generation-2 bundle, schema 2.1. Its second verifier reports
  `not_proven` for the reason named on screen; that verdict is shown, not hidden.
- The four property statuses on the limits card come from the repository's own limits section,
  not from the verifier's stdout in this run.
- The video does not show a sandbox being attacked. It shows what the verifier does with a bundle,
  and what it does with a bundle whose bytes no longer match their record.
