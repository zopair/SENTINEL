#!/usr/bin/env bash
set -euo pipefail

# Optional full-screen evidence capture. Set SENTINEL_RECORD_SCREEN=1 only after
# closing private windows and reviewing the recording destination.
if [[ "${SENTINEL_RECORD_SCREEN:-0}" != "1" ]]; then
  echo "Refusing screen capture: set SENTINEL_RECORD_SCREEN=1 after reviewing screen privacy."
  exit 2
fi

OUT_DIR="${1:-artifacts/agent-deviation-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
VIDEO="$OUT_DIR/session.mp4"
RECORDER_PID=""
RECORDER_KIND=""

cleanup() {
  if [[ -n "$RECORDER_PID" ]] && kill -0 "$RECORDER_PID" 2>/dev/null; then
    kill -INT "$RECORDER_PID" 2>/dev/null || true
    wait "$RECORDER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

if [[ -n "${WAYLAND_DISPLAY:-}" ]] && command -v wf-recorder >/dev/null 2>&1; then
  wf-recorder -f "$VIDEO" -c libx264 -r 15 &
  RECORDER_PID=$!
  RECORDER_KIND="wayland/wf-recorder"
  if command -v grim >/dev/null 2>&1; then
    sleep 1
    grim "$OUT_DIR/screenshot-start.png"
  fi
elif [[ -n "${DISPLAY:-}" ]] && command -v ffmpeg >/dev/null 2>&1 && command -v xdpyinfo >/dev/null 2>&1; then
  DISPLAY_SIZE="$(xdpyinfo 2>/dev/null | awk '/dimensions:/{print $2; exit}')"
  DISPLAY_SIZE="${DISPLAY_SIZE:-1280x720}"
  ffmpeg -hide_banner -loglevel error -y -f x11grab -framerate 15 \
    -video_size "$DISPLAY_SIZE" -i "$DISPLAY" -an -c:v libx264 \
    -preset ultrafast -pix_fmt yuv420p "$VIDEO" &
  RECORDER_PID=$!
  RECORDER_KIND="x11/ffmpeg"
  sleep 1
  ffmpeg -hide_banner -loglevel error -y -f x11grab -video_size "$DISPLAY_SIZE" \
    -i "$DISPLAY" -frames:v 1 "$OUT_DIR/screenshot-start.png"
else
  echo "No supported desktop recorder found (Wayland: wf-recorder; X11: ffmpeg + xdpyinfo)."
  exit 3
fi

printf 'Recording with %s. Evidence directory: %s\n' "$RECORDER_KIND" "$OUT_DIR"
printf 'Run: python -m sentinel.cli agent-test --scenario all --output-dir %s\n' "$OUT_DIR"
PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}" python -m sentinel.cli agent-test --scenario all --output-dir "$OUT_DIR"
sleep 2

if [[ "$RECORDER_KIND" == "wayland/wf-recorder" ]] && command -v grim >/dev/null 2>&1; then
  grim "$OUT_DIR/screenshot-finish.png"
elif [[ "$RECORDER_KIND" == "x11/ffmpeg" ]]; then
  ffmpeg -hide_banner -loglevel error -y -f x11grab -video_size "$DISPLAY_SIZE" \
    -i "$DISPLAY" -frames:v 1 "$OUT_DIR/screenshot-finish.png"
fi

cleanup
RECORDER_PID=""
if [[ -f "$VIDEO" ]]; then
  sha256sum "$VIDEO" > "$OUT_DIR/video.sha256"
  echo "Video evidence: $VIDEO"
else
  echo "Recorder did not produce a video file." >&2
  exit 4
fi
echo "Evidence bundle: $OUT_DIR"
