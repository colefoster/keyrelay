#!/bin/sh
# Re-records site/keyrelay-demo.gif from a real run: keyrelay.py from this checkout runs `keyrelay run` in a
# throwaway Linux container (account "dev", ~/project), headless Chromium opens the real approval page, types a fake
# value and sends it, and docs/site-demo/render.py turns the terminal output and screenshots into the GIF.
# Needs Docker with host networking that reaches the container's 127.0.0.1 (OrbStack, or Docker on Linux),
# Node 22+, ffmpeg, Python 3 with Pillow, and Chromium or Chrome (set CHROME to pick one).
# The renderer's default font is macOS Menlo; elsewhere set DEMO_FONT to a monospace .ttf/.ttc.
# KEEP=<dir> copies the raw captures there for inspection.
# Usage: docs/make-site-demo.sh [OUTPUT.gif]   (default: site/keyrelay-demo.gif)
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
dest=${1:-$root/site/keyrelay-demo.gif}
work=$(mktemp -d)
name=keyrelay-site-demo-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT INT TERM

if [ -z "${CHROME:-}" ]; then
  for candidate in "$HOME"/Library/Caches/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell \
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" /usr/bin/chromium /usr/bin/google-chrome; do
    [ -x "$candidate" ] && CHROME=$candidate && break
  done
fi
[ -n "${CHROME:-}" ] || { echo "Set CHROME to a Chromium or Chrome binary" >&2; exit 1; }

mkdir -p "$work/out" "$work/shots"
docker run -d --rm --name "$name" --net host \
  -v "$root/keyrelay.py:/opt/keyrelay/keyrelay.py:ro" -v "$root/docs/site-demo:/demo:ro" -v "$work/out:/out" \
  python:3.12-slim sh /demo/container.sh >/dev/null

link=
for _ in $(seq 1 100); do
  link=$(grep -o 'http://127\.0\.0\.1:[0-9]*/r/[A-Za-z0-9_-]*' "$work/out/run.txt" 2>/dev/null || true)
  [ -n "$link" ] && break
  sleep 0.2
done
[ -n "$link" ] || { echo "keyrelay printed no link" >&2; cat "$work/out/run.txt" >&2 || true; exit 1; }

node "$root/docs/site-demo/capture.cjs" "$CHROME" "$link" "$work/shots"
for _ in $(seq 1 50); do
  grep -q '^exit ' "$work/out/run.txt" && break
  sleep 0.2
done
[ -n "${KEEP:-}" ] && cp -R "$work/." "$KEEP/"
python3 "$root/docs/site-demo/render.py" "$work/out/run.txt" "$work/shots" "$dest"
ls -l "$dest"
