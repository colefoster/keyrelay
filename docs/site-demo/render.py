"""Turn the captured terminal output and approval-page screenshots into site/keyrelay-demo.gif (924x624).

Usage: python3 render.py RUN_TXT SHOTS_DIR DEST.gif   (Pillow and ffmpeg; called by docs/make-site-demo.sh)
"""
import glob
import os
import re
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

run_file, shots_dir, dest = sys.argv[1:4]
W, H, BAR, PAD, LH, FPS = 924, 624, 40, 24, 28, 10
FONT = os.environ.get("DEMO_FONT", "/System/Library/Fonts/Menlo.ttc")
mono = ImageFont.truetype(FONT, 17)
ui = ImageFont.truetype(FONT, 13)
BG, BAR_BG, BORDER = "#0f161c", "#17212b", "#253341"
FG, DIM, CYAN, GREEN = "#e5e7eb", "#8b98a8", "#67e8f9", "#86efac"
PROMPT = "~/project $ "
COMMAND = "keyrelay run --env DEMO_TOKEN -- ./deploy.sh"

run = open(run_file).read().splitlines()
if run[-1:] != ["exit 0"]:
    sys.exit("keyrelay run did not exit 0: " + repr(run[-3:]))
link = re.search(r"http://\S+", run[0]).group(0)
waiting, output = run[:2], [line for line in run[2:-1] if line.strip()]
frames = []


def window(title=None, url=None):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, W, BAR), fill=BAR_BG)
    d.line((0, BAR, W, BAR), fill=BORDER)
    for i, color in enumerate(("#ff5f57", "#febc2e", "#28c840")):
        d.ellipse((16 + i * 20, 14, 28 + i * 20, 26), fill=color)
    if title:
        d.text((W // 2, BAR // 2), title, font=ui, fill=DIM, anchor="mm")
    if url:
        d.rounded_rectangle((84, 8, W - 16, BAR - 8), radius=6, fill=BG)
        d.text((96, BAR // 2), "local only", font=ui, fill=GREEN, anchor="lm")
        d.text((96 + ui.getlength("local only  "), BAR // 2), url.replace("http://", ""), font=ui, fill=FG, anchor="lm")
    return img, d


def terminal(lines, cursor=False):
    img, d = window(title="Terminal: coding agent session")
    y = BAR + 18
    x = PAD
    for line in lines:
        x = PAD
        if line.startswith(PROMPT):
            d.text((x, y), PROMPT, font=mono, fill=CYAN)
            x += mono.getlength(PROMPT)
            line = line[len(PROMPT):]
        color = DIM if line.startswith("#") else FG
        for part in re.split(r"(\[REDACTED\])", line):
            d.text((x, y), part, font=mono, fill=GREEN if part == "[REDACTED]" else color)
            x += mono.getlength(part)
        y += LH
    if cursor:
        d.rectangle((x + 2, y - LH + 1, x + 10, y - 6), fill=CYAN)
    return img


def browser(shot):
    img, _ = window(url=link)
    img.paste(Image.open(shot).convert("RGB").crop((0, 0, W, H - BAR - 1)), (0, BAR + 1))
    return img


def hold(img, seconds):
    frames.extend([img] * max(1, round(seconds * FPS)))


lines = ["# The deploy needs DEMO_TOKEN. The agent asks Keyrelay for it instead of the chat.", ""]
hold(terminal(lines + [PROMPT], cursor=True), 1.2)
for i in range(2, len(COMMAND) + 1, 2):
    frames.append(terminal(lines + [PROMPT + COMMAND[:i]], cursor=True))
lines += [PROMPT + COMMAND]
hold(terminal(lines, cursor=True), 0.6)
lines += waiting
hold(terminal(lines, cursor=True), 2.5)
hold(terminal(lines + ["", "# You open the link, check the program and folder, and send the token once."]), 2.2)

for shot in sorted(glob.glob(os.path.join(shots_dir, "*.png"))):
    label = os.path.basename(shot).split("-", 1)[1][:-4]
    hold(browser(shot), {"open": 4.5, "type": 0.15, "typed": 1.6, "sent": 2.6}[label])

lines += output + [""]
hold(terminal(lines + [PROMPT], cursor=True), 0.6)
hold(terminal(lines + ["# The script printed the token by mistake; the agent only sees [REDACTED]."]), 6)

with tempfile.TemporaryDirectory() as tmp:
    for i, frame in enumerate(frames):
        frame.save(os.path.join(tmp, "f%04d.png" % i))
    pattern, palette = os.path.join(tmp, "f%04d.png"), os.path.join(tmp, "palette.png")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", pattern,
                    "-vf", "palettegen=max_colors=128:stats_mode=diff", palette], check=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", pattern, "-i", palette,
                    "-lavfi", "paletteuse=dither=none:diff_mode=rectangle", "-loop", "0", dest], check=True)
print(len(frames), "frames,", "%.1f s" % (len(frames) / FPS))
