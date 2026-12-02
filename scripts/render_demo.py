"""Render a cover and the live MCP demo transcript to an eight-second GIF."""

import os
from pathlib import Path

import anyio
from PIL import Image, ImageDraw, ImageFont

from warden_mcp.demo import run

SIZE = (1200, 640)
ROOT = Path(__file__).resolve().parents[1]
COLORS = {
    "canvas": "#0a1019",
    "panel": "#111a28",
    "line": "#263449",
    "text": "#e0e9f4",
    "dim": "#a8b8ce",
    "blue": "#83b5fc",
    "yellow": "#ffd17d",
    "red": "#ff9b9b",
    "green": "#84e6b8",
}
STYLES = {
    "MCP": ("MCP", "blue"),
    "AGENT": ("AGENT", "dim"),
    "WARDEN !": ("QUARANTINED", "yellow"),
    "WARDEN X": ("DENIED", "red"),
    "AUDIT  #": ("AUDIT", "blue"),
    "SQL    =": ("READBACK", "dim"),
    "AUDIT  +": ("CHAIN VERIFIED", "green"),
}
TRANSCRIPT_STAGES = (3, 4, 5, 6, 8, 9)
DURATIONS_MS = [850, 550, 800, 550, 1000, 750, 3500]


def font(size, bold=False):
    name = "DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"
    windows = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts"
    candidates = [
        name,
        str(windows / ("consolab.ttf" if bold else "consola.ttf")),
        "/System/Library/Fonts/Menlo.ttc",
    ]
    for candidate in candidates:
        try:
            return ImageFont.truetype(candidate, size)
        except OSError:
            continue
    return ImageFont.load_default(size=size)


TITLE = font(51, True)
SMALL = font(18, True)
CODE = font(22)
CODE_BOLD = font(22, True)
SUBTITLE = font(24)
CARD_TITLE = font(29, True)


def canvas():
    image = Image.new("RGB", SIZE, COLORS["canvas"])
    draw = ImageDraw.Draw(image)
    draw.text((49, 27), "warden-mcp", font=TITLE, fill=COLORS["text"])
    draw.text(
        (52, 91),
        "Zero-Trust Policy Firewall & Audit Proxy",
        font=SUBTITLE,
        fill=COLORS["dim"],
    )
    draw.text((1150, 55), "MCP  /  STDIO", anchor="ra", font=SMALL, fill=COLORS["blue"])
    return image, draw


def cover():
    image, draw = canvas()
    cards = [
        (48, 326, "MCP client", "Tool requests", "dim"),
        (389, 811, "Warden gateway", "YAML policy  /  approvals", "blue"),
        (874, 1152, "Backends", "SQL, files, APIs", "dim"),
    ]
    for left, right, title, detail, color in cards:
        mid = (left + right) // 2
        draw.rounded_rectangle((left, 184, right, 338), 16, COLORS["panel"], COLORS[color], 2)
        draw.text((mid, 237), title, anchor="mm", font=CARD_TITLE, fill=COLORS["text"])
        draw.text((mid, 284), detail, anchor="mm", font=CODE, fill=COLORS[color])
    for left, right in [(337, 378), (822, 863)]:
        draw.line((left, 261, right, 261), fill=COLORS["blue"], width=2)
        draw.line((right - 8, 253, right, 261, right - 8, 269), fill=COLORS["blue"], width=2)

    draw.line((600, 338, 600, 375), fill=COLORS["blue"], width=2)
    draw.rounded_rectangle((389, 375, 811, 433), 12, COLORS["panel"], COLORS["line"], 2)
    draw.text((600, 403), "SHA-256 audit ledger", anchor="mm", font=CODE_BOLD, fill=COLORS["blue"])

    draw.line((48, 488, 1152, 488), fill=COLORS["line"], width=2)
    for x, label, detail, color in [
        (50, "FILE READ", "Quarantine suspect content", "yellow"),
        (430, "SQL WRITE", "Deny a disallowed update", "red"),
        (810, "AUDIT", "Verify the event chain", "green"),
    ]:
        draw.text((x, 526), label, font=SMALL, fill=COLORS[color])
        draw.text((x, 560), detail, font=CODE, fill=COLORS["text"])
    return image


def frame(lines):
    image, draw = canvas()
    draw.rounded_rectangle((47, 145, 1153, 602), 18, COLORS["panel"], COLORS["line"], 2)
    draw.line((48, 200, 1152, 200), fill=COLORS["line"], width=2)
    for x, tone in [(75, "red"), (96, "yellow"), (117, "green")]:
        draw.ellipse((x, 168, x + 9, 177), fill=COLORS[tone])
    draw.text((600, 173), "warden-mcp demo", anchor="mm", font=SMALL, fill=COLORS["dim"])
    draw.text((72, 225), lines[0], font=CODE_BOLD, fill=COLORS["green"])
    for position, line in enumerate(lines[1:]):
        prefix, message = line[:12].strip(), line[12:]
        label, color = STYLES["AGENT" if prefix.startswith("AGENT") else prefix]
        y = 270 + position * 38
        if label in {"QUARANTINED", "DENIED", "CHAIN VERIFIED"}:
            message = message.removeprefix(label).removeprefix("chain verified: ").lstrip()
            draw.rounded_rectangle((62, y - 4, 1137, y + 30), 6, "#192436")
            draw.rectangle((62, y + 1, 65, y + 24), fill=COLORS[color])
        draw.text((75, y + 2), label, font=SMALL, fill=COLORS[color])
        draw.text((258, y), message, font=CODE, fill=COLORS["text"])
    return image


def main():
    transcript = []
    anyio.run(run, transcript.append)
    if (
        len(transcript) != TRANSCRIPT_STAGES[-1]
        or len(DURATIONS_MS) != len(TRANSCRIPT_STAGES) + 1
        or sum(DURATIONS_MS) != 8_000
    ):
        raise RuntimeError("update cover timing to match the live transcript")
    frames = [cover(), *(frame(transcript[:length]) for length in TRANSCRIPT_STAGES)]
    destination = ROOT / "docs" / "demo.gif"
    frames[0].save(
        destination,
        save_all=True,
        append_images=frames[1:],
        duration=DURATIONS_MS,
        loop=0,
    )
    print(destination)


if __name__ == "__main__":
    main()
