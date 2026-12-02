"""Render the actual MCP demo transcript to a 1200x640, eight-second GIF."""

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
    "dim": "#9eafc5",
    "blue": "#83b5fc",
    "yellow": "#ffd17d",
    "red": "#ff9b9b",
    "green": "#84e6b8",
}
STYLES = {
    "MCP": ("MCP", "blue"),
    "AGENT": ("AGENT", "dim"),
    "WARDEN !": ("QUARANTINE", "yellow"),
    "WARDEN X": ("DENY", "red"),
    "AUDIT  #": ("AUDIT", "blue"),
    "SQL    =": ("READBACK", "dim"),
    "AUDIT  +": ("VERIFIED", "green"),
}
DURATIONS_MS = [400, 550, 700, 1000, 950, 1300, 650, 550, 1900]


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


TITLE = font(45, True)
SMALL = font(16, True)
CODE = font(22)
CODE_BOLD = font(22, True)
SUBTITLE = font(23)


def frame(lines):
    image = Image.new("RGB", SIZE, COLORS["canvas"])
    draw = ImageDraw.Draw(image)
    draw.text((49, 31), "warden-mcp", font=TITLE, fill=COLORS["text"])
    draw.text(
        (52, 91),
        "Zero-Trust Policy Firewall & Audit Proxy",
        font=SUBTITLE,
        fill=COLORS["dim"],
    )
    draw.text((1150, 55), "MCP  /  STDIO", anchor="ra", font=SMALL, fill=COLORS["blue"])
    draw.rounded_rectangle((47, 145, 1153, 591), 18, COLORS["panel"], COLORS["line"], 2)
    draw.line((48, 200, 1152, 200), fill=COLORS["line"], width=2)
    for x, tone in [(75, "red"), (96, "yellow"), (117, "green")]:
        draw.ellipse((x, 168, x + 9, 177), fill=COLORS[tone])
    draw.text((600, 173), "warden-mcp demo", anchor="mm", font=SMALL, fill=COLORS["dim"])
    draw.text((72, 225), lines[0], font=CODE_BOLD, fill=COLORS["green"])
    for position, line in enumerate(lines[1:]):
        prefix, message = line[:12].strip(), line[12:]
        label, color = STYLES[prefix if not prefix.startswith("AGENT") else "AGENT"]
        y = 270 + position * 37
        if label in {"QUARANTINE", "DENY", "VERIFIED"}:
            draw.rounded_rectangle((62, y - 4, 1137, y + 29), 6, "#192436")
            draw.rectangle((62, y + 1, 65, y + 24), fill=COLORS[color])
        draw.text((75, y + 3), label, font=SMALL, fill=COLORS[color])
        draw.text((228, y), message, font=CODE, fill=COLORS["text"])
    return image


def main():
    transcript = []
    anyio.run(run, transcript.append)
    if len(transcript) != len(DURATIONS_MS) or sum(DURATIONS_MS) != 8_000:
        raise RuntimeError("update cover timing to match the live transcript")
    frames = [frame(transcript[:length]) for length in range(1, len(transcript) + 1)]
    destination = ROOT / "docs" / "demo.gif"
    destination.parent.mkdir(exist_ok=True)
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
