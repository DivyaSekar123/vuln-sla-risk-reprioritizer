"""Generate 1280x640 OpenGraph social preview card at assets/social-preview.png."""
from __future__ import annotations

import json
from pathlib import Path
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent


def _font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    path = (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
        if bold
        else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
    )
    if Path(path).exists():
        return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def main() -> int:
    metrics = json.loads((ROOT / "docs/metrics.json").read_text(encoding="utf-8"))
    img = Image.new("RGB", (1280, 640), color=(11, 17, 32))
    draw = ImageDraw.Draw(img)

    draw.rectangle([(0, 0), (1280, 12)], fill=(56, 189, 248))
    draw.rounded_rectangle(
        [(44, 48), (1236, 592)], radius=24,
        fill=(17, 28, 51), outline=(51, 65, 85), width=2,
    )

    draw.text(
        (88, 92), "DivyaSekar123 / vuln-sla-risk-reprioritizer",
        fill=(56, 189, 248), font=_font(26, True),
    )
    draw.text((88, 144), "Vuln SLA Risk Reprioritizer", fill=(248, 250, 252), font=_font(54, True))
    draw.text(
        (88, 224),
        "CVSS scores rank static severity, not active Tier-1 exposure.",
        fill=(203, 213, 225),
        font=_font(28, False),
    )
    draw.text(
        (88, 266),
        "Exposure-weighted vulnerability SLA reprioritization under fixed patch capacity.",
        fill=(148, 163, 184),
        font=_font(24, False),
    )

    boxes = [
        (
            "CVSS-ONLY KEV LOSS",
            f"{metrics['cvss_kevs_missed']}/{metrics['total_kevs']} MISSED "
            f"({metrics['cvss_kev_capture_pct']}%)",
            (244, 63, 94),
        ),
        (
            "EXPOSURE KEV CAPTURE",
            f"{metrics['exposure_kevs_captured']}/{metrics['total_kevs']} "
            f"({metrics['exposure_kev_capture_pct']}%)",
            (52, 211, 153),
        ),
        (
            "VERIFIED SUITE",
            f"{metrics['tests_run']} tests | {metrics['line_coverage_pct']}%",
            (56, 189, 248),
        ),
    ]
    for i, (label, val, color) in enumerate(boxes):
        x0 = 88 + i * 375
        draw.rounded_rectangle(
            [(x0, 354), (x0 + 345, 512)], radius=16,
            fill=(15, 23, 42), outline=color, width=2,
        )
        draw.text((x0 + 24, 382), label, fill=(148, 163, 184), font=_font(18, True))
        draw.text((x0 + 24, 430), val, fill=color, font=_font(26, True))

    draw.text(
        (88, 544),
        "Offline Python 3.11+ stdlib | SQLite analytical views | Anchored CI receipts",
        fill=(148, 163, 184),
        font=_font(20, False),
    )

    out = ROOT / "assets" / "social-preview.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    img.save(out, format="PNG")
    print("Generated 1280x640 assets/social-preview.png.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
