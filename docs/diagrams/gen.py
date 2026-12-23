# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Draws zapp and its neighbours, light and dark,
in the Famedly look of the diagram-design skill
(https://github.com/cathrynlavery/diagram-design).

`python3 docs/diagrams/gen.py [dir]` writes system-overview.html and
system-overview-dark.html. Export each at 2x with the skill's
`scripts/export_png.py <html> docs/images/<name>.png 2`, which needs Playwright
with Chromium.
"""
import sys
import tempfile
from pathlib import Path

# Writes the HTML pages into the given directory, or into a new temporary one.
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp())

SKINS = {
    "": dict(paper="#f2f4f9", ink="#18202b", muted="#525a68",
             soft="#636c7d", accent="#4f46e5", tint="rgba(79,70,229,0.08)", backend="#ffffff"),
    "-dark": dict(paper="#0b0e13", ink="#eaedf4", muted="#b4bcc8",
                  soft="#9ca3af", accent="#818cf8", tint="rgba(129,140,248,0.12)", backend="#18202b"),
}

SANS = "'IBM Plex Sans', system-ui, sans-serif"
MONO = "'IBM Plex Mono', ui-monospace, monospace"


def node(s, x, y, w, h, name, sub, kind):
    fill, stroke = {
        "backend": (s["backend"], s["ink"]),
        "focal": (s["tint"], s["accent"]),
    }[kind]
    cx = x + w // 2
    name_y = y + h // 2 - 4
    out = [
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{s["paper"]}"/>',
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="1"/>',
        f'<text x="{cx}" y="{name_y}" fill="{s["ink"]}" font-size="12" font-weight="600" font-family="{SANS}" text-anchor="middle">{name}</text>',
        f'<text x="{cx}" y="{name_y + 16}" fill="{s["soft"]}" font-size="10" font-family="{SANS}" text-anchor="middle">{sub}</text>',
    ]
    return "\n        ".join(out)


def caps_label(s, x, y, w, text):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="12" rx="2" fill="{s["paper"]}"/>\n        '
            f'<text x="{x + w / 2:g}" y="{y + 9}" fill="{s["soft"]}" font-size="8" font-family="{MONO}" '
            f'text-anchor="middle" letter-spacing="0.06em">{text}</text>')


def path(s, d):
    return f'<path d="{d}" fill="none" stroke="{s["muted"]}" stroke-width="1.2" marker-end="url(#arrow)"/>'


def page(s, body):
    return f"""<!DOCTYPE html>
<meta charset="UTF-8">
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;600&family=IBM+Plex+Mono&display=swap" rel="stylesheet">
<style>body {{ margin: 0; }} svg {{ display: block; }}</style>
<svg viewBox="0 0 {WIDTH} {HEIGHT}" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <marker id="arrow" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0, 8 3, 0 6" fill="{s['muted']}"/></marker>
        </defs>

        <rect width="100%" height="100%" fill="{s['paper']}"/>

        {body}
</svg>
"""


WIDTH, HEIGHT = 960, 280
# (x, y, width, height, name, subtitle, "focal" for this repository's own service)
NODES = [(56, 56, 200, 56, 'Client', 'e.g. Account Discovery', 'backend'),
 (380, 56, 200, 56, 'zapp', 'provisions a Zitadel project', 'focal'),
 (704, 56, 200, 56, 'Zitadel', 'project and service account', 'backend'),
 (380, 152, 200, 56, "The client's issuer", "e.g. its cluster's service accounts", 'backend')]
# SVG paths
EDGES = ['M 256,84 H 380',
 'M 580,84 H 704',
 'M 480,112 V 152',
 'M 156,112 V 236 Q 156,244 164,244 H 796 Q 804,244 804,236 V 112']
# (x, y, width, text)
LABELS = [(296, 66, 40, 'TOKEN'),
 (608, 66, 62, 'PROVISION'),
 (488, 126, 46, 'VERIFY'),
 (624, 238, 118, 'USES ITS CREDENTIAL')]


def diagram(s):
    parts = [path(s, d) for d in EDGES]
    parts += [caps_label(s, *label) for label in LABELS]
    parts += [node(s, *n) for n in NODES]
    return "\n\n        ".join(parts)


for suffix, skin in SKINS.items():
    target = OUT / f"system-overview{suffix}.html"
    target.write_text(page(skin, diagram(skin)))
    print(target)
