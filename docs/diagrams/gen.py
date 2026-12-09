# SPDX-FileCopyrightText: 2026 Famedly GmbH (info@famedly.com)
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Draws zapp and its neighbours, light and dark,
in the Famedly look of the diagram-design skill.

`python3 docs/diagrams/gen.py [dir]` writes system-overview.html and
system-overview-dark.html. Export each at 2x with the skill's
`scripts/export_png.py <html> docs/images/<name>.png 2`.
"""
import sys
import tempfile
from pathlib import Path

# Writes the HTML pages into the given directory, or into a new temporary one.
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp())

SKINS = {
    "": dict(paper="#f2f4f9", ink="#18202b", ink_rgb="24,32,43", muted="#525a68", muted_rgb="82,90,104",
             soft="#636c7d", accent="#4f46e5", tint="rgba(79,70,229,0.08)", link="#0369a1", backend="#ffffff"),
    "-dark": dict(paper="#0b0e13", ink="#eaedf4", ink_rgb="234,237,244", muted="#b4bcc8", muted_rgb="180,188,200",
                  soft="#9ca3af", accent="#818cf8", tint="rgba(129,140,248,0.12)", link="#38bdf8", backend="#18202b"),
}

SANS = "'IBM Plex Sans', system-ui, sans-serif"
MONO = "'IBM Plex Mono', ui-monospace, monospace"
SERIF = "'IBM Plex Serif', serif"


def ink_a(s, a):
    return f"rgba({s['ink_rgb']},{a})"


def node(s, x, y, w, h, name, sub=None, kind="backend"):
    fill, stroke = {
        "backend": (s["backend"], s["ink"]),
        "focal": (s["tint"], s["accent"]),
    }[kind]
    cx = x + w // 2
    name_y = y + h // 2 + (-4 if sub else 4)
    out = [
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{s["paper"]}"/>',
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="1"/>',
        f'<text x="{cx}" y="{name_y}" fill="{s["ink"]}" font-size="12" font-weight="600" font-family="{SANS}" text-anchor="middle">{name}</text>',
    ]
    if sub:
        out.append(f'<text x="{cx}" y="{name_y + 16}" fill="{s["soft"]}" font-size="10" font-family="{SANS}" text-anchor="middle">{sub}</text>')
    return "\n        ".join(out)


def caps_label(s, x, y, w, text, color=None):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="12" rx="2" fill="{s["paper"]}"/>\n        '
            f'<text x="{x + w / 2:g}" y="{y + 9}" fill="{color or s["soft"]}" font-size="8" font-family="{MONO}" '
            f'text-anchor="middle" letter-spacing="0.06em">{text}</text>')


def path(d, color, marker, width="1.2", dash=None):
    dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
    return f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}"{dash_attr} marker-end="url(#{marker})"/>'


def page(s, slug, w, h, eyebrow, h1, title, desc, body):
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{h1}</title>
  <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Serif:ital@0;1&family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500;600&display=swap" rel="stylesheet">
  <style>
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
    :root {{
      --color-paper:   {s['paper']};
      --color-ink:     {s['ink']};
      --color-muted:   {s['muted']};
      --color-accent:  {s['accent']};
      --font-sans:     {SANS};
      --font-serif:    {SERIF};
      --font-mono:     {MONO};
    }}
    body {{
      font-family: var(--font-sans);
      background: var(--color-paper);
      color: var(--color-ink);
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 3rem 2rem;
    }}
    .frame {{ max-width: {w + 40}px; width: 100%; min-width: 0; }}
    .diagram-container {{ width: 100%; overflow-x: auto; }}
    .eyebrow {{
      font-family: var(--font-mono);
      font-size: 0.66rem;
      font-weight: 500;
      letter-spacing: 0.18em;
      text-transform: uppercase;
      color: var(--color-muted);
      margin-bottom: 0.5rem;
    }}
    h1 {{
      font-family: var(--font-serif);
      font-size: clamp(1.5rem, 2.4vw + 0.75rem, 2rem);
      font-weight: 400;
      letter-spacing: -0.02em;
      line-height: 1.15;
      color: var(--color-ink);
      margin-bottom: 1.5rem;
    }}
    svg {{ width: 100%; min-width: {w}px; display: block; }}
    @media print {{
      .diagram-container {{ overflow-x: visible; }}
      svg {{ min-width: 0; }}
    }}
  </style>
</head>
<body>
  <div class="frame">
    <p class="eyebrow">{eyebrow}</p>
    <h1>{h1}</h1>
    <div class="diagram-container">
      <svg viewBox="0 0 {w} {h}" xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="{slug}-title {slug}-desc">
        <title id="{slug}-title">{title}</title>
        <desc id="{slug}-desc">{desc}</desc>
        <defs>
          <marker id="arrow" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0, 8 3, 0 6" fill="{s['muted']}"/></marker>
          <marker id="arrow-accent" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0, 8 3, 0 6" fill="{s['accent']}"/></marker>
          <marker id="arrow-link" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0, 8 3, 0 6" fill="{s['link']}"/></marker>
        </defs>

        <rect width="100%" height="100%" fill="{s['paper']}"/>

        {body}
      </svg>
    </div>
  </div>
</body>
</html>
"""


H1 = 'zapp'
TITLE = 'zapp and its neighbours'
DESC = (
    'A client presents a token of its own issuer to zapp. zapp verifies the token at that issuer and creates a project and a service account in Zitadel. The client gets a credential for it and uses Zitadel itself.'
)
WIDTH, HEIGHT = 960, 280
# The clusters themselves are the subject.
ACCENT_ZONES = False
# (x, y, width, height, text, width of the text)
ZONES = []
# (x, y, width, height, name, subtitle, "focal" for this repository's own service)
NODES = [(56, 56, 200, 56, 'Client', 'e.g. Account Discovery', 'backend'),
 (380, 56, 200, 56, 'zapp', 'provisions a Zitadel project', 'focal'),
 (704, 56, 200, 56, 'Zitadel', 'project and service account', 'backend'),
 (380, 152, 200, 56, "The client's issuer", "e.g. its cluster's service accounts", 'backend')]
# (SVG path, "link" for the contract between the clusters)
EDGES = [('M 256,84 H 380', 'plain'),
 ('M 580,84 H 704', 'plain'),
 ('M 480,112 V 152', 'plain'),
 ('M 156,112 V 236 Q 156,244 164,244 H 796 Q 804,244 804,236 V 112', 'plain')]
# (x, y, width, text, kind)
LABELS = [(296, 66, 40, 'TOKEN', 'plain'),
 (608, 66, 62, 'PROVISION', 'plain'),
 (488, 126, 46, 'VERIFY', 'plain'),
 (624, 238, 118, 'USES ITS CREDENTIAL', 'plain')]

def zone(s, x, y, w, h, text, lw):
    stroke, color = (s["accent"], s["accent"]) if ACCENT_ZONES else (ink_a(s, 0.10), s["soft"])
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="none" stroke="{stroke}" stroke-width="0.8"/>\n        '
            f'<rect x="{x + 12}" y="{y + 4}" width="{lw}" height="12" rx="2" fill="{s["paper"]}"/>\n        '
            f'<text x="{x + 12 + lw / 2:g}" y="{y + 13}" fill="{color}" font-size="7" font-family="{MONO}" '
            f'text-anchor="middle" letter-spacing="0.14em">{text}</text>')


def diagram(s):
    parts = [zone(s, *z) for z in ZONES]
    for d, kind in EDGES:
        parts.append(path(d, s["link"], "arrow-link", "1.4") if kind == "link" else path(d, s["muted"], "arrow"))
    for x, y, w, text, kind in LABELS:
        parts.append(caps_label(s, x, y, w, text, s["link"] if kind == "link" else None))
    parts += [node(s, *n) for n in NODES]
    return "\n\n        ".join(parts)


for suffix, skin in SKINS.items():
    slug = f"system-overview{suffix}"
    target = OUT / f"{slug}.html"
    target.write_text(page(skin, slug, WIDTH, HEIGHT, "Architecture · Famedly platform", H1, TITLE, DESC, diagram(skin)))
    print(target)
