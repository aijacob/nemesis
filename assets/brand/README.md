# N.E.M.E.S.I.S. brand

## The mark

Four corner brackets locking onto a single red square: a target acquired, a finding proven. The red square is the one signature element. It also appears as the periods in the wordmark, so the whole system reads from one shape.

| File | Use |
|---|---|
| `logo-full.svg` / `logo-full-dark.svg` | Primary lockup with descriptor, for README headers, docs, slides |
| `logo.svg` / `logo-dark.svg` | Compact lockup, for nav bars and small headers |
| `mark.svg` / `mark-dark.svg` | Mark alone, on light or dark backgrounds |
| `icon.svg`, `icon-512.png` | App icon, avatars, GitHub organisation or plugin listings |
| `favicon.svg` | Browser tab |
| `social-preview.svg` / `.png` | GitHub repository social preview (Settings → General → Social preview), 1280×640 |
| `logo-full.png` / `logo-full-dark.png` | For places that do not accept SVG |

All lettering is converted to paths, so files render the same everywhere with no font installed.

## Colour

| Token | Light | Dark |
|---|---|---|
| Ink | `#16181D` | `#ECEAE4` |
| Signal red | `#C42B1F` | `#EF5A4C` |
| Paper | `#F6F5F1` | `#0F1013` |

Use red only for the square and the wordmark periods. Everything else is ink.

## Wordmark

Inter Display ExtraBold, set as `N.E.M.E.S.I.S.` with square periods in signal red. In running text write **NEMESIS** or **N.E.M.E.S.I.S.**, never "Nemesis".

## Rules

- Keep clear space around the mark equal to the width of one bracket arm.
- Minimum size: mark 16 px, compact lockup 96 px wide.
- Do not recolour the square, add gradients, glows or shadows, rotate the mark, or replace the square with another shape.
- Do not place the light lockup on dark backgrounds; use the `-dark` files.

Regenerate everything with `python3 scripts/build-brand.py` (needs `fonttools` and the Inter Display font).
