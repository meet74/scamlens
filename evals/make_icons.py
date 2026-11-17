"""Draw the web app's two icons (a white shield on blue) into scamguard/web/static/.

    python evals/make_icons.py

The shield stays inside the middle 60% so the 512px icon is safe as a
"maskable" icon, which phones crop into circles and rounded squares.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).parent.parent / "scamguard" / "web" / "static"
BLUE, WHITE = (11, 61, 145), (255, 255, 255)


def shield(size: int) -> Image.Image:
    scale = 4  # draw big, then shrink for smooth edges
    s = size * scale
    image = Image.new("RGB", (s, s), BLUE)
    draw = ImageDraw.Draw(image)

    def p(x: float, y: float) -> tuple[float, float]:
        return (s * x, s * y)

    top, bottom, left, right, mid = 0.2, 0.8, 0.22, 0.78, 0.5
    outline = [p(mid, top), p(right, top + 0.08), p(right, 0.5)]
    for step in range(1, 13):  # a smooth curve from the right side to the bottom point
        t = step / 12
        outline.append(p(right - (right - mid) * t, 0.5 + (bottom - 0.5) * (1 - (1 - t) ** 2)))
    outline.append(p(mid, bottom))
    for step in range(12, 0, -1):
        t = step / 12
        outline.append(p(left + (mid - left) * t, 0.5 + (bottom - 0.5) * (1 - (1 - t) ** 2)))
    outline += [p(left, 0.5), p(left, top + 0.08)]
    draw.polygon(outline, fill=WHITE)
    # Deliberately no tick mark: Family Guard never says a message is "safe".
    r = s * 0.07
    draw.ellipse([s * 0.5 - r, s * 0.43 - r, s * 0.5 + r, s * 0.43 + r], fill=BLUE)
    draw.polygon([p(0.46, 0.50), p(0.54, 0.50), p(0.52, 0.64), p(0.48, 0.64)], fill=BLUE)
    return image.resize((size, size), Image.LANCZOS)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for size in (192, 512):
        shield(size).save(OUT / f"icon-{size}.png", optimize=True)
    print(f"Wrote icons to {OUT}")


if __name__ == "__main__":
    main()
