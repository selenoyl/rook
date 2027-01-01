#!/usr/bin/env python3
"""Make the art of Rook's screens, for the Keep to draw.

Usage: screen_art.py          write the files below into keep/assets/
       screen_art.py --check  only check that they are up to date

  hero.bin   The art, 1024 pixels wide: the crest, the name, the line
             under it, the motto, and that line once more, with light on it.
             Each is a mask of how much of its color covers each pixel,
             which is what makes the edges smooth.
  font.bin   The console's letters, as masks of the same kind.
  crest.bin  The crest as 8x16 glyphs, for a display with only text mode.

Sources: assets/rook-crest.png, and the two fonts in assets/fonts/. Needs
Pillow.

hero.bin is a run of pieces, each
  x, y, width, height (u16 each, little-endian), red, green, blue, 0,
  length of the mask (u32), mask
A mask goes row by row: a byte of coverage, and after a 0 or a 255 another
byte, how many pixels in a row have it.

font.bin is CELL_W x CELL_H bytes of coverage for each of GLYPHS.

crest.bin is COLS x ROWS cells of 2 bytes (character code, then 1 if the
colors swap), then glyphs of 17 bytes (character code, 16 rows of bits).
The crest is cut into cells, and each different cell becomes a glyph, in a
code the console doesn't use.
"""
import os
import struct
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
OUT = os.path.join(ROOT, "keep/assets")
CINZEL = os.path.join(ROOT, "assets/fonts/Cinzel.ttf")
MONO = os.path.join(ROOT, "assets/fonts/JetBrainsMono.ttf")

WIDTH = 1024
GOLD, GOLD_DARK, IVORY = (0xF2, 0xC2, 0x30), (0xB8, 0x92, 0x2E), (0xF4, 0xEF, 0xE3)
GOLD_LINE = (0x8A, 0x6E, 0x26)
MOTTO = "NISI DOMINUS CUSTODIERIT CIVITATEM, FRUSTRA VIGILAT QUI CUSTODIT EAM."

CELL_W, CELL_H = 10, 20
GLYPHS = [chr(c) for c in range(0x20, 0x7F)] + ["·"]


# --- the crest, as a mask of where its gold is ---

def crest_mask():
    image = Image.open(os.path.join(ROOT, "assets/rook-crest.png")).convert("RGBA")
    red, _, _, alpha = image.split()
    gold, field = 242, 21  # the red channel of the gold and of the disc behind it
    mask = red.point(lambda v: max(0, min(255, (v - field) * 255 // (gold - field))))
    mask = Image.composite(mask, Image.new("L", image.size, 0), alpha.point(lambda a: 255 if a > 127 else 0))
    return mask.crop(mask.point(lambda v: 255 if v > 127 else 0).getbbox())


# --- the art ---

def lettering(text, size, weight, spacing):
    """A line of Cinzel with `spacing` pixels between letters, as a mask."""
    scale = 4  # drawn large and shrunk, so the spacing isn't rounded
    font = ImageFont.truetype(CINZEL, size * scale)
    font.set_variation_by_axes([weight])
    x, places = 0, []
    for i, c in enumerate(text):
        places.append((x, c))
        pair = text[i:i + 2]
        kern = font.getlength(pair) - sum(font.getlength(p) for p in pair) if len(pair) == 2 else 0
        x += font.getlength(c) + kern + spacing * scale
    mask = Image.new("L", (int(x) + 8 * scale, size * 2 * scale))
    draw = ImageDraw.Draw(mask)
    for at, c in places:
        draw.text((at, 0), c, font=font, fill=255)
    mask = mask.crop(mask.getbbox())
    return mask.resize((round(mask.width / scale), round(mask.height / scale)), Image.LANCZOS)


def rule(length, glow=0):
    """A hairline that fades out at both ends, with the crest's diamond. `glow` is how strong it is just beside the line."""
    scale = 4
    mask = Image.new("L", (length, 11))
    middle = length // 2
    for x in range(length):
        reach = abs(x - middle)
        if reach > 14:
            strength = 255 * (1 - (reach / middle)) ** 0.8
            mask.putpixel((x, 5), round(strength))
            for beside in (4, 6):
                mask.putpixel((x, beside), round(strength * glow))
    gem = Image.new("L", (11 * scale, 11 * scale))
    draw = ImageDraw.Draw(gem)
    half, edge = 5.5 * scale, 11 * scale
    draw.polygon([(half, 0), (edge, half), (half, edge), (0, half)], fill=255)
    inset = 1.7 * scale
    draw.polygon([(half, inset * 1.4), (edge - inset * 1.4, half), (half, edge - inset * 1.4), (inset * 1.4, half)], fill=0)
    mask.paste(gem.resize((11, 11), Image.LANCZOS), (middle - 5, 0))
    return mask


def hero():
    """The pieces of the art: mask, top edge, color. All centered."""
    crest = crest_mask().resize((224, 224), Image.LANCZOS)
    return [
        (crest, 36, GOLD),
        (lettering("ROOK", 84, 500, 26), 290, IVORY),
        (rule(560), 372, GOLD_LINE),
        (lettering(MOTTO, 14, 500, 1.6), 398, GOLD_DARK),
        (rule(560, glow=0.4), 372, GOLD),
    ]


def squeeze(mask):
    out = bytearray()
    for y in range(mask.height):
        row = mask.crop((0, y, mask.width, y + 1)).tobytes()
        x = 0
        while x < len(row):
            run = 1
            if row[x] in (0, 255):
                while x + run < len(row) and run < 255 and row[x + run] == row[x]:
                    run += 1
                out += bytes([row[x], run])
            else:
                out.append(row[x])
            x += run
    return bytes(out)


def hero_bin():
    out = b""
    for mask, top, color in hero():
        packed = squeeze(mask)
        out += struct.pack("<4H4BI", (WIDTH - mask.width) // 2, top, *mask.size, *color, 0, len(packed)) + packed
    return out


# --- the console's letters ---

def font_bin():
    size = next(s / 4 for s in range(80, 40, -1)
                if ImageFont.truetype(MONO, s / 4).getlength("M") <= CELL_W)
    font = ImageFont.truetype(MONO, size)
    font.set_variation_by_axes([450])
    ascent, descent = font.getmetrics()
    baseline = round((CELL_H - (ascent + descent)) / 2 + ascent)
    out = b""
    for c in GLYPHS:
        cell = Image.new("L", (CELL_W, CELL_H))
        ImageDraw.Draw(cell).text((CELL_W / 2, baseline), c, font=font, fill=255, anchor="ms")
        out += cell.tobytes()
    return out


# --- the crest for text mode ---

COLS, ROWS = 22, 11
# The crest's diameter in pixels and where it sits in the COLS x ROWS
# cells: of the placements that fit, the one needing the fewest glyphs.
DIAMETER, LEFT, TOP = 164, 4, 2
THRESHOLD = 115


def crest_bin():
    pixels = Image.new("L", (COLS * 8, ROWS * 16))
    pixels.paste(crest_mask().resize((DIAMETER, DIAMETER), Image.LANCZOS), (LEFT, TOP))

    def glyph_at(col, row):
        return bytes(
            sum(0x80 >> x for x in range(8) if pixels.getpixel((col * 8 + x, row * 16 + y)) > THRESHOLD)
            for y in range(16))

    # The line under the name is made of these.
    in_use = set("".join(GLYPHS + ["─"]).encode("cp437"))
    free = [code for code in range(1, 256) if code not in in_use]
    codes = {bytes(16): 0x20}  # a blank cell is a space
    cells = bytearray()
    for row in range(ROWS):
        for col in range(COLS):
            glyph = glyph_at(col, row)
            swapped = bytes(b ^ 0xFF for b in glyph)
            if glyph not in codes and swapped in codes:
                cells += bytes([codes[swapped], 1])
                continue
            if glyph not in codes:
                if not free:
                    sys.exit("the crest needs more glyphs than there are free codes")
                codes[glyph] = free.pop(0)
            cells += bytes([codes[glyph], 0])
    return bytes(cells) + b"".join(bytes([code]) + glyph for glyph, code in codes.items() if code != 0x20)


def main():
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit(__doc__)
    stale = []
    for name, data in (("hero.bin", hero_bin()), ("font.bin", font_bin()), ("crest.bin", crest_bin())):
        path = os.path.join(OUT, name)
        if sys.argv[1:]:
            if not os.path.exists(path) or open(path, "rb").read() != data:
                stale.append(name)
            continue
        with open(path, "wb") as out:
            out.write(data)
        print(f"wrote keep/assets/{name}: {len(data)} bytes")
    if stale:
        sys.exit(f"out of date: {', '.join(stale)}; run tools/screen_art.py")


if __name__ == "__main__":
    main()
