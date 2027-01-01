#!/usr/bin/env python3
"""Turn the Rook crest into VGA glyphs for the boot screen.

Usage: crest_art.py assets/rook-crest.png keep/assets/crest.bin

VGA text mode draws an 8x16 glyph in each cell, and lets a program load
its own glyphs. So the crest is cut into cells, and each different cell
becomes a glyph, in a character code the Keep's screens don't otherwise
use. A cell that is another one with its colors swapped shares its glyph.

The output, which keep/src/banner.rs reads, is
  COLS x ROWS cells of 2 bytes: character code, then 1 if colors swap
  any number of glyphs of 17 bytes: character code, then 16 rows of bits

Needs Pillow.
"""
import sys

from PIL import Image

COLS, ROWS = 22, 11
# The crest's diameter in pixels and where it sits in the COLS x ROWS
# cells: of the placements that fit, the one needing the fewest glyphs.
DIAMETER, LEFT, TOP = 164, 4, 2
GOLD, FIELD = 242, 21  # the red channel of the crest's gold and its field
THRESHOLD = 115

# Codes the boot screen and the console draw with: printable ASCII, and
# the code page 437 blocks and box lines of the wordmark and the bar.
IN_USE = set(range(0x20, 0x7F)) | set("█▀▄▓▒░·═║╔╗╚╝".encode("cp437"))


def crest_pixels(path):
    image = Image.open(path).convert("RGBA")
    red, _, _, alpha = image.split()
    gold = red.point(lambda v: max(0, min(255, (v - FIELD) * 255 // (GOLD - FIELD))))
    clear = Image.new("L", image.size, 0)
    gold = Image.composite(gold, clear, alpha.point(lambda a: 255 if a > 127 else 0))
    gold = gold.crop(gold.point(lambda v: 255 if v > 127 else 0).getbbox())
    canvas = Image.new("L", (COLS * 8, ROWS * 16))
    canvas.paste(gold.resize((DIAMETER, DIAMETER), Image.LANCZOS), (LEFT, TOP))
    return canvas


def glyph_at(pixels, col, row):
    """The cell's 16 rows of 8 bits, leftmost pixel in the top bit."""
    return bytes(
        sum(0x80 >> x for x in range(8) if pixels.getpixel((col * 8 + x, row * 16 + y)) > THRESHOLD)
        for y in range(16)
    )


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    pixels = crest_pixels(sys.argv[1])
    free = [code for code in range(1, 256) if code not in IN_USE]
    codes = {bytes(16): 0x20}  # a blank cell is a space
    cells = bytearray()
    for row in range(ROWS):
        for col in range(COLS):
            glyph = glyph_at(pixels, col, row)
            swapped = bytes(b ^ 0xFF for b in glyph)
            if glyph not in codes and swapped in codes:
                cells += bytes([codes[swapped], 1])
                continue
            if glyph not in codes:
                if not free:
                    sys.exit("the crest needs more glyphs than there are free codes")
                codes[glyph] = free.pop(0)
            cells += bytes([codes[glyph], 0])
    glyphs = b"".join(bytes([code]) + glyph for glyph, code in codes.items() if code != 0x20)
    with open(sys.argv[2], "wb") as out:
        out.write(bytes(cells) + glyphs)
    print(f"wrote {sys.argv[2]}: {len(glyphs) // 17} glyphs, {len(free)} codes to spare")


if __name__ == "__main__":
    main()
