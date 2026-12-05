# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read text back from a screenshot of the uno-vmm framebuffer console (fb/fbcon.c).

The console draws the Spleen 8x16 font (fb/font8x16.h) at an integer scale on a fixed grid, so a
screenshot can be turned back into text exactly: cut it into cells, compare every cell with the
glyphs. No OCR library; this is how the hardware rehearsal reads its result "from the screen"
(scripts/hw/rehearse.py), and how it checks that the text survives the 2:1 reduction of a BMC
screenshot (1024x768 -> 512x384).

Also here: reading PPM (QEMU screendump), writing PNG (zlib only), 2:1 reduction.
"""
import os
import re
import struct
import zlib

FONT_W, FONT_H = 8, 16
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def load_font(path=None):
    """{16 row bytes: character} from the generated C header: one source of truth for both sides. Also Spark's
    broker font (cells/manager/font_vga8x16.h: one { 16 bytes } row per glyph from FONT_FIRST 0x20, v-live's screen)."""
    src = open(path or os.path.join(ROOT, "fb", "font8x16.h")).read()
    font = {}
    if "font_vga8x16[" in src:
        body = src[src.index("font_vga8x16["):]
        for i, rows in enumerate(re.findall(r"\{((?:\s*0x[0-9a-fA-F]{2}\s*,?){16})\}", body)):
            font.setdefault(tuple(int(x, 16) for x in rows.split(",") if x.strip()), chr(0x20 + i))
        if len(font) < 90:
            raise SystemExit("screen.py: %s: expected the 95 glyphs of 0x20..0x7e, got %d distinct" % (path, len(font)))
        return font
    for code, rows in re.findall(r"/\*\s*(\d+) .*?\*/ \{ ([^}]*) \}", src):
        font[tuple(int(x, 16) for x in rows.split(","))] = chr(int(code))
    if len(font) != 95:
        raise SystemExit("screen.py: expected 95 distinct glyphs in font8x16.h, got %d" % len(font))
    return font


class Image:
    def __init__(self, width, height, rgb):
        self.width, self.height, self.rgb = width, height, rgb  # rgb: bytes, 3 per pixel

    def px(self, x, y):
        o = (y * self.width + x) * 3
        return self.rgb[o:o + 3]


def centre(img, w=1024, h=768):
    """The w x h picture at the centre of a bigger screen (Spark's broker draws its 1024x768 canvas there:
    cx = (W-1024)/2, cy = (H-768)/2, DEVICE_LINK §7v); a screen of exactly w x h, or a smaller one, as it is."""
    if img.width < w or img.height < h or (img.width, img.height) == (w, h):
        return img
    cx, cy = (img.width - w) // 2, (img.height - h) // 2
    rows = [img.rgb[((cy + y) * img.width + cx) * 3:((cy + y) * img.width + cx + w) * 3] for y in range(h)]
    return Image(w, h, b"".join(rows))


def read_ppm(path):
    data = open(path, "rb").read()
    # P6 <width> <height> <maxval> <one whitespace> pixels; comments are not produced by QEMU
    m = re.match(rb"P6\s+(\d+)\s+(\d+)\s+(\d+)\s", data)
    if not m or int(m.group(3)) != 255:
        raise ValueError("%s: not an 8-bit binary PPM" % path)
    w, h = int(m.group(1)), int(m.group(2))
    rgb = data[m.end():m.end() + w * h * 3]
    if len(rgb) != w * h * 3:
        raise ValueError("%s: truncated (%d of %d bytes)" % (path, len(rgb), w * h * 3))
    return Image(w, h, rgb)


def write_png(path, img):
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xffffffff)
    stride = img.width * 3
    raw = b"".join(b"\0" + img.rgb[y * stride:(y + 1) * stride] for y in range(img.height))
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", img.width, img.height, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def half(img, mode="box", phase=0):
    """2:1 reduction. box: average of each 2x2 block; drop: keep one pixel of each block
    (phase 0: the even rows and columns, 1: the odd ones)."""
    w, h = img.width // 2, img.height // 2
    out = bytearray(w * h * 3)
    src, sw = img.rgb, img.width
    for y in range(h):
        if mode == "drop":
            row = (2 * y + phase) * sw * 3
            for x in range(w):
                o = row + (2 * x + phase) * 3
                out[(y * w + x) * 3:(y * w + x) * 3 + 3] = src[o:o + 3]
        else:
            r0, r1 = 2 * y * sw * 3, (2 * y + 1) * sw * 3
            for x in range(w):
                a, b = r0 + 6 * x, r1 + 6 * x
                for k in range(3):
                    out[(y * w + x) * 3 + k] = (src[a + k] + src[a + 3 + k] + src[b + k] + src[b + 3 + k] + 2) // 4
    return Image(w, h, bytes(out))


def _glyph_at(img, font, x0, y0, mag):
    """The character whose glyph, magnified mag times, is at pixel (x0, y0): ' ' for a cell of one
    colour, None if the cell is not a glyph of the font. Every font pixel is sampled once."""
    if x0 + FONT_W * mag > img.width or y0 + FONT_H * mag > img.height:
        return None
    rows = []
    colours = []
    for gy in range(FONT_H):
        y = y0 + gy * mag + mag // 2
        row = []
        for gx in range(FONT_W):
            p = img.px(x0 + gx * mag + mag // 2, y)
            if p not in colours:
                if len(colours) == 2:
                    return None
                colours.append(p)
            row.append(colours.index(p))
        rows.append(row)
    if len(colours) == 1:
        return " "
    for fg in (1, 0):
        key = tuple(sum((0x80 >> gx) for gx in range(FONT_W) if row[gx] == fg) for row in rows)
        if key in font:
            return font[key]
    return None


def read_text(img, font=None, scale=2):
    """The text on the screen as a list of rows. Double-size characters (fbcon_big_at) come out
    once, at their left column, on their upper row. Cells that are not text come out as '\\x7f'."""
    font = font or load_font()
    cw, ch = FONT_W * scale, FONT_H * scale
    cols, rows = img.width // cw, img.height // ch
    grid = [[_glyph_at(img, font, c * cw, r * ch, scale) for c in range(cols)] for r in range(rows)]
    part = {}  # cells covered by a double-size character: "tl", "tr" or "low"
    for r in range(rows):
        for c in range(cols):
            if grid[r][c] is not None or (r, c) in part:
                continue
            # not a glyph at this scale: a quarter of a double-size character? Try the four
            # 2x2 blocks this cell can belong to.
            for r0, c0 in ((r, c), (r, c - 1), (r - 1, c), (r - 1, c - 1)):
                block = [(r0, c0), (r0, c0 + 1), (r0 + 1, c0), (r0 + 1, c0 + 1)]
                if r0 < 0 or c0 < 0 or r0 + 1 >= rows or c0 + 1 >= cols or any(b in part for b in block):
                    continue
                g = _glyph_at(img, font, c0 * cw, r0 * ch, scale * 2)
                if g and g != " ":
                    grid[r0][c0] = g
                    part.update({block[0]: "tl", block[1]: "tr", block[2]: "low", block[3]: "low"})
                    break
    out = []
    for r in range(rows):
        line = []
        for c in range(cols):
            kind = part.get((r, c))
            if kind == "tr":
                continue  # the character was written at its left column
            if kind == "low":
                line.append(" ")
            else:
                line.append(grid[r][c] if grid[r][c] is not None else "\x7f")
        out.append("".join(line).rstrip())
    return out


def squash(lines):
    """One string for matching: rows joined by newlines, runs of spaces collapsed."""
    return "\n".join(re.sub(r" +", " ", l).strip() for l in lines)
