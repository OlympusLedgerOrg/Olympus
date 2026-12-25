# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Render PDFs before and after their lines are rewritten, and compare the pages.

usage: compare_pdf_lines.py <built rewrite_pdf_lines example> <pdf>...
A tool to run by hand, not a build or product dependency. It needs
`pip install pikepdf pymupdf pypdfium2 numpy`. For each file and for a generated one,
where a glyph that reads as a space is drawn as a box, it reports the farthest any
character moved and the share of pixels that changed at 150 dpi, in MuPDF and in
PDFium, and whether both are within TOLERANCE. It exits with 1 if any is not. A refused
file is reported and is not a failure.
"""

import ctypes
import pathlib
import subprocess
import sys
import tempfile

import numpy as np
import pikepdf
import pymupdf
import pypdfium2
from pypdfium2 import raw

# Most a character may move (pt) and most pixels of a page that may change (percent).
# Both engines round the fractional glyph widths some producers write, MuPDF to the
# nearest unit and PDFium down, and the error adds up along a line. PDFium also draws
# glyphs at whole pixels: a character that moved by 0.0004 pt can land one pixel over, so
# its share of pixels says little and is reported without a limit.
TOLERANCE = {"mupdf": (0.1, 0.5), "pdfium": (0.6, None)}


def visible_space(path):
    """A page with a glyph that reads as a space and shows a box, between two others."""
    pdf = pikepdf.new()
    page = pdf.add_blank_page(page_size=(100, 50))
    box = pdf.make_stream(b"600 0 0 0 500 700 d1 0 0 500 700 re f")
    text = (
        b"1 begincodespacerange <00> <FF> endcodespacerange "
        b"2 beginbfchar <20> <0020> <41> <0041> endbfchar"
    )
    font = pikepdf.Dictionary(
        Type=pikepdf.Name.Font,
        Subtype=pikepdf.Name.Type3,
        FontBBox=[0, 0, 500, 700],
        FontMatrix=[0.001, 0, 0, 0.001, 0, 0],
        CharProcs=pikepdf.Dictionary(box=box),
        Encoding=pikepdf.Dictionary(
            Differences=[32, pikepdf.Name.box, 65, pikepdf.Name.box]
        ),
        FirstChar=32,
        LastChar=65,
        Widths=[600] * 34,
        ToUnicode=pdf.make_stream(text),
    )
    page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
    page.Contents = pdf.make_stream(b"BT /F1 20 Tf 10 15 Td (A A) Tj ET")
    pdf.save(path, object_stream_mode=pikepdf.ObjectStreamMode.generate)


def mupdf(document, index):
    page = document[index]
    image = page.get_pixmap(dpi=150, colorspace=pymupdf.csGRAY)
    pixels = np.frombuffer(image.samples, np.uint8).astype(int)
    chars = [c for span in page.get_texttrace() for c in span["chars"]]
    return pixels, [(chr(c[0]), *c[2]) for c in chars if chr(c[0]).strip()]


def pdfium(document, index):
    page = document[index]
    pixels = page.render(scale=150 / 72, grayscale=True).to_numpy().astype(int)
    text, x, y, chars = page.get_textpage(), ctypes.c_double(), ctypes.c_double(), []
    for i in range(text.count_chars()):
        char = chr(raw.FPDFText_GetUnicode(text, i))
        if char.strip():
            raw.FPDFText_GetCharOrigin(text, i, x, y)
            chars.append((char, x.value, y.value))
    return pixels, chars


def compare(read, before, after, pages):
    moved = changed = 0.0
    for index in range(pages):
        (a, chars_a), (b, chars_b) = read(before, index), read(after, index)
        changed = max(changed, float((np.abs(a - b) > 64).mean()) * 100)
        if [c[0] for c in chars_a] != [c[0] for c in chars_b]:
            return f"FAIL: page {index + 1} has other characters"
        for one, two in zip(chars_a, chars_b):
            moved = max(moved, abs(one[1] - two[1]), abs(one[2] - two[2]))
    most_moved, most_changed = TOLERANCE[read.__name__]
    within = moved <= most_moved and (most_changed is None or changed <= most_changed)
    limit = "no limit" if most_changed is None else f"at most {most_changed}"
    return (
        f"{'ok' if within else 'FAIL'}: moved {moved:.4f} pt (at most {most_moved}), "
        f"{changed:.3f}% of pixels changed ({limit})"
    )


def compare_file(tool, name):
    """Print how `name` compares and return whether it is within tolerance."""
    with tempfile.TemporaryDirectory() as out:
        run = subprocess.run([tool, name, out], capture_output=True, text=True)
        if run.returncode == 2:
            print(f"{name}: refused: {run.stdout.strip()}")
            return True
        if run.returncode:
            print(f"{name}: FAIL: {run.stderr.strip()}")
            return False
        path = f"{out}/rewritten.pdf"
        with pikepdf.open(name) as pdf:
            pages = len(pdf.pages)
            for page in pdf.pages:
                content = pathlib.Path(out, f"{page.objgen[0]}.txt").read_bytes()
                page.Contents = pdf.make_stream(content)
            pdf.save(path)
        print(f"{name}: {pages} pages")
        within = True
        for read, load in ((mupdf, pymupdf.open), (pdfium, pypdfium2.PdfDocument)):
            result = compare(read, load(name), load(path), pages)
            print(f"  {read.__name__}: {result}")
            within &= result.startswith("ok")
        return within


def main():
    tool, *files = sys.argv[1:]
    with tempfile.TemporaryDirectory() as made:
        generated = f"{made}/visible_space.pdf"
        visible_space(generated)
        results = [compare_file(tool, name) for name in [generated, *files]]
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
