#!/usr/bin/env python3
"""Build the IEEE-format report from docs/REPORT-DRAFT.md.

The submission requires the course's report-template-a4.docx, which is not in
this checkout. This script produces a two-column A4 IEEE-style document from
the draft so the content can be reviewed and page-counted now; when the course
template arrives, the same Markdown is re-run into it rather than retyped.

Requires python-docx (the workspace runtime provides it).

    python3 tools/build_report.py
    python3 tools/build_report.py --md docs/REPORT-DRAFT.md --out report/report.docx
"""
import argparse
import os
import re

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Mm, Pt, RGBColor

ROMAN = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X",
         "XI", "XII"]
LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


# ---------------------------------------------------------------- setup

def set_columns(section, num, space_twips=360):
    sectPr = section._sectPr
    cols = sectPr.find(qn("w:cols"))
    if cols is None:
        cols = OxmlElement("w:cols")
        sectPr.append(cols)
    cols.set(qn("w:num"), str(num))
    cols.set(qn("w:space"), str(space_twips))
    cols.set(qn("w:equalWidth"), "1")


def page_setup(section):
    section.page_width = Mm(210)
    section.page_height = Mm(297)
    section.top_margin = Mm(19)
    section.bottom_margin = Mm(25)
    section.left_margin = Mm(16)
    section.right_margin = Mm(16)


def base_styles(doc):
    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(10)
    rpr = normal.element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rfonts.set(qn(attr), "Times New Roman")
    pf = normal.paragraph_format
    pf.space_before = Pt(0)
    pf.space_after = Pt(0)
    pf.line_spacing = 1.0


def add_page_number(par):
    run = par.add_run()
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    r = OxmlElement("w:r")
    t = OxmlElement("w:t")
    t.text = "1"
    r.append(t)
    fld.append(r)
    run._r.addnext(fld)


# ---------------------------------------------------------------- inline

TOKEN = re.compile(r"(\*\*.+?\*\*|\*[^*\n]+?\*|`[^`\n]+?`|\[[^\]]+\]\([^)]+\))")


def add_runs(par, text, size=10.0, bold=False, italic=False):
    for tok in TOKEN.split(text):
        if not tok:
            continue
        b, i, code = bold, italic, False
        if tok.startswith("**") and tok.endswith("**") and len(tok) > 4:
            tok, b = tok[2:-2], True
        elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
            tok, i = tok[1:-1], True
        elif tok.startswith("`") and tok.endswith("`"):
            tok, code = tok[1:-1], True
        elif tok.startswith("[") and "](" in tok:
            tok = tok[1:tok.index("]")]
        run = par.add_run(tok)
        run.font.size = Pt(size)
        run.bold = b
        run.italic = i
        if code:
            run.font.name = "Consolas"
            run.font.size = Pt(size - 1)


def body_par(doc, text, size=10.0, align="justify", indent=True,
             space_before=0, space_after=0):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.alignment = {"justify": WD_ALIGN_PARAGRAPH.JUSTIFY,
                    "center": WD_ALIGN_PARAGRAPH.CENTER,
                    "left": WD_ALIGN_PARAGRAPH.LEFT}[align]
    pf.first_line_indent = Inches(0.2) if indent else None
    pf.space_before = Pt(space_before)
    pf.space_after = Pt(space_after)
    add_runs(p, text, size=size)
    return p


def heading(doc, text, level):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.space_before = Pt(10 if level == 1 else 6)
    pf.space_after = Pt(4)
    pf.keep_with_next = True
    if level == 1:
        pf.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(text.upper())
        run.font.size = Pt(10)
        run.bold = True
        # small caps for the section heading
        rpr = run._element.get_or_add_rPr()
        sc = OxmlElement("w:smallCaps")
        rpr.append(sc)
    else:
        pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
        run = p.add_run(text)
        run.font.size = Pt(10)
        run.italic = True
        run.bold = False
    return p


def shade(par, fill="F2F2F2"):
    pPr = par._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    pPr.append(shd)


def code_block(doc, lines):
    for line in lines:
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.left_indent = Inches(0.1)
        pf.space_before = Pt(0)
        pf.space_after = Pt(0)
        run = p.add_run(line if line else " ")
        run.font.name = "Consolas"
        run.font.size = Pt(8)
        shade(p)


# ---------------------------------------------------------------- tables

def set_table_borders(table):
    tbl = table._tbl
    tblPr = tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge, sz in (("top", 8), ("bottom", 8), ("insideH", 4)):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), str(sz))
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "000000")
        borders.append(el)
    for edge in ("left", "right", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "nil")
        borders.append(el)
    tblPr.append(borders)


def add_table(doc, rows):
    header, data = rows[0], rows[1:]
    ncols = len(header)
    table = doc.add_table(rows=1 + len(data), cols=ncols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True
    set_table_borders(table)

    # Constrain to the column width.  Without this LibreOffice expands a wide
    # table past the page edge and clips the last column.
    tblPr = table._tbl.tblPr
    tblW = OxmlElement("w:tblW")
    tblW.set(qn("w:type"), "pct")
    tblW.set(qn("w:w"), "5000")
    tblPr.append(tblW)

    # Repeat the header if it ever splits, and keep rows from splitting
    # mid-row.  The earlier render cut a header cell into a stray "m".
    trPr = table.rows[0]._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:tblHeader"))
    for i, row in enumerate(table.rows):
        row._tr.get_or_add_trPr().append(OxmlElement("w:cantSplit"))
        if i < len(table.rows) - 1:
            for cell in row.cells:
                for p in cell.paragraphs:
                    p.paragraph_format.keep_with_next = True

    for j, cell_text in enumerate(header):
        cell = table.rows[0].cells[j]
        cell.text = ""
        p = cell.paragraphs[0]
        p.paragraph_format.space_before = Pt(2)
        p.paragraph_format.space_after = Pt(2)
        add_runs(p, cell_text, size=7.5, bold=True)
    for i, row in enumerate(data, start=1):
        for j, cell_text in enumerate(row[:len(header)]):
            cell = table.rows[i].cells[j]
            cell.text = ""
            p = cell.paragraphs[0]
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(1)
            add_runs(p, cell_text, size=7.5)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def parse_table(lines, i):
    rows = []
    while i < len(lines) and lines[i].lstrip().startswith("|"):
        raw = lines[i].strip().strip("|")
        cells = [c.strip() for c in raw.split("|")]
        if not all(re.fullmatch(r":?-{2,}:?", c) for c in cells):
            rows.append(cells)
        i += 1
    return rows, i


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--md", default="docs/REPORT-DRAFT.md")
    ap.add_argument("--out", default="report/Volatile-Tripwire-Report.docx")
    args = ap.parse_args()

    with open(args.md, encoding="utf-8") as fh:
        lines = fh.read().splitlines()

    # Start at the paper title; everything before it is draft scaffolding.
    start = next((i for i, l in enumerate(lines)
                  if l.startswith("## Volatile Tripwire")), 0)
    lines = lines[start:]

    doc = Document()
    base_styles(doc)
    sec = doc.sections[0]
    page_setup(sec)
    set_columns(sec, 1)
    add_page_number(sec.footer.paragraphs[0])

    i = 0
    title_done = False
    author_lines = 0
    table_no = 0
    in_body = False

    while i < len(lines):
        line = lines[i].rstrip()

        if line.startswith("## ") and not title_done:
            p = doc.add_paragraph()
            p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(6)
            run = p.add_run(line[3:].strip())
            run.font.size = Pt(22)
            title_done = True
            i += 1
            continue

        if title_done and author_lines < 2 and line.startswith("*") and line.endswith("*"):
            p = doc.add_paragraph()
            p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(0)
            run = p.add_run(line.strip("*"))
            run.font.size = Pt(11 if author_lines == 0 else 10)
            run.italic = author_lines == 1
            author_lines += 1
            i += 1
            continue

        if line.startswith("### "):
            text = line[4:].strip()
            if text.lower().startswith("abstract"):
                # abstract lead-in and one paragraph
                i += 1
                while i < len(lines) and not lines[i].strip():
                    i += 1
                parts = []
                while i < len(lines) and lines[i].strip() \
                        and not lines[i].startswith("#"):
                    parts.append(lines[i].strip())
                    i += 1
                sec2 = doc.add_section(WD_SECTION.CONTINUOUS)
                page_setup(sec2)
                set_columns(sec2, 2)
                in_body = True
                p = doc.add_paragraph()
                p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
                p.paragraph_format.space_after = Pt(8)
                lead = p.add_run("Abstract—")
                lead.bold = True
                lead.italic = True
                lead.font.size = Pt(9)
                add_runs(p, " ".join(parts), size=9, bold=True)
                continue
            if text.lower().startswith("references"):
                heading(doc, "References", 1)
                i += 1
                continue
            m = re.match(r"(\d+)\.\s+(.*)", text)
            if m:
                num = int(m.group(1))
                heading(doc, f"{ROMAN[num-1]}. {m.group(2)}", 1)
            else:
                heading(doc, text, 1)
            i += 1
            continue

        if line.startswith("#### "):
            text = line[5:].strip()
            m = re.match(r"(\d+)\.(\d+)\s+(.*)", text)
            if m:
                letter = LETTERS[int(m.group(2)) - 1]
                heading(doc, f"{letter}. {m.group(3)}", 2)
            else:
                heading(doc, text, 2)
            i += 1
            continue

        if line.startswith("|"):
            rows, i = parse_table(lines, i)
            if rows:
                table_no += 1
                cap = doc.add_paragraph()
                cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
                cap.paragraph_format.space_before = Pt(6)
                cap.paragraph_format.space_after = Pt(2)
                cap.paragraph_format.keep_with_next = True
                run = cap.add_run(f"TABLE {ROMAN[table_no-1]}")
                run.font.size = Pt(8)
                run.bold = True
                add_table(doc, rows)
            continue

        if line.startswith("```"):
            block = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            i += 1
            code_block(doc, block)
            continue

        if line.strip() in ("---", ""):
            i += 1
            continue

        if line.startswith("!["):
            m = re.match(r"!\[(.*?)\]\((.*?)\)", line)
            if m:
                cap, rel = m.group(1), m.group(2)
                img_path = os.path.join(os.path.dirname(args.md), rel)
                if os.path.exists(img_path):
                    p = doc.add_paragraph()
                    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    p.paragraph_format.space_before = Pt(6)
                    p.paragraph_format.space_after = Pt(2)
                    p.paragraph_format.keep_with_next = True
                    p.add_run().add_picture(img_path, width=Inches(3.15))
                    c = doc.add_paragraph()
                    c.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    c.paragraph_format.space_after = Pt(6)
                    add_runs(c, cap, size=8)
                i += 1
                continue
            i += 1
            continue

        # italic note lines such as *[Table V — ...]*
        if line.startswith("*["):
            parts = [line]
            i += 1
            while i < len(lines) and not parts[-1].rstrip().endswith("]*"):
                parts.append(lines[i].strip())
                i += 1
            note = " ".join(parts).strip()
            if note.startswith("*["):
                note = note[2:]
            if note.endswith("]*"):
                note = note[:-2]
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(2)
            add_runs(p, note, size=8, italic=True)
            continue

        # references: hanging indent, 8 pt
        if re.match(r"^\[\d+\]", line.strip()):
            parts = [line.strip()]
            i += 1
            while i < len(lines) and lines[i].strip() \
                    and not re.match(r"^\[\d+\]", lines[i].strip()) \
                    and not lines[i].startswith("#"):
                parts.append(lines[i].strip())
                i += 1
            p = doc.add_paragraph()
            pf = p.paragraph_format
            pf.left_indent = Inches(0.22)
            pf.first_line_indent = Inches(-0.22)
            pf.space_after = Pt(2)
            add_runs(p, " ".join(parts), size=8)
            continue

        # ordinary paragraph, joined across wrapped lines
        para = [line.strip()]
        i += 1
        while i < len(lines):
            nxt = lines[i].rstrip()
            if (not nxt.strip() or nxt.startswith(("#", "|", "```", "---"))
                    or nxt.startswith("*[") or re.match(r"^\[\d+\]", nxt.strip())):
                break
            para.append(nxt.strip())
            i += 1
        body_par(doc, " ".join(para))

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    doc.save(args.out)
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
