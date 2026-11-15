# Report artifacts

- `Volatile-Tripwire-Report.docx` — built from `docs/REPORT-DRAFT.md`.
- `Volatile-Tripwire-Report.pdf` — exported from the DOCX; 6 A4 pages.

Both are produced by:

```sh
python3 tools/build_report.py
soffice -env:UserInstallation=file:///tmp/lo-prof --headless \
  --convert-to pdf --outdir report report/Volatile-Tripwire-Report.docx
```

**The course's `report-template-a4.docx` is not in this checkout.** This is a
two-column A4 IEEE-style rendering of the content, not the prescribed template.
Before submission the same Markdown must be run into the course template, so
margins, fonts, headings and the title block match exactly. The content and the
page budget do not change.

The figure is `docs/figures/fig1-architecture.png`, generated separately and
referenced from the Markdown.
