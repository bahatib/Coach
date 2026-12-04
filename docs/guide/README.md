# User guide source

`Documentation.pdf` (repo root) is generated from `build_guide.py` and the screenshots in this folder.

```bash
pip install reportlab pillow
python docs/guide/build_guide.py Documentation.pdf
qpdf --linearize --object-streams=generate Documentation.pdf Documentation.tmp.pdf && mv Documentation.tmp.pdf Documentation.pdf
```

Fonts (Liberation Sans/Mono) are embedded so the PDF renders in GitHub's viewer and on phones.
On Debian/Ubuntu they come from the `fonts-liberation` package.
