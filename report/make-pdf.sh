#!/bin/sh
# Builds the PDF of the report:   report/make-pdf.sh [output file]   (default: build/report.pdf)
#
# Needs pandoc, typst and graphviz (Alpine: apk add pandoc-cli typst graphviz).
#
# report/report.md stays as it is on GitHub. What print needs is done here, in three steps:
#   1. prepare: the header becomes the title page, the lines under the pictures become the
#      captions of the figures, and every table column gets a width taken from its content;
#   2. pandoc writes typst through report/figures/report.typ;
#   3. the tables are taken out of the figures that pandoc wraps them in, so that a long
#      table may continue on the next page, and typst compiles the result.
set -eu
cd "$(dirname "$0")/.."
out=${1:-build/report.pdf}
for tool in pandoc typst; do
    if ! command -v $tool >/dev/null 2>&1; then
        echo "$tool is missing (Alpine: apk add pandoc-cli typst graphviz)" >&2
        exit 1
    fi
done
if [ ! -f report/figures/topology.png ]; then
    dot -Tpng -Gdpi=300 report/figures/topology.dot -o report/figures/topology.png
fi
mkdir -p build

# ---- step 1: the Markdown, prepared for print --------------------------------------
PREPARE=$(cat <<'PYTHON'
import json, os, re, sys, time

src, out_md, out_tables = sys.argv[1:4]
out_meta = os.path.join(os.path.dirname(out_md), "report-meta.yaml")
lines = open(src, encoding="utf-8").read().split("\n")

# the header: the title, the lines that start with a label, then the table of the members
title = lines[0].removeprefix("# ").strip()
i = 1
while not lines[i].strip():
    i += 1
items = []
while i < len(lines) and lines[i].strip():
    match = re.match(r"\*\*(.+?):\*\*\s*(.*)", lines[i])
    if match:
        items.append([match.group(1), match.group(2)])
    else:
        items[-1][1] += " " + lines[i].strip()
    i += 1
header = dict(items)
body = lines[i:]

authors, j = [], 0
while j < len(body) and not body[j].startswith("|"):
    j += 1
j += 2
while j < len(body) and body[j].startswith("|"):
    authors.append(body[j].strip().strip("|").split("|")[0].strip())
    j += 1

def quoted(text):
    return json.dumps(text, ensure_ascii=False)       # a JSON string is a YAML string too

MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August",
          "September", "October", "November", "December")
now = time.localtime()
date = "%d %s %d" % (now.tm_mday, MONTHS[now.tm_mon - 1], now.tm_year)

repository = header["Repository"].strip("<>")
with open(out_meta, "w", encoding="utf-8") as meta:
    meta.write("title: " + quoted(title) + "\n")
    meta.write("date: " + quoted(date) + "\n")
    meta.write("course: " + quoted(header["Course"]) + "\n")
    meta.write("topic: " + quoted(header["Topic"]) + "\n")
    meta.write("repository: " + quoted(repository) + "\n")
    meta.write("author:\n" + "".join("  - " + quoted(name) + "\n" for name in authors))
with open(os.path.join(os.path.dirname(out_md), "report-title.json"), "w", encoding="utf-8") as title_file:
    json.dump({"repository": repository, "authors": authors}, title_file, ensure_ascii=False)

# what is left of the header (the images, the video) stays at the top of the body
links = ["- **" + key + ":** " + value.strip() for key, value in items
         if key not in ("Course", "Topic", "Repository")]
text = "\n".join(links + [""] + body)

# a picture alone in a paragraph, followed by its caption line, becomes a figure
def figure(match):
    path, caption = match.group(1), re.sub(r"\s+", " ", match.group(2)).strip()
    caption = re.sub(r"^Figure \d+\.\s*", "", caption)
    return "![" + caption + "](../report/" + path + ")"      # the prepared file lives in build/
text, figures = re.subn(r"!\[\]\(([^)]+)\)\n\n\*(Figure \d+\..*?)\*", figure, text, flags=re.S)

# the sketch drawn with characters is wider than a page; Figure 1 shows the same scheme
def without_sketch(match):
    return "" if re.search(r"[│└┘├┬┴]", match.group(1)) else match.group(0)
text = re.sub(r"```\n(.*?)\n```\n", without_sketch, text, flags=re.S)

# tables: every column to the left, and a width taken from what the column holds
def plain(cell):
    cell = re.sub(r"`([^`]*)`", r"\1", cell)
    cell = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", cell)
    return re.sub(r"[*_]", "", cell).strip()

# the longest piece of a cell that a line cannot break (slashes count as a break for long
# addresses only: step 3 puts the break points there), in characters
def unbreakable(cell):
    longest = 0
    for token in plain(cell).split():
        pieces = re.split(r"[/\-]" if len(token) > 22 else r"[\-]", token)
        longest = max(longest, max((len(piece) for piece in pieces), default=0))
    return longest

TEXT_WIDTH = 470.5        # points between the margins of an A4 page in report/figures/report.typ

def widths(rows):
    weight, need = [], []
    for column in range(len(rows[0])):
        cells = [plain(row[column]) for row in rows]
        lengths = sorted(len(cell) for cell in cells)
        typical = 0.5 * lengths[len(lengths) // 2] + 0.5 * sum(lengths) / len(lengths)
        weight.append(min(80.0, max(6.0, typical)))
        # about 5.3 points a character in the table, and 14 points of padding in the cell
        need.append(min(45.0, (5.3 * max(unbreakable(cell) for cell in cells) + 14) / TEXT_WIDTH * 100))
    share = [max(n, 100.0 * w / sum(weight)) for w, n in zip(weight, need)]
    excess = sum(share) - 100.0
    while excess > 0.01:                      # the excess comes from the columns that have room
        room = [s - n for s, n in zip(share, need)]
        if sum(room) <= 0:
            break
        share = [s - excess * r / sum(room) for s, r in zip(share, room)]
        excess = sum(share) - 100.0
    return [max(6, round(s)) for s in share]

out, tables, i = [], [], 0
source = text.split("\n")
while i < len(source):
    if source[i].startswith("|"):
        block = []
        while i < len(source) and source[i].startswith("|"):
            block.append(source[i])
            i += 1
        rows = [[cell.strip() for cell in re.split(r"(?<!\\)\|", row.strip().strip("|"))] for row in block]
        if len(rows) >= 2 and re.fullmatch(r"[|\s:-]+", block[1]):
            head = rows[0]
            rows = [row + [""] * (len(head) - len(row)) for row in rows]
            share = widths(rows)
            tables.append(share)
            out.append("| " + " | ".join(head) + " |")
            out.append("|" + "|".join(":" + "-" * max(3, part) for part in share) + "|")
            out.extend(block[2:])
    else:
        out.append(source[i])
        i += 1
text = "\n".join(out)

with open(out_md, "w", encoding="utf-8") as target:
    target.write(text + "\n")
with open(out_tables, "w", encoding="utf-8") as target:
    json.dump(tables, target)
print("prepared: %d figures, %d tables" % (figures, len(tables)))
PYTHON
)
python3 -c "$PREPARE" report/report.md build/report.md build/report-tables.json

# ---- step 2: pandoc writes typst ---------------------------------------------------
pandoc build/report.md --from=gfm-smart+implicit_figures --shift-heading-level-by=-1 \
    --template=report/figures/report.typ --toc --toc-depth=1 \
    --metadata-file=build/report-meta.yaml --output=build/report.typ

# ---- step 3: tables that fit the page and may continue; then typst -------------------
FIX=$(cat <<'PYTHON'
import json, os, re, sys

source, table_file = sys.argv[1:3]
widths = json.load(open(table_file, encoding="utf-8"))
text = open(source, encoding="utf-8").read()

# the address of the repository and the names of the authors for the title page
title = json.load(open(os.path.join(os.path.dirname(source), "report-title.json"), encoding="utf-8"))
text = text.replace("REPOSITORY-URL", title["repository"])
text = text.replace("AUTHORS-LIST", "(" + ", ".join(json.dumps(name, ensure_ascii=False) for name in title["authors"]) + ",)")

# the pictures are not all the same shape: the strips of the actionbar and the screenshot get less than the whole width
text = re.sub(r'image\("([^"]*visible-actionbar\.jpg)", alt:', r'image("\1", width: 55%, alt:', text)
text = re.sub(r'image\("([^"]*rce-calculator\.jpg)", alt:', r'image("\1", width: 72%, alt:', text)

# pandoc wraps every table in a figure, which cannot continue on the next page
pattern = re.compile(r"#figure\(\n  align\(center\)\[#table\(\n    columns: (\d+),\n    align: \((.*?)\),\n"
                     r"(?P<body>.*?)\n  \)\]\n  , kind: table\n  \)", re.S)
seen = [0]

def table(match):
    count = int(match.group(1))
    share = widths[seen[0]] if seen[0] < len(widths) else []
    seen[0] += 1
    if len(share) != count:
        share = [max(6, round(100 / count))] * count
    body = match.group("body")
    body = body.replace("\n    table.hline(),", "\n    table.hline(stroke: table-rule),", 1)
    body = body.replace("    table.header(", "    table.hline(stroke: table-rule),\n    table.header(", 1)
    columns = ", ".join("%d%%" % part for part in share)
    return ("#block(breakable: true, above: 0.9em, below: 1.1em)[\n#table(\n    columns: (" + columns + "),\n"
            "    align: (" + ", ".join(["left"] * count) + ",),\n" + body.rstrip() + "\n"
            "    table.hline(stroke: table-rule),\n  )\n]")

text, tables = pattern.subn(table, text)

# long addresses and paths get invisible places where a line may break
ZERO = "\u200b"

def breakable(token):
    if len(token) <= 22:
        return token
    pieces = []
    for piece in re.split(r"(/)", token):
        if piece == "/":
            pieces.append("/" + ZERO)
            continue
        while len(piece) > 32:
            pieces.append(piece[:16] + ZERO)
            piece = piece[16:]
        pieces.append(piece)
    return "".join(pieces)

def spaced(text_line):
    return " ".join(breakable(token) for token in text_line.split(" "))

text, spans = re.subn(r"`([^`\n]+)`", lambda m: "`" + spaced(m.group(1)) + "`", text)
text, links = re.subn(r"#link\(\"([^\"]+)\"\)\[([^\]]*)\]",
                      lambda m: '#link("' + m.group(1) + '")[' + spaced(m.group(2)) + "]", text)
text, bare = re.subn(r"#link\(\"([^\"]+)\"\)(?!\[)",
                     lambda m: '#link("' + m.group(1) + '")[' + spaced(m.group(1)) + "]", text)
open(source, "w", encoding="utf-8").write(text)
print("typeset: %d tables, %d code spans, %d links" % (tables, spans, links + bare))
PYTHON
)
python3 -c "$FIX" build/report.typ build/report-tables.json

typst compile --root . build/report.typ "$out"
echo "$out"
