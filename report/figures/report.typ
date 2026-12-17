// Template for the PDF of the report: pandoc writes typst with it, typst compiles the result.
//   report/make-pdf.sh            (does the three steps: prepare, pandoc, typst)
// The Markdown of the report stays as it is on GitHub. What is specific to print is
// done by the script: a title page from the header, captions with numbers, column
// widths for the tables, and tables that may continue on the next page.
#set document(
  title: [$title$],
  author: AUTHORS-LIST,
)

// first page: the title block, without a page number
#set page(
  paper: "a4",
  margin: (top: 2.4cm, bottom: 2.3cm, left: 2.3cm, right: 2.1cm),
  numbering: none,
)
#set text(font: ("DejaVu Sans",), size: 10pt, lang: "en", hyphenate: true)
#set par(justify: true, leading: 0.66em, spacing: 0.85em)
#set list(indent: 1.1em, body-indent: 0.5em, spacing: 0.6em)
#set enum(indent: 1.5em, body-indent: 0.5em, spacing: 0.6em)
// lists stay ragged on the right: a justified line with a long address in it gets wide gaps
#show list: set par(justify: false)
#show enum: set par(justify: false)
#show raw: set text(font: "DejaVu Sans Mono", size: 8.6pt, hyphenate: false)
#show raw.where(block: false): box.with(
  fill: luma(236), inset: (x: 2.4pt, y: 0pt), outset: (y: 2.6pt), radius: 2pt,
)
#show raw.where(block: true): it => block(
  fill: luma(246), inset: 9pt, radius: 3pt, width: 100%, breakable: true, it,
)
#show link: set text(fill: rgb("#1a5d9e"))

// headings: the report numbers them by hand
#set heading(numbering: none)
#show heading.where(level: 1): set text(size: 14.5pt, weight: "bold")
#show heading.where(level: 1): it => block(above: 1.7em, below: 0.9em, breakable: false, it)
#show heading.where(level: 2): set text(size: 11.5pt, weight: "bold")
#show heading.where(level: 2): it => block(above: 1.3em, below: 0.6em, breakable: false, it)
#show heading.where(outlined: true): set heading(bookmarked: true)

// figures: numbered captions below the picture
#set figure(gap: 0.6em)
#show figure.where(kind: image): set figure.caption(position: bottom)
#show figure.caption: it => block(above: 0.2em)[
  #set text(size: 8.8pt)
  #set par(justify: false, leading: 0.6em)
  #set align(left)
  #text(weight: "bold")[#it.supplement #context it.counter.display(it.numbering):]
  #h(0.35em)
  #it.body
]

// tables: rules above and below the header and at the end, no vertical lines
#set table(
  inset: (x: 5pt, y: 3.6pt),
  fill: (x, y) => if y == 0 { luma(236) },
)
#show table: set text(size: 8.6pt)
#show table: set par(justify: false, leading: 0.54em)
#let table-rule = 0.7pt + rgb("#333333")

// the table of contents
#set outline(title: [Contents], indent: auto)
#show outline: set text(size: 9.6pt)
#show outline.entry.where(level: 1): set block(above: 0.5em)

// ---- title page ------------------------------------------------------------------
// REPOSITORY-URL and AUTHORS-LIST are replaced in the third step of report/make-pdf.sh,
// because template variables would arrive escaped for typst text and not as strings.
#align(center + horizon)[
  #block(width: 100%)[
    #set par(justify: false)
    #text(size: 21pt, weight: "bold")[$title$]
    #v(1.1em)
    #text(size: 11.5pt)[$course$]
    #v(0.45em)
    #text(size: 11pt, style: "italic", weight: "bold")[$topic$]
    #v(2.6em)
    #text(size: 12pt)[$for(author)$$author$$sep$ · $endfor$]
    #v(2.4em)
    #text(size: 10.5pt)[Repository: #link("REPOSITORY-URL")[#text(fill: rgb("#1a5d9e"))[REPOSITORY-URL]]]
    #v(0.6em)
    #text(size: 10.5pt)[$date$]
  ]
]

#pagebreak()
#counter(page).update(1)
#set page(numbering: "1")

$if(toc)$
#outline(depth: $toc-depth$)
#v(0.5em)
$endif$

$body$
