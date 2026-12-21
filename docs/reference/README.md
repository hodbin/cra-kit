# Reference documents

These are the only sources from which cra-kit takes CRA requirements. Every
questionnaire item and report line cites an Article or Annex point in them.

| File | Document | Source |
|---|---|---|
| `cra-regulation-2024-2847-en.pdf` | Regulation (EU) 2024/2847 (Cyber Resilience Act), OJ L, 2024/2847, 20.11.2024. **Authoritative copy.** | Publications Office Cellar, PDF/A manifestation: `https://publications.europa.eu/resource/cellar/21b7d4eb-a6e2-11ef-85f0-01aa75ed71a1.0006.01/DOC_1` |
| `cra-regulation-2024-2847-en.xhtml` | Same act, XHTML manifestation (machine-readable, element ids per Article/Annex) | `https://publications.europa.eu/resource/cellar/21b7d4eb-a6e2-11ef-85f0-01aa75ed71a1.0006.03/DOC_1` (resolved from `https://publications.europa.eu/resource/celex/32024R2847`) |
| `cra-annex-I-en.md` | Annex I: Essential cybersecurity requirements (verbatim extract) | from the XHTML above |
| `cra-annex-II-en.md` | Annex II: Information and instructions to the user (verbatim extract) | from the XHTML above |
| `cra-annex-VII-en.md` | Annex VII: Content of the technical documentation (verbatim extract) | from the XHTML above |
| `commission-guidance-C-2026-6013-en.pdf` | Communication from the Commission: Commission guidance on the application of Regulation (EU) 2024/2847 (Cyber Resilience Act), C/2026/6013, OJ C, 17.11.2026 | `https://publications.europa.eu/resource/cellar/dcbc848b-e227-11f1-aefc-01aa75ed71a1.0006.01/DOC_1` |
| `commission-guidance-C-2026-6013-en.txt` | Plain-text extraction of the guidance PDF (`pdftotext`, default mode), so tests can check guidance quotes without PDF tools. The PDF is authoritative. | from the PDF above |
| `implementing-regulation-2025-2392-en.pdf` | Commission Implementing Regulation (EU) 2025/2392 of 28 November 2025 on the technical description of the categories of important and critical products with digital elements (Art. 7(4) CRA), OJ L, 2025/2392, 1.12.2025. Per its Article 2, its Annex I describes the CRA Annex III categories and its Annex II the CRA Annex IV categories. | `https://publications.europa.eu/resource/cellar/2d4a6388-ce5f-11f0-8da2-01aa75ed71a1.0006.01/DOC_1` (resolved from `https://publications.europa.eu/resource/celex/32025R2392`) |
| `implementing-regulation-2025-2392-en.xhtml` | Same act, XHTML | `https://publications.europa.eu/resource/cellar/2d4a6388-ce5f-11f0-8da2-01aa75ed71a1.0006.03/DOC_1` |
| `cra-corrigendum-2024-90780-en.pdf` | Corrigendum, OJ L, 2024/90780, 5.12.2024: title of the Regulation | `https://publications.europa.eu/resource/cellar/a392ab1c-b2a9-11ef-acb1-01aa75ed71a1.0001.01/DOC_1` (CELEX `32024R2847R(01)`) |
| `cra-corrigendum-2025-90555-en.pdf` | Corrigendum, OJ L, 2025/90555, 2.7.2025: Article 64(10), introductory wording ("paragraphs 3 to 9" reads "paragraphs 2 to 9") | `https://publications.europa.eu/resource/cellar/696c22ec-56e1-11f0-a9d0-01aa75ed71a1.0006.01/DOC_1` (CELEX `32024R2847R(02)`) |

Retrieved 2026-12-14 (all files). EUR-Lex (`eur-lex.europa.eu`) answers automated clients
with a bot challenge, so the files were taken from the Publications Office
Cellar, which serves the same OJ manifestations EUR-Lex links to.

The annex extracts were produced with `tools/extract_annex.py` from the XHTML and checked
paragraph by paragraph against the PDF text; the only differences are the PDF's
page headers and footers. If an extract and the PDF ever disagree, the PDF wins.

The texts are English only: the EU does not publish an official Turkish
version. Turkish user-facing text in cra-kit is a translation, not a source.

Integrity: `sha256sum -c SHA256SUMS`.

## Corrigenda
`cra-regulation-2024-2847-en.pdf` is the text as published on 20.11.2024.
Read it together with the English corrigenda above; neither touches
Annexes I, II or VII. A third corrigendum, OJ L, 2025/90828 (CELEX
`32024R2847R(03)`), has no English language version in the Cellar (HTTP 404
for English on 2026-12-14); search results describe it as correcting the
Spanish text of Article 67 only.

## Not included
- Delegated acts and other implementing acts under the CRA, and harmonised
  standards. Ask before relying on anything not in this folder.
