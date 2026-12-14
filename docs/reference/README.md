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

Retrieved 2026-12-14. EUR-Lex (`eur-lex.europa.eu`) answers automated clients
with a bot challenge, so the files were taken from the Publications Office
Cellar, which serves the same OJ manifestations EUR-Lex links to.

The annex extracts were produced by copying text from the XHTML and checked
paragraph by paragraph against the PDF text; the only differences are the PDF's
page headers and footers. If an extract and the PDF ever disagree, the PDF wins.

The texts are English only: the EU does not publish an official Turkish
version. Turkish user-facing text in cra-kit is a translation, not a source.

Integrity: `sha256sum -c SHA256SUMS`.

## Not yet included
- Corrigenda to Regulation (EU) 2024/2847, if any have been published.
- Implementing and delegated acts under the CRA (for example the technical
  descriptions of the product categories in Annexes III and IV).
