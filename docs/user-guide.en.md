# cra-kit user guide

cra-kit helps a firmware team collect evidence for the EU Cyber Resilience Act
(Regulation (EU) 2024/2847). It builds a software bill of materials (SBOM), looks
up known vulnerability records for its components, walks through a questionnaire
whose every question cites the Regulation, and writes a report.

**What it does not do.** It gives no legal advice and never states that a product
meets the Regulation. It records which evidence you reference and where evidence
is missing. It does not read or judge the documents you reference.

## 1. Install

Ubuntu 24.04, Python 3.11 or newer, git.

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e .            # add '.[pdf]' for PDF reports (needs the system Pango library)
```

Messages are in English or Turkish: `export CRA_KIT_LANG=tr`.

## 2. Two files in your project

`cra-kit.yaml` (required):

```yaml
product:
  name: sample-sensor
  version: "1.0.0"
  manufacturer: Example Devices Ltd.
```

`cra-kit init <project>` writes both files for you: it asks for the product
details and lists directories that look like third-party code (under
`third_party`, `vendor`, `Middlewares` and similar) as candidates to confirm,
complete or delete. It never changes a file that already exists.

```sh
cra-kit init . --name sample-sensor --product-version 1.0.0 --manufacturer "Example Devices Ltd."
```

`cra-components.yaml` (optional): third-party code cra-kit cannot detect, and
corrections to what it detects. Libraries in embedded C are usually copied in as
source, so this file is often where most components come from.

```yaml
schema_version: 0
components:
  - name: cJSON                 # required
    version: "1.7.18"           # quote it: YAML reads 1.10 as 1.1
    path: src/third_party/cjson # directory in the project; links the entry to build evidence
    license: MIT                # SPDX expression; LicenseRef-<name> for other licences
    supplier: "Organization: Dave Gamble"
    download_location: https://github.com/DaveGamble/cJSON
    purl: pkg:github/DaveGamble/cJSON@v1.7.18
    comment: Copied in 2023, unmodified.
```

An entry with the same name as a detected component, or whose `path` contains
it, replaces the detected values. A component without version or identifier is
still listed, as "unknown" and "not matched". Leave `purl` out for code that is
not public: a `purl` you declare is treated as public and its repository
address is sent to OSV (see section 5).

## 3. Prepare the build, then `cra-kit sbom`

cra-kit never runs your build and never touches the network here. It reads what
the build tools wrote.

**Zephyr** (3.7 LTS and 4.x):

```sh
# prj.conf: CONFIG_BUILD_OUTPUT_META=y
west spdx --init -d build          # before the build
west build -b <board> -d build .
west spdx -d build --analyze-includes
cra-kit sbom . -o product.spdx.json
```

- The application must be a git repository, and the Zephyr checkout must carry
  its release tag; otherwise Zephyr gets no version or identifier.
- `--analyze-includes` makes header-only modules (CMSIS, HALs) appear.
- Only modules of which the build used at least one file are listed.
- Without `build/spdx`, give `west manifest --resolve > west-resolved.yml`: every
  manifest project is then listed as "declared, not verified".

**CMake (for example FreeRTOS):**

```sh
mkdir -p build/.cmake/api/v1/query && touch build/.cmake/api/v1/query/codemodel-v2
cmake -S . -B build
cra-kit sbom . -o product.spdx.json
```

cra-kit finds git submodules and copies of the libraries it knows by their
version macro (FreeRTOS-Kernel, lwIP, CMSIS-Core, STM32F4 HAL). A component is
"built" when one of its files belongs to an executable target. Code fetched at
configure time (FetchContent) is reported in a warning; declare it in
`cra-components.yaml`.

**Makefile projects:** there is no build information to read. Submodules and
known libraries are found; declare everything else in `cra-components.yaml`.

The SBOM is SPDX 2.3 JSON. `tools/validate-spdx.sh product.spdx.json` checks it
with the official SPDX validator (needs Java). For tools that read CycloneDX,
the same content can be written as CycloneDX 1.6 JSON; the later steps of
cra-kit read the SPDX file.

```sh
cra-kit sbom . --format cyclonedx -o product.cdx.json
```

## 4. `cra-kit vulns`

```sh
cra-kit vulns product.spdx.json --dry-run   # shows what would be sent; sends nothing
cra-kit vulns product.spdx.json             # writes product.vulns.json
cra-kit vulns product.spdx.json --offline   # only the local cache (~/.cache/cra-kit)
```

Per component you get one of:

| Status | Meaning |
|---|---|
| records listed | NVD or OSV list records for this identifier. Whether each applies to your product, and is exploitable, is for you to assess. |
| no records | NVD knows the identifier and lists nothing. This is not proof that there are no vulnerabilities. |
| not matched | No identifier could be queried (no CPE, CPE unknown to NVD, no public repository). |
| incomplete | Only part of the lookup could be done. |

Without an NVD API key the lookup waits six seconds between NVD requests (two
per component). With a key in `CRA_KIT_NVD_API_KEY` it is ten times faster.
Answers are cached for 24 hours (`--max-age`).

### Recording your assessment: `cra-kit triage`

A lookup can list dozens of records for one component. `cra-kit triage` keeps
your decision for each of them in `cra-triage.yaml`:

```sh
cra-kit triage product.vulns.json --triage cra-triage.yaml    # adds an entry per listed record
cra-kit triage product.vulns.json --triage cra-triage.yaml --vex product.openvex.json
```

Edit the file: set `status` to `under_investigation`, `not_affected` (with a
`justification` or an `impact_statement`), `affected` (with an
`action_statement`) or `fixed`. Run the command again after a new lookup: new
records are added as `not_assessed`, your decisions are kept. `--vex` writes the
decided records as an OpenVEX 0.2.0 document (needs `author` in the file);
records nobody assessed are not exported. cra-kit records your decisions and
shows them in the report as your statements; it does not make or check them.

## 5. What leaves your machine

Only `cra-kit vulns` uses the network, and only for:

- **NVD:** CPE names (public product identifiers such as `cpe:2.3:o:zephyrproject:zephyr:3.7.2`).
- **OSV:** the repository address and release tag of repositories known to be
  public: those you or a Zephyr `module.yml` declared, and a reviewed list of
  upstream projects. A repository address cra-kit derived itself (your own
  submodule, a private Zephyr fork) is never sent.
- **EUVD:** two public lists are downloaded; nothing about your product is sent.

Never sent: source code, file paths, component names as search text, commit ids,
your product or company name. `--dry-run` shows the exact list.

## 6. `cra-kit assess`

```sh
cra-kit assess -i --answers answers.yaml     # interactive; stop and resume any time
cra-kit assess --answers answers.yaml        # writes answers.assessment.json
```

Each question shows the Article or Annex point it rests on and a quote of the
official English text. You answer with an evidence status (documented, partial,
none, unknown) and name the document that is the evidence. "Not applicable" is
offered only where the Regulation's text is conditional, and needs a reason.
The scope questions record your statements; cra-kit concludes nothing from them.

## 7. `cra-kit report`

```sh
cra-kit report --sbom product.spdx.json --vulns product.vulns.json \
  --assessment answers.assessment.json --triage cra-triage.yaml --pdf -o report/
```

Writes the report in English and Turkish as Markdown and HTML, and PDF with
`--pdf`. It lists your statements, the evidence and the gaps per provision, all
components and all vulnerability records with the date the data was retrieved,
and next to each record your triage decision when `--triage` is given.
It warns when the three inputs do not describe the same product or SBOM.

## 8. Limits to keep in mind

- Components are found from build metadata and a small table of known libraries;
  anything else must be declared. cra-kit does not analyse binaries.
- Vulnerability records are matched by identifier and version only. Fixes that a
  vendor back-ported, or code you do not build, are not taken into account.
- The questionnaire covers the manufacturer's obligations in Articles 13, 14, 28,
  30, 31 and 32 and Annexes I, II and VII. Obligations of importers and
  distributors are not covered.
- The Turkish question texts are translations; the English quotes are the
  official text.
