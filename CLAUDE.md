# cra-kit

Command-line toolkit that helps small device manufacturers (5–50 person
firmware teams, not security specialists) prepare evidence for the EU Cyber
Resilience Act, Regulation (EU) 2024/2847 ("CRA").

Commands (MVP):

| Command | Milestone | What it does |
|---|---|---|
| `cra-kit init <project>` | M8 | Writes cra-kit.yaml and a cra-components.yaml with third-party candidates |
| `cra-kit sbom <project>` | M1, M2, M9 | Builds an SBOM (SPDX 2.3 JSON; CycloneDX 1.6 with `--format cyclonedx`) from a firmware project |
| `cra-kit vulns <sbom>` | M3 | Lists known vulnerability records for SBOM components (NVD by CPE, OSV by repo + tag, EUVD enrichment) |
| `cra-kit triage <vulns>` | M7 | Keeps the manufacturer's decision per listed record (cra-triage.yaml); OpenVEX export |
| `cra-kit assess` | M4 | Scope and gap questionnaire defined in YAML (interactive or from file) |
| `cra-kit report` | M5 | Turns the three outputs into one report, tr and en, Markdown and PDF |

Out of scope: web UI, binary analysis, multi-product dashboard, automatic
notification to authorities, user accounts, databases.

## Hard rules

1. **No legal interpretation.** Requirements come only from the official texts
   in `docs/reference/` (see its README). Every questionnaire item and report
   line carries its source Article or Annex point (e.g. `Annex I, Part II(1)`).
   If something is not in those texts, do not invent it: ask the user.
2. **The report never says "compliant".** It says which evidence exists and
   which does not. Every report carries a "this is not legal advice" notice.
3. **Customer source code never leaves the machine.** Only public upstream
   identifiers may be sent out: CPEs (from module.yml, cra-components.yaml or
   the reviewed table) and, to OSV, repository URL + release tag of
   repositories known to be public (declared identities, or
   `vulns/public_repos.py`). A repository cra-kit or west derived from a git
   remote (a customer's private submodule, a private Zephyr fork) is never
   sent. No commit ids, names, keyword searches or paths. Credentials in git
   URLs never reach the SBOM. `vulns --dry-run` shows what would be sent;
   `--offline` mode and a local cache exist.
4. **No network in tests.** OSV/NVD responses come from recorded files.
   `tests/conftest.py` makes any socket connection fail.
5. **Test first.** Fixture projects live in `tests/fixtures/`, hand-written
   expected outputs in `tests/expected/`. Expected outputs are never generated
   by cra-kit itself.
6. **The SBOM gate is the official SPDX validator** (`spdx/tools-java`,
   `Verify`), run in CI. Its result is the acceptance criterion, not our own
   judgement.
7. **Unmatched components are shown, never hidden.** Every component carries
   an explicit identity/match status.
8. Code, comments and commit messages in English. User-facing text in
   Turkish and English (`src/cra_kit/i18n/`).
9. Small commits. Run the tests at the end of every step and show the output.
   Bad user input ends in one clear message and exit code 1, never a
   traceback (`cli.user_errors`, `tests/test_robustness.py`).
10. Stack: Python 3.11+, Typer, spdx-tools, PyYAML, Jinja2, pytest, ruff;
    optional WeasyPrint for PDF (`cra-kit[pdf]`). Ask the user,
    with reasons, before changing any of these or adding a runtime dependency.
11. Work milestone by milestone. Stop at the end of each one; the user decides
    when the next one starts.

## Architecture

```
src/cra_kit/
  cli.py            Typer app; one subcommand per command
  model.py          Product, Component, Identity: neutral internal model
  config.py         cra-kit.yaml (product name, version, manufacturer)
  naming.py         safe file names from product names
  detect/           project directory -> list[Component]
    __init__.py     project type detection and dispatch
    zephyr.py       resolved west manifest + `west spdx` output
    cmake.py        CMake File API reply (build evidence) + sources.py
    make.py         Makefile projects: sources.py only, no build evidence
    sources.py      git submodules (gitmodules.py) + copies of known libraries
    manifest.py     cra-components.yaml (first-class input for all types)
    merge.py        how cra-components.yaml entries combine with detection
    spdx_tagvalue.py  minimal reader for `west spdx` tag-value files (spdx-tools'
                    full parser takes seconds per hundred files)
  identity/purl.py  PURL derivation
  identity/cpe.py   reviewed CPE table (FreeRTOS, lwIP, cJSON), checked against the
                    NVD CPE dictionary (evidence: tests/data/nvd-cpe-evidence/)
  identity/known.py reviewed table of libraries whose version file cra-kit reads
                    (FreeRTOS-Kernel, lwIP, CMSIS-Core, STM32F4 HAL)
  sbom/spdx.py      internal model -> spdx-tools Document -> JSON
  sbom/cyclonedx.py internal model -> CycloneDX 1.6 JSON (same input checks)
  detect/candidates.py  directories that look like third-party code (`init`)
  triage/file.py    cra-triage.yaml: load, validate, sync with a lookup, apply
  triage/openvex.py OpenVEX 0.2.0 export of decided records
  vulns/            `cra-kit vulns`
    fetch.py        the only network code: urllib + one-JSON-file-per-request cache,
                    --offline, NVD rate limit; records what would leave the machine
    sbom_input.py   SPDX JSON -> targets (name, version, PURL, CPE, usage)
    nvd.py          CPE dictionary check, then cpeName; NVD notice text
    osv.py          GIT ecosystem: public repo URL (as written + lower case) + tag
    euvd.py         EUVD id mapping and KEV dumps (enrichment only)
    model.py, run.py  per-source results, component status, output JSON
  assess/           `cra-kit assess`
    questionnaire.yaml  questions with citations (source, ref, element, verbatim
                    quote) and en/tr text; package data; `approved: false` = draft
    questionnaire.py  loading and structural checks
    engine.py       answers file -> assessment (evidence states, gaps)
    interactive.py  resumable prompts; saves after every answer
  i18n/{en,tr}.yaml user-facing messages
schemas/            JSON Schema of cra-components.yaml (validated in code; the
                    questionnaire is checked in code and tests).
docs/user-guide.{en,tr}.md  user guide; a test checks its commands exist
docs/reference/     official texts; the only source of requirements
tests/
  conftest.py       network guard
  fixtures/<name>/  sample projects, laid out like a customer project
  expected/<name>/  hand-written expected outputs
tools/              helper scripts (fixture regeneration, validator download)
```

Flow: `detect` produces `Component`s from files on disk only; `identity`
attaches PURLs; `sbom` serialises. Detectors never run builds and never touch
the network. Running `west` is optional and never used in tests.

### Inputs read for a Zephyr project
- A project is Zephyr when it has `west.yml` or `west-resolved.yml`, or
  `<build>/spdx/zephyr.spdx`, or its CMakeLists.txt calls
  `find_package(Zephyr ...)` (workspace and freestanding applications have
  no west.yml of their own).
- `cra-kit.yaml` (required): product name, version, manufacturer.
- `west spdx` output (`<build>/spdx/*.spdx`, SPDX 2.3 tag-value); default
  build dir `build/`, or `--build-dir`. When present, only modules with at
  least one compiled file are listed, with identity from `modules-deps.spdx`.
  Supported: Zephyr 3.7 LTS (fixture pin: v3.7.2) and 4.x. The customer build
  needs `CONFIG_BUILD_OUTPUT_META=y`, `west spdx --init` before `west build`,
  the application to be a git repository (3.7 meta output fails otherwise),
  and the Zephyr checkout to carry its release tag (else Zephyr gets no
  version, PURL or CPE). On 4.x, SPDX 2.3 is the default; SPDX 3.x output
  (`--spdx-version 3.1`) is rejected with an error.
  Zephyr 3.7 writes its own PURL as `pkg:github.com/...`; cra-kit corrects
  the type to `github`. A PURL that names the repository the code was
  fetched from is what west derives itself: identity source `derived`. Only
  a PURL naming another repository (module.yml mapping a fork to its
  upstream) counts as declared (`west-spdx`).
  Customers run `west spdx --analyze-includes` so that header-only modules
  (e.g. CMSIS) have files and are listed; output without any header file
  triggers a warning.
- Resolved west manifest, used only when there is no build output:
  `west-resolved.yml` in the project directory, or `--west-manifest <file>`
  (produced with `west manifest --resolve`). Every project is then listed
  with status "declared in manifest, usage not verified".
- `cra-components.yaml` (optional): components west cannot see (vendored code)
  and identity overrides.

### Inputs read for a CMake project (e.g. FreeRTOS)
- `cra-kit.yaml`, `cra-components.yaml` as above.
- CMake File API reply in `<build>/.cmake/api/v1/reply/` (default build dir
  `build/`, or `--build-dir`). The customer creates
  `<build>/.cmake/api/v1/query/codemodel-v2` before running cmake. A file is
  built when it belongs to an executable target or to a target it depends on.
  Generated sources (`isGenerated`, e.g. object files of OBJECT libraries)
  are ignored. Without a reply nothing is marked built (warning).
- `.gitmodules`: submodule version is the tag at the submodule checkout, else
  the gitlink commit in the superproject index, else the version file of a
  known library (exported trees). Only local git commands are run.
- Copies of known libraries (`identity/known.py`) found anywhere in the tree
  (except `build/`), reported only when the version macro is present; their
  PURL is `pkg:generic/<name>@<version>` (no upstream URL is known). Parsers
  are tested against real upstream lines in `tests/data/upstream-version-lines/`.
- Built files outside the source tree or under the build directory
  (generated code, FetchContent) cannot be attributed: a warning lists their
  directories so the user can declare them.

### Inputs read for a Makefile project
Same as CMake without build evidence: Makefiles have no machine-readable
build model, so cra-components.yaml carries most of the information.

### cra-components.yaml and detection
An entry matches a detected component with the same name, or whose directory
lies inside the entry's `path`; each detected component goes to its most
specific matching entry. Entries never match each other, so their order does
not matter and none is lost. The entry's values win and detected values fill
gaps. A detected PURL/CPE is dropped if the entry declares a different
version without giving its own identity. An entry covering several detected
components keeps them all and warns. Schema:
`schemas/cra-components.schema.json` (validated in code, no jsonschema).

### Component identity (PURL/CPE strategy)
Priority: explicit identifier (cra-components.yaml or Zephyr `module.yml`
`security.external-references`) > derived PURL > none.
Derived PURL for git sources: `pkg:github/<owner>/<repo>@<version>` (same for
gitlab, bitbucket), otherwise `pkg:generic/<name>@<version>?vcs_url=...`.
Version is the release tag when the pinned revision is a tag, otherwise the
commit id. CPE only from a reviewed mapping table, never guessed.

### Vulnerability lookup (M3)
Evidence from the real APIs (December 2026) set the design; it changed the
originally planned order "OSV, then NVD":
- NVD by `cpeName` is the main matcher for embedded C (Zephyr 3.7.2: 61 CVEs).
  NVD answers an unknown CPE with "200, 0 results", so the CPE API is asked
  first; a missing CPE gives status `cpe-not-in-dictionary`.
- OSV only via the GIT ecosystem (repo URL + release tag). OSV purl queries
  return nothing for pkg:github/generic; URL matching is case-sensitive, so
  both the written and the lower-case URL are sent. Commit queries are not
  sent (rule 3). OSV answered 0 for Zephyr 3.7.2 and mbed TLS 3.6.5.
- EUVD has no CPE/PURL lookup (product fields are often "n/a"): only the
  CVE-to-EUVD mapping and the KEV dump are downloaded (no component data sent).
- Component status: `listed` (records exist; applicability is the
  manufacturer's call, guidance point 235), `no-records` (NVD ran with a
  dictionary CPE and every source that ran found nothing; never shown as "no
  vulnerabilities"; an OSV zero alone is not enough, since OSV also answers 0
  for mbed TLS 2.28.0, which NVD lists 16 CVEs for), `unmatched` (no query
  possible), `incomplete` (otherwise). Reason codes say why.
- SBOM comments carry `cra-kit:identity-source` (read back by `vulns` for
  rule 3) and `cra-kit:cpe-source=table` when the CPE came from the table.
- Never sent: names, keyword searches, private hosts, commit ids, paths.
- Transient failures (403, 429, 5xx, network errors) are retried twice with
  a pause. A component with records but a failed source keeps status
  `listed` with `lookup_complete: false` (summary `listed_incomplete`).
- Tests and CI use `tests/data/vuln-cache/` with `--offline`; refresh with
  `tools/regen-vuln-recordings.sh <dir>` (EUVD dumps trimmed, documented).
- Output carries the NVD notice and OSV licence note (M5 needs attribution).

### Questionnaire (M4)
- Every question, checklist item and choice option cites the regulation (or
  IR 2025/2392) with a verbatim English quote; `tests/test_questionnaire_citations.py`
  checks each quote against the cited element in `docs/reference/` and that
  every Annex I, II and VII point and every Annex III/IV category is covered.
  Guidance is only `see_also`. Element ids: `NNN.PPP` for article paragraphs,
  `art_N`, `anx_N`; guidance `point N` or `section X.Y`.
- Answers are evidence states (documented / partial / none / not_applicable /
  unknown) with evidence references; "not applicable" only where the cited
  text is conditional, always with a justification (Art. 13(4)).
- Scope answers record the manufacturer's statements; cra-kit concludes
  nothing from them and never skips questions.
- English quotes are the official text; Turkish wording is a translation.
  Turkish terms (owner's choice, enforced by a test): "Ek" for Annex,
  "Bölüm" for Part.
- Every Article 13 and 14 paragraph is asked about, except those addressed
  to the Commission (`not_asked`: 13(24), 14(9), 14(10)).
- cra-kit's own hints (what output can serve as evidence) live in
  `tool_note`, never in the question text, and are labelled as not from the
  Regulation.
- Wording approval: set `approved: true` per question after the user approves
  it, then regenerate `docs/questionnaire-review.md`
  (`python3 tools/questionnaire_review.py`; a test checks it is current).

### Report (M5)
- `cra-kit report --sbom --vulns --assessment [--pdf] -o DIR` writes the report
  in English and Turkish, as Markdown and HTML, and PDF with `cra-kit[pdf]`
  (WeasyPrint 70.0, optional; chosen by the owner). One template per format
  (`report/templates/`), all wording from the i18n catalogs (`r_*` keys).
- Citations come from the questionnaire (already verified); the SBOM section
  cites D1 (Annex I, Part II(1)), the vulnerability section C2/2a.
- Banners: not-legal-advice notice, draft questionnaire, input mismatches
  (SBOM hash, product), changed questionnaire, NVD notice. Missing inputs
  are stated, never silently dropped; all components and records are listed.
- Evidence is "referenced by the manufacturer", records are "listed by
  NVD/OSV", never "affected" or "compliant".
- The vulnerability section states when the data was retrieved (a lookup may
  run offline on an old cache).
- Rendering fetches nothing (WeasyPrint `url_fetcher` refuses all but data:).
- OSV records are credited by id prefix (`report/osv_sources.yaml`, evidence
  in `tests/data/osv-attribution/`); unknown prefixes say "licence not
  determined".
- Turkish report: "Madde", "Ek", "Bölüm" in citations; the report's own
  appendices are "Rapor eki" so they do not collide with the Regulation's Ek.

### Triage and VEX (M7)
- One decision per (component, record id) in `cra-triage.yaml`. Statuses and
  justifications are OpenVEX 0.2.0's, plus `not_assessed`. Required fields
  follow the OpenVEX spec: `not_affected` needs `justification` or
  `impact_statement`; `affected` needs `action_statement`.
- `cra-kit triage` adds `not_assessed` entries for new records and never
  drops a decision; decisions for records no longer listed are kept and
  reported. `info` (summary, CVSS, URL) is written for the reader only.
- cra-kit never makes or checks a decision. Report wording: "stated by the
  manufacturer: ...". `not_assessed` is never exported to OpenVEX
  (exporting it as `under_investigation` would be a statement nobody made).
- Official schemas for output checks are in `tests/data/schemas/` (OpenVEX,
  CycloneDX 1.6); `jsonschema` is a dev dependency only.

### init (M8) and CycloneDX (M9)
- `init` guesses nothing about a candidate (no version, no origin) and never
  changes an existing file.
- CycloneDX is an export; `vulns` and `report` read the SPDX file.

### Determinism
`SOURCE_DATE_EPOCH` sets the SPDX `created` time. `documentNamespace` is
derived from product name, version and a hash of the inputs, not a random UUID.

## Commands

```sh
python3.11 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest                       # all tests, no network
ruff check . && ruff format --check .
cra-kit sbom tests/fixtures/zephyr-sample -o /tmp/sbom.spdx.json
tools/validate-spdx.sh /tmp/sbom.spdx.json   # official validator (tools-java 2.0.7, pinned)
```

Report: `cra-kit report --sbom S --vulns V --assessment A --pdf -o out/`
(PDF needs `pip install -e '.[pdf]'`)

Questionnaire: `cra-kit assess -i` (interactive, resumable) or
`cra-kit assess --answers tests/data/assess/sample-answers.yaml`

Vulnerability lookup with the recorded answers (no network):
`cra-kit vulns out.spdx.json --offline --cache-dir tests/data/vuln-cache`

Regenerating recorded tool outputs (see each script's header):
`tools/regen-zephyr-fixture.sh <dir>` (needs network, host gcc, dtc) and
`tools/regen-cmake-fixture.sh freertos-cmake-sample <dir>` (needs cmake, ninja),
`tools/regen-vuln-recordings.sh <dir>` (needs api.osv.dev, services.nvd.nist.gov,
euvdservices.enisa.europa.eu; optional `CRA_KIT_NVD_API_KEY`).

## Milestones
- M1: skeleton, three fixtures, `sbom` for Zephyr, SPDX validation, CI.
- M2: CMake/FreeRTOS and bare-metal support, full `cra-components.yaml` schema.
- M3: `vulns` (NVD by CPE, OSV by repo + tag, EUVD enrichment), cache, `--offline`.
- M4: `assess`: questionnaire (47 questions, draft wording), each tied to a
  source Article/Annex point; the user approves question wording.
- M5: `report`: tr and en, Markdown, HTML and PDF (WeasyPrint, optional).
- M6 (review): hardening found by a critical review and a real FreeRTOS
  build; user guide; `vulns --dry-run`.
- M7: `triage` and OpenVEX export. M8: `init`. M9: CycloneDX 1.6 output.

Decided: the report's own appendices are "Rapor eki"; one report file per
language; approval is per question (its items and options included); scope
answers never skip questions; a declared version wins over a version macro;
known libraries without an upstream URL keep a generic PURL.

Open: the owner's approval of the question wording (all questions are
`approved: false`). Deferred by the user: FetchContent support. CPE table
(FreeRTOS, lwIP, cJSON) approved.
