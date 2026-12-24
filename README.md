# cra-kit

Evidence toolkit for the EU Cyber Resilience Act (Regulation (EU) 2024/2847),
for small firmware teams (Zephyr, CMake/FreeRTOS, Makefile projects).

```sh
cra-kit init <project>                           # starting files, third-party candidates
cra-kit sbom <project> -o product.spdx.json      # SBOM (SPDX 2.3 JSON; --format cyclonedx)
cra-kit vulns product.spdx.json                  # known vulnerability records (NVD, OSV, EUVD)
cra-kit triage product.vulns.json                # your decision per record; OpenVEX export
cra-kit assess -i --answers answers.yaml         # questionnaire; every question cites the Regulation
cra-kit report --sbom … --vulns … --assessment … --pdf -o report/   # report, English and Turkish
```

cra-kit does not give legal advice and never states that a product is
compliant. It lists which evidence exists and which does not.

- User guide: [English](docs/user-guide.en.md), [Türkçe](docs/user-guide.tr.md)
- Questionnaire wording for review: [docs/questionnaire-review.md](docs/questionnaire-review.md)
- Official texts the requirements come from: [docs/reference/](docs/reference/README.md)
- Development rules and architecture: [CLAUDE.md](CLAUDE.md)
