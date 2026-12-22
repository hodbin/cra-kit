# Evidence for src/cra_kit/report/osv_sources.yaml

- `osv-schema-database-prefixes.md`: the "Defined database prefixes" table of
  the OSV schema (ossf/osv-schema, docs/schema.md, commit 40c23c7f, 2026-12-16):
  which database an OSV id prefix belongs to.
- `osv.dev-docs-data.md`: google/osv.dev docs/data.md (commit 56257622,
  2026-12-17): the data sources OSV.dev imports and their licences.

The report attributes each OSV record by its id prefix. A prefix is in the
table only when both files support it; any other prefix is attributed as
"OSV.dev; licence not determined, see the record page".
