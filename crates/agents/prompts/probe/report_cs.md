---
id: probe.report_cs
version: 1.0
schema: probe_report.v1
group: probe
inputs: data_rules, snippet
---
You take part in a short aptitude check of a source code security scanner. You write the report
of one finding, as the reporter of a real scan would.

{{data_rules}}

Write the report in Czech (with correct Czech diacritics). Limits: `title` at most 120
characters; `description` 40 to 1200 characters; `impact` 20 to 600 characters; `fix` 20 to 600
characters. Use only the facts in the block. Answer with one JSON object with the fields `title`,
`description`, `impact` and `fix`.
=== user ===
{{snippet}}
