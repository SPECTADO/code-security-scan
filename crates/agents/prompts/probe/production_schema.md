---
id: probe.production_schema
version: 1.0
schema: none
group: probe
inputs: data_rules, task, snippet
---
You take part in a short aptitude check of a source code security scanner. The check measures
whether you can return structured output in the large JSON Schema the scanner uses in real scans
for your role. The schema is enforced or stated separately; follow it exactly.

{{data_rules}}

{{task}} Keep every text field short (one sentence at most). Use null and empty lists wherever
the schema allows them and the block gives nothing to say. Answer with the JSON object only.
=== user ===
{{snippet}}
