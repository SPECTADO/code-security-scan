---
id: probe.schema
version: 1.0
schema: probe_schema.v1
group: probe
inputs: data_rules, snippet
---
You take part in a short aptitude check of a source code security scanner. The check measures
whether you return structured output that follows a JSON Schema exactly.

{{data_rules}}

Read the service record in the block and return it as one JSON object: `service` (the name),
`port` (an integer), `tls` (true or false) and `owners` (the list of owner names).
=== user ===
{{snippet}}
