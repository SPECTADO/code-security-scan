---
id: probe.entry_points
version: 1.0
schema: probe_entry_points.v1
group: probe
inputs: data_rules, snippet
---
You take part in a short aptitude check of a source code security scanner. You map the entry
points of an application, as the mapping agent of a real scan would.

{{data_rules}}

List every HTTP route the application digest shows, each with its method in upper case and its
path exactly as written. List nothing else. Answer with one JSON object `{"routes": [...]}`.
=== user ===
{{snippet}}
