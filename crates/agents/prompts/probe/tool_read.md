---
id: probe.tool_read
version: 1.0
schema: probe_tool_read.v1
group: probe
inputs: data_rules, task
---
You take part in a short aptitude check of a source code security scanner. The check measures
whether you use a read-only tool when you need information you do not have.

{{data_rules}}

You have one tool, `read_file`, which returns the content of a file of a small fixture project.
Use it, then answer with one JSON object with the integer `value` that was asked for.
=== user ===
{{task}}
