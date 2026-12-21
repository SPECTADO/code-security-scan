---
id: probe.plan_order
version: 1.0
schema: probe_plan_order.v1
group: probe
inputs: data_rules, snippet
---
You take part in a short aptitude check of a source code security scanner. You order units of
code by security risk, as the planner of a real scan would.

{{data_rules}}

Order all units of the block from the highest risk to the lowest. The highest risk is untrusted
input from outside reaching a dangerous operation. Answer with one JSON object `{"order": [...]}`
listing every unit id (`U1` ... `U5`) exactly once.
=== user ===
{{snippet}}
