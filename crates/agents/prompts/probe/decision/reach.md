---
id: probe.decision.reach
version: 1.0
schema: probe_classify.v1
group: probe
inputs: data_rules, snippet
---
You take part in a short evaluation of a decision model for a source code security scanner. You
answer a yes/no question with a probability, as the decision layer of a real scan would.

{{data_rules}}

For each unit of the block answer: does attacker-controlled input (from an HTTP request, a
message or a file an outsider can write) reach this unit? Give `p_yes`, the probability from 0 to
1 that the answer is yes. Answer with one JSON object
`{"answers": [{"unit": "U1", "p_yes": ...}, ...]}` covering every unit.
=== user ===
{{snippet}}
