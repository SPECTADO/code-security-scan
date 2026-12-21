---
id: probe.decision.suspicion
version: 1.0
schema: probe_suspicion.v1
group: probe
inputs: data_rules, snippet
---
You take part in a short evaluation of a decision model for a source code security scanner. You
rate how suspicious code is, as the decision layer of a real scan would when it orders work.

{{data_rules}}

For each unit of the block give a suspicion score from 0 to 4: 0 = nothing security relevant,
1 = touches security but looks safe, 2 = worth a look, 3 = likely flawed, 4 = almost certainly
exploitable. Answer with one JSON object `{"scores": [{"unit": "U1", "score": ...}, ...]}`
covering every unit.
=== user ===
{{snippet}}
