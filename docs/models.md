# Models: what we measured and what we recommend

Results of our own measurements, so that nobody has to choose a model by its name. Add a new section
or row when you measure something, with the date and the conditions. Do not edit old numbers.

Last update: 2026-12-23.

## Short answer for local models (Ollama)

| Agent group | Use | Basis |
|---|---|---|
| Critic | `mimo-v2.6`, backup `gemma4:e4b` | measured below |
| Hunters | `gemma4:e4b` | **not measured** for this role; chosen because it is fast and missed no real flaw as Critic |
| Other groups | no recommendation yet | not measured |

- Do not use `qwen3.8` as Critic: it called three of four real vulnerabilities protected.
- Do not use `glm-4.7-flash` as Critic: half of its answers were unusable.
- `muse-glimmer-1.5` was as accurate as MiMo, but took about 3.6 times as long.

## Local models as Critic (2026-12-23)

Eight findings from the public repository `SPECTADO/code-security-scan-tests`: four real
vulnerabilities (two command injections, weak randomness in a password reset, path traversal) and
four that are safe (SQL, weak hash, path traversal, XSS). The right answer is `exploitable` for the
first four and `refuted` or `protected` for the others.

| Model | Size | Right | Real flaws missed | False alarms | No valid answer | Valid at first try | Mean time per finding (range) |
|---|---|---|---|---|---|---|---|
| `mimo-v2.6` | 8.7 GB | **7/8** | 0 | 0 | 1 | 2/8 | 85 s (7-220) |
| `muse-glimmer-1.5` | 19 GB | **7/8** | 0 | 0 | 1 | 3/8 | 308 s (130-536) |
| `gemma4:e4b` | 9.5 GB | 6/8 | 0 | 2 | 0 | 8/8 | 14 s (8-19) |
| `qwen3.8` | 19 GB | 4/8 | 3 | 0 | 1 | 5/8 | 211 s (57-366) |
| `glm-4.7-flash` | 19 GB | 3/8 | 1 | 0 | 4 | 0/8 | 162 s (92-196) |

"No valid answer" means that the answer did not match the schema even after the repair turn. In a scan
this fails the task and leaves the finding without a new verdict. For MiMo and Muse the finding
without an answer was a real vulnerability (the password reset).

**Conditions.** The Critic's real re-examination prompt and its real schema `critic_verdict.v1`, tools
`read_file` and `search_code`, at most 9 turns, one repair turn with the enforced schema and no tools.
Context 32,768, output 4,096 tokens, temperature 0, one run per finding, default Ollama tags, one
Apple silicon Mac.

**How far to trust it.**
- Eight findings and one run: a difference of one point says nothing. Large differences do.
- It was a script outside the scanner, not a scan. The code was in the prompt.
- Times hold for one computer. Some of Qwen's times are too long, because another model ran beside it.
- GLM was measured in two parts: Ollama stopped responding during the fourth finding, and findings 4 to
  8 were measured again later.

## Built-in evaluation (task set of 2026-12-21)

The scanner's own evaluation gives 0 to 100 points per agent group. Latest run of each model, from
2026-12-21 to 2026-12-23:

| Model | Mapping | Planner | First pass | Hunters | Critic | Reporter | Test writer |
|---|---|---|---|---|---|---|---|
| `claude-opus-5.5` | 100 | 100 | 100 | 100 | 100 | 100 | 60 |
| `claude-sonnet-5.5` | 100 | 100 | 100 | 100 | 100 | 100 | 60 |
| `claude-haiku-5.5` | 100 | 100 | 100 | 100 | 100 | 100 | 60 |
| `mistralai/mistral-5-nano` | 100 | 33 | 100 | 100 | 100 | 100 | 60 |
| `qwen/qwen3.8-flash` | 100 | 33 | 100 | 100 | 100 | 100 | 60 |
| `deepseek/deepseek-v3.2` | 80 | 100 | 100 | 89 | 89 | 100 | 80 |
| `deepseek/deepseek-v4.1-flash-1214` | 80 | 33 | 100 | 89 | 89 | 100 | 40 |
| `google/gemma-4-26b-a4b-it` | 80 | 100 | 100 | 78 | 78 | 100 | 80 |
| `mistralai/mistral-nemo` | 80 | 100 | 100 | 67 | 67 | 100 | 80 |
| `gemini-3.8-flash` | 100 | 33 | 33 | 56 | 56 | 100 | 60 |
| `gemini-4-neon` | 80 | 33 | 100 | 33 | 33 | 100 | 60 |
| `mimo-v2.6` (local) | - | - | 100 | - | - | 100 | - |
| `muse-glimmer-1.5` (local) | - | - | 67 | - | - | 67 | - |
| `gemma4:e4b` (local) | - | - | 33 | - | - | 100 | - |
| `glm-4.7-flash` (local) | - | - | 0 | - | - | 0 | - |

**Read these numbers with care.** They show that a model can keep a format and call a tool. They do not
show how good it is at the job:

- **The tasks are too easy.** The strongest and the smallest hosted models all get 100 in most groups.
- **Hunters and Critic get the same tasks**, so every model has the same score in both.
- **Local models have no score where it matters.** They are imported with an output limit of 4,096
  tokens, below the minimum of those groups, so the evaluation skips the groups (`-`).
- **The test writer's score mostly measures the output limit** of the task (1,500 tokens): eight
  answers were invalid, three passed.
