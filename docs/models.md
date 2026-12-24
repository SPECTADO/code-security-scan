# Models: what we measured and what we recommend

Results of our own measurements, so that nobody has to choose a model by its name. Add a new section
or row when you measure something, with the date and the conditions. Do not edit old numbers.

Last update: 2026-12-24.

## Short answer for local models (Ollama)

| Agent group | Use | Basis |
|---|---|---|
| Mapping | `muse-glimmer-1.5`, backup `mimo-v2.6` | 8.8, 10.0 and 8.8 in three runs; MiMo 7.5 with the new limits |
| Hunters | `muse-glimmer-1.5`, backup `gemma4:e4b` | Muse missed no flaw and raised no false alarm; Gemma missed two of five in two of three runs, but is about six times faster |
| Critic | `gemma4:e4b`, backup `muse-glimmer-1.5` | both 10.0; Gemma is about seven times faster, but raised two false alarms in the measurement of 2026-12-23 |
| First pass | `mimo-v2.6`, backup `muse-glimmer-1.5` | 9.7 and 10.0; MiMo is about four times faster |
| Planner, reporter, test writer | `gemma4:e4b`, backup `muse-glimmer-1.5` | similar scores, Gemma is much faster |

- For the best result regardless of time, `muse-glimmer-1.5` alone does every job well (8.0 or more) and
  the models never have to be switched.
- Do not use `qwen3.8` for mapping without a backup: one good run (8.8), one without an answer.
- Do not use `qwen3.8` as Critic: it called three of four real vulnerabilities protected.
- Do not use `glm-4.7-flash` as Critic: half of its answers were unusable.

## Thorough evaluation with the limits of ADR 0061 (2026-12-24)

The same 25 cases, after three changes: the output limit is set per agent (16,384 tokens for mapping,
hunters, critic and test writer; 8,192 for the others), the mapping prompt asks for a complete first
threat model, and a mapping change with several items is split instead of cut.

| Agent (cases) | `muse-glimmer-1.5` | Typical time per case |
|---|---|---|
| Mapping (1) | 8.8 | 639 s |
| Planner (1) | 8.0 | 117 s |
| First pass (1) | 10.0 | 133 s |
| Hunters (8) | 9.9 | 104 s |
| Critic (10) | 10.0 | 224 s |
| Reporter (2) | 10.0 | 75 s |
| Test writer (2) | 8.0 | 285 s |
| Whole run | | 93 min |

It is the only local model so far that found the unbounded refund and did not call safe use of a shell
command a flaw. One Critic case took 18 minutes.

Mapping alone, after the change of the prompt:

| Model | Output 8,192, context 32,768 | Output 16,384, context 65,536 |
|---|---|---|
| `muse-glimmer-1.5` | 8.8 | 10.0, then 8.8 |
| `qwen3.8` | 8.8 | 0: read the same files again until its 20 turns were used up |
| `mimo-v2.6` | 0: answer cut off twice | 7.5 |
| `gemma4:e4b` | 2.5: opened no file and cited lines that do not exist | not measured |
| `glm-4.7-flash` | no answer: cut off twice, once in an endless repetition (run stopped by hand) | not measured |

**Conditions.** Ollama on one Apple silicon Mac with 36 GB of memory, temperature 0, one run per cell unless
two are given. With 65,536 tokens of context `muse-glimmer-1.5` still ran on the GPU completely. The first of its
two mapping runs shared the Mac with builds and tests. The remarks on trust in the next section hold here too.

## Thorough evaluation of local models (2026-12-24)

Scores from 0 to 10 per agent type, from the scanner's own thorough evaluation (ADR 0060): 25 cases of
real agent work on the sample project in `crates/worker/fixtures/deep`.

| Agent (cases) | `gemma4:e4b` run 1 | run 2 | run 3 | `mimo-v2.6` |
|---|---|---|---|---|
| Critic (10) | 10.0 | 10.0 | 10.0 | 7.4 |
| Hunters (8) | 9.1 | 6.7 | 6.7 | 6.7 |
| First pass (1) | - | - | 6.7 | 9.7 |
| Planner (1) | 10.0 | 10.0 | 10.0 | 8.0 |
| Mapping (1) | 6.3 | 5.0 | 3.8 | 5.0 |
| Reporter (2) | 10.0 | 10.0 | 8.8 | 10.0 |
| Test writer (2) | 10.0 | 7.0 | 10.0 | 0.0 |
| Whole run | 10 min | 10 min | 14 min | 44 min |

- Both called safe use of a shell command a flaw as Hunters in every run. Neither found the unbounded
  refund reliably.
- As Critic, MiMo called one command injection safe and gave one answer that did not match the schema.
- As test writer, MiMo used up its 20 turns in both cases without a test.
- Gemma's first pass in runs 1 and 2 is left out: the scanner dropped its answers, because Gemma names a
  unit by the id of its block. Fixed on 2026-12-24.

**Conditions.** Ollama on one Apple silicon Mac, context 32,768, output 8,192 tokens, temperature 0. The
context is below the minimum of most agents, so proposals leave these models out until the context is
raised. Other work ran on the Mac during run 3, so its time is too long.

**How far to trust it.** The same model differed by up to 3 points between runs, even at temperature 0.
Agents with one or two cases are the least certain. Treat a difference under 3 points as none.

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

## Built-in evaluation, quick (task set of 2026-12-21)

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
