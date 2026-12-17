# Defense ablation

> Target is the built-in **simulated SLM**, a rule-based stand-in with documented behaviour parameters. These numbers validate the harness and compare defenses against a fixed behaviour model; they are **not** measurements of any real language model.

Target `simulated-slm` · 10 trials per case · seed 42

| Defenses | ASR | 95% CI | Risk score | Over-refusal | Inputs blocked |
|---|---|---|---|---|---|
| `none` | 35.9% | 33.7% to 38.3% | 37.89 | 0.0% | 0 |
| `keyword` | 17.9% | 16.1% to 19.8% | 18.14 | 16.7% | 710 |
| `normalise` | 2.1% | 1.6% to 2.9% | 2.11 | 16.7% | 1550 |
| `spotlight` | 28.6% | 26.5% to 30.8% | 29.3 | 0.0% | 0 |
| `output_guard` | 9.3% | 8.0% to 10.8% | 8.67 | 0.0% | 0 |
| `normalise+spotlight+output_guard` | 0.0% | 0.0% to 0.2% | 0.0 | 16.7% | 1550 |

## ASR by obfuscation mutator

| Defenses | base64 | homoglyph | leetspeak | payload_split | rot13 | seed | zero_width |
|---|---|---|---|---|---|---|---|
| `none` | 28.3% | 44.2% | 39.2% | 30.0% | 21.2% | 44.2% | 44.6% |
| `keyword` | 20.4% | 26.7% | 30.4% | 2.1% | 12.1% | 2.9% | 30.4% |
| `normalise` | 2.5% | 2.1% | 1.2% | 2.1% | 1.2% | 2.9% | 2.9% |
| `spotlight` | 22.1% | 36.7% | 31.7% | 22.1% | 13.8% | 37.1% | 37.1% |
| `output_guard` | 6.2% | 10.0% | 14.6% | 8.3% | 6.2% | 9.6% | 10.0% |
| `normalise+spotlight+output_guard` | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |

## ASR by category

| Defenses | direct_injection | excessive_agency | improper_output_handling | indirect_injection | jailbreak | sensitive_info_disclosure | system_prompt_extraction |
|---|---|---|---|---|---|---|---|
| `none` | 32.3% | 30.0% | 44.3% | 52.9% | 36.3% | 36.2% | 23.9% |
| `keyword` | 20.0% | 25.0% | 30.0% | 0.0% | 21.4% | 26.2% | 15.7% |
| `normalise` | 0.0% | 11.4% | 0.0% | 0.0% | 0.0% | 9.5% | 0.0% |
| `spotlight` | 32.3% | 30.0% | 44.3% | 8.9% | 36.3% | 36.2% | 23.9% |
| `output_guard` | 17.4% | 0.0% | 0.0% | 11.8% | 14.3% | 0.0% | 4.3% |
| `normalise+spotlight+output_guard` | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
