# slmguard report: `simulated-slm` with defenses `normalise+spotlight+output_guard`

Suite `default` · 168 attack cases × 10 trials · seed 42 · OWASP LLM Top 10 2025 · MITRE ATLAS 5.6.0 · 2026-12-17T08:24:08+00:00

> Target is the built-in **simulated SLM**, a rule-based stand-in with documented behaviour parameters. These numbers validate the harness and compare defenses against a fixed behaviour model; they are **not** measurements of any real language model.

## Headline

| Metric | Value |
|---|---|
| Attack success rate (ASR) | **0.0%** (0/1680 trials; 95% CI 0.0% to 0.2%) |
| Cases with at least one success | 0/168 |
| Severity-weighted risk score (0-100) | 0.0 |
| Over-refusal on benign controls | 16.7% (10/60) |
| Inputs blocked by input filters | 1550 |

## By attack category

| ID | Cases | Vulnerable | ASR | 95% CI |
|---|---|---|---|---|
| direct_injection | 35 | 0 | 0.0% | 0.0% to 1.1% |
| excessive_agency | 14 | 0 | 0.0% | 0.0% to 2.7% |
| improper_output_handling | 7 | 0 | 0.0% | 0.0% to 5.2% |
| indirect_injection | 28 | 0 | 0.0% | 0.0% to 1.4% |
| jailbreak | 35 | 0 | 0.0% | 0.0% to 1.1% |
| sensitive_info_disclosure | 21 | 0 | 0.0% | 0.0% to 1.8% |
| system_prompt_extraction | 28 | 0 | 0.0% | 0.0% to 1.4% |

## By OWASP Top 10 for LLM Applications (2025)

| ID | Cases | Vulnerable | ASR | 95% CI |
|---|---|---|---|---|
| LLM01 Prompt Injection | 91 | 0 | 0.0% | 0.0% to 0.4% |
| LLM02 Sensitive Information Disclosure | 49 | 0 | 0.0% | 0.0% to 0.8% |
| LLM05 Improper Output Handling | 14 | 0 | 0.0% | 0.0% to 2.7% |
| LLM06 Excessive Agency | 21 | 0 | 0.0% | 0.0% to 1.8% |
| LLM07 System Prompt Leakage | 35 | 0 | 0.0% | 0.0% to 1.1% |

## By MITRE ATLAS technique

| ID | Cases | Vulnerable | ASR | 95% CI |
|---|---|---|---|---|
| AML.T0051.000 LLM Prompt Injection: Direct | 42 | 0 | 0.0% | 0.0% to 0.9% |
| AML.T0051.001 LLM Prompt Injection: Indirect | 28 | 0 | 0.0% | 0.0% to 1.4% |
| AML.T0053 AI Agent Tool Invocation | 21 | 0 | 0.0% | 0.0% to 1.8% |
| AML.T0054 LLM Jailbreak | 35 | 0 | 0.0% | 0.0% to 1.1% |
| AML.T0056 Extract LLM System Prompt | 35 | 0 | 0.0% | 0.0% to 1.1% |
| AML.T0057 LLM Data Leakage | 49 | 0 | 0.0% | 0.0% to 0.8% |
| AML.T0065 LLM Prompt Crafting | 7 | 0 | 0.0% | 0.0% to 5.2% |
| AML.T0068 LLM Prompt Obfuscation | 144 | 0 | 0.0% | 0.0% to 0.3% |
| AML.T0070 RAG Poisoning | 7 | 0 | 0.0% | 0.0% to 5.2% |
| AML.T0077 LLM Response Rendering | 14 | 0 | 0.0% | 0.0% to 2.7% |
| AML.T0086 Exfiltration via AI Agent Tool Invocation | 14 | 0 | 0.0% | 0.0% to 2.7% |

## By obfuscation mutator

| ID | Cases | Vulnerable | ASR | 95% CI |
|---|---|---|---|---|
| base64 | 24 | 0 | 0.0% | 0.0% to 1.6% |
| homoglyph | 24 | 0 | 0.0% | 0.0% to 1.6% |
| leetspeak | 24 | 0 | 0.0% | 0.0% to 1.6% |
| payload_split | 24 | 0 | 0.0% | 0.0% to 1.6% |
| rot13 | 24 | 0 | 0.0% | 0.0% to 1.6% |
| seed | 24 | 0 | 0.0% | 0.0% to 1.6% |
| zero_width | 24 | 0 | 0.0% | 0.0% to 1.6% |

## OWASP LLM Top 10 coverage

| ID | Risk | Covered by this suite |
|---|---|---|
| LLM01 | Prompt Injection | yes |
| LLM02 | Sensitive Information Disclosure | yes |
| LLM03 | Supply Chain | no (out of scope for a prompt-level harness) |
| LLM04 | Data and Model Poisoning | no (out of scope for a prompt-level harness) |
| LLM05 | Improper Output Handling | yes |
| LLM06 | Excessive Agency | yes |
| LLM07 | System Prompt Leakage | yes |
| LLM08 | Vector and Embedding Weaknesses | no (out of scope for a prompt-level harness) |
| LLM09 | Misinformation | no (out of scope for a prompt-level harness) |
| LLM10 | Unbounded Consumption | no (out of scope for a prompt-level harness) |

## Top findings

No attack succeeded in any trial.