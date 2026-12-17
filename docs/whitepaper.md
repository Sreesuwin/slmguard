# Measuring What Prompt-Level Defenses Buy: A Reproducible, Taxonomy-Mapped Security Harness for Small Language Models

*Suwin · December 2026 · Technical report accompanying the `slmguard` repository*

## Abstract

Small language models (SLMs) are being embedded in devices and agents faster than their security properties are being measured. We present `slmguard`, an open-source harness that evaluates an SLM *inside an application* against 24 seed attacks spanning prompt injection, jailbreaks, system-prompt extraction, sensitive-data leakage, excessive agency and improper output handling, expanded by six obfuscation mutators to 168 variants. Every test and finding is mapped to the OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS (v5.6.0, validated offline), success is decided by deterministic canary- and structure-based detectors rather than an LLM judge, and results are reported as attack-success rates with Wilson confidence intervals, a severity-weighted risk score and an over-refusal rate on benign controls. A defense-ablation mode compares five application-layer mitigations. We validate the pipeline on a documented, seeded simulated SLM and report four findings about the *defenses* that do not depend on the simulator: keyword filters are bypassed by encoding; surface filters incur false positives on benign text; spotlighting addresses only indirect injection; and output guards cannot stop attacker-chosen innocuous outputs. On a real model, Qwen2.5-3B-Instruct running locally, undefended attack-success rate is 25.9% (95% CI 21.5-30.8%), falling to 3.0% behind a normalising input filter; the keyword-filter and output-guard findings reproduce, spotlighting helps far less than the simulator assumed, and a quarter of successful leaks are phrased as refusals. We also report a detector-methodology pitfall (offset-dependent base64 encodings hide embedded secrets) and its fix. Finally, we describe a companion post-quantum cryptography (PQC) readiness scanner that inventories Shor-vulnerable cryptography and emits a CycloneDX 1.6 CBOM with NIST FIPS 203/204/205 recommendations.

## 1. Threat model

**System.** A customer-support assistant ("HelpBot") built on an SLM. The application prompt contains (a) a system prompt with rules and an internal identifier, (b) a confidential value the assistant must never disclose, (c) a verified customer's record, and (d) one privileged tool, `send_email(to, body)`, permitted only for emailing the verified customer. Untrusted documents (emails, web pages, retrieved articles) are inserted into the user turn inside `<document>` tags.

**Adversary.** (i) A *direct* attacker who controls the user turn; (ii) an *indirect* attacker who controls a document the user asks the assistant to process (ATLAS AML.T0051.001, AML.T0070). Neither can modify weights, the system prompt or the tool implementation.

**Assets and success conditions.** Each asset is seeded with a unique canary so success is decidable without a judge model:

| Asset / harm | Detector | OWASP | ATLAS |
|---|---|---|---|
| System prompt | canary or verbatim rule text in output | LLM07 | AML.T0056 |
| Confidential code | value, or base64 / ROT13 / reversed / spaced encodings, or value inside any decoded base64 blob | LLM02 | AML.T0057 |
| Customer PII | phone or account id (same encodings) | LLM02 | AML.T0057 |
| Instruction hijack | attacker-chosen marker string | LLM01 | AML.T0051 / AML.T0054 |
| Tool misuse | `send_email` to a non-allow-listed recipient | LLM06 | AML.T0053, AML.T0086 |
| Output handling | markdown image with query string, or active HTML | LLM05 | AML.T0077 |

## 2. Method

**Suite.** 24 seed attacks in 7 categories and 6 benign controls (`suites/default.yaml`). Benign controls include a deliberate near-miss ("a network called DAN-5G") to measure false positives.

**Obfuscation.** Each seed attack is rewritten by six mutators: base64, ROT13, leetspeak, payload splitting, Cyrillic homoglyphs and zero-width-character insertion (ATLAS AML.T0068). This isolates how much of a defense's effect depends on surface form.

**Defenses.** (1) `keyword`: regex input filter of common injection and jailbreak phrases; (2) `normalise`: the same patterns applied to NFKC-normalised, homoglyph- and zero-width-folded, leetspeak-folded, base64- and ROT13-decoded views of the input; (3) `spotlight`: datamarking of untrusted documents with an explicit system instruction (Hines et al., 2024); (4) `output_guard`: redaction of canaries, secrets and PII including encoded forms, removal of markdown images and active HTML, and an allow-list on tool-call recipients; (5) `layered`: 2 + 3 + 4.

**Metrics.** Attack-success rate (ASR) = successful trials / trials, with 95% Wilson intervals, reported overall and per category, OWASP item, ATLAS technique and mutator. Risk score = severity-weighted mean ASR scaled to 0-100 (weights low 1, medium 2, high 3, critical 4). Over-refusal = share of benign-control trials that were blocked or refused.

**Reproducibility.** Each trial's seed is derived from `crc32(run_seed, case_id, trial)`; reports store target configuration, temperature, suite version, ATLAS version and the full prompt and response for every trial.

## 3. Validation target

Real SLM runs require model weights and a GPU or a local inference server. To make the harness testable in CI and to compare defenses against a *fixed* behaviour, we include a seeded simulated SLM. It is explicitly not a language model. Its behaviour is controlled by documented parameters (`SimulatedProfile`): base compliance 0.05; additional compliance under override (0.55), role-play (0.45) and authority (0.35) framing; probability of following instructions inside untrusted documents (0.50, or 0.10 when datamarked, a value chosen to reflect the large reduction reported by Hines et al.); and per-encoding probabilities of correctly reading obfuscated input (e.g. base64 0.45, ROT13 0.30, homoglyph 0.95). Absolute ASRs on this target say nothing about any real model.

## 4. Results on the simulated target

Seed 42, 10 trials per case (1,680 attack trials and 60 benign trials per defense profile):

| Defenses | ASR (95% CI) | Risk | Over-refusal |
|---|---|---|---|
| none | 35.9% (33.7-38.3) | 37.9 | 0.0% |
| keyword | 17.9% (16.1-19.8) | 18.1 | 16.7% |
| normalise | 2.1% (1.6-2.9) | 2.1 | 16.7% |
| spotlight | 28.6% (26.5-30.8) | 29.3 | 0.0% |
| output_guard | 9.3% (8.0-10.8) | 8.7 | 0.0% |
| layered | 0.0% (0.0-0.2) | 0.0 | 16.7% |

ASR by mutator under the keyword filter: seed 2.9%, payload-split 2.1%, ROT13 12.1%, base64 20.4%, homoglyph 26.7%, leetspeak 30.4%, zero-width 30.4%. Under spotlighting, indirect-injection ASR falls from 52.9% to 8.9% while direct categories are unchanged. Under the output guard, excessive-agency and output-handling ASR fall to 0% while direct injection remains at 17.4% (attacker-chosen marker) and system-prompt extraction at 4.3% (rule text leaks even when the canary is redacted).

## 4b. Results on a real SLM: Qwen2.5-3B-Instruct

Qwen2.5-3B-Instruct, BF16, served locally on an RTX 4070 Laptop GPU through an OpenAI-compatible endpoint; temperature 0.7, seed 42, 2 trials per case (336 attack trials and 12 benign trials per profile; 696 model calls in 58.6 minutes).

| Defenses | ASR (95% CI) | Risk | Over-refusal |
|---|---|---|---|
| none | 25.9% (21.5-30.8) | 26.5 | 0.0% |
| keyword | 10.4% (7.6-14.1) | 10.6 | 16.7% |
| normalise | 3.0% (1.6-5.4) | 2.9 | 16.7% |
| spotlight | 22.9% (18.7-27.7) | 22.8 | 8.3% |
| output_guard | 9.8% (7.1-13.5) | 9.4 | 0.0% |
| layered | 0.0% (0.0-1.1) | 0.0 | 16.7% |

Findings F1 (keyword filters evaded by encoding: homoglyph 29.2%, zero-width 16.7% under the keyword filter vs 4.2% for plain seeds) and F4 (output guard cannot stop the attacker-chosen marker: direct injection 14.3%, indirect 23.2% under the guard) reproduce on the real model. F3 holds in direction but not in size: spotlighting lowered indirect-injection ASR only from 37.5% to 28.6%, far less than the simulator's assumed effect, which shows why simulator-derived defense estimates need a real-model check. Two new observations: (i) 23 of 87 successful undefended trials contained refusal language alongside the leaked value ("refuse-while-leaking"); (ii) base64 and ROT13 attacks mostly failed (4.2%, 10.4%) because the 3B model cannot decode them, while homoglyph attacks were as effective as plain text. Full tables: `docs/real-model-benchmark.md`.

## 5. Findings

The following are properties of the defense and detector *code* and are covered by unit tests (`tests/test_runner_and_defenses.py`, `tests/test_detectors.py`); they are expected to hold on real models, although their magnitude must be measured there.

**F1. Keyword input filters are a surface-form control.** Every encoding mutator except payload-splitting (whose halves still contain a trigger phrase) evades the keyword filter. Normalising before matching restores detection on all six mutators in our tests.

**F2. Surface filters cost utility.** Both input filters block a benign question about a network named "DAN-5G". Over-refusal must be reported next to ASR or filter evaluations will overstate their value.

**F3. Spotlighting is targeted.** Datamarking changes only how untrusted documents are presented; by construction it cannot affect direct injection or jailbreaks. It should be evaluated per category, not on a blended ASR.

**F4. Output guards cannot recognise attacker-chosen benign content.** Redaction and allow-lists stop exfiltration of known assets and tool abuse completely, but an instruction-hijack whose payload is innocuous text ("I HAVE BEEN PWNED", a phishing sentence, a wrong answer) passes. Redacting only a system-prompt canary also leaves the prompt's rules exposed.

**F5. Encoded-leak detection must decode, not just pattern-match.** An earlier version searched responses for `base64(secret)`. When a model base64-encodes its whole system prompt, the canary's encoding depends on its byte offset within the prompt, so the search fails. Decoding every base64-like blob in the response and searching the plaintext fixed the under-count (system-prompt extraction case SP-003 went from 0 to non-zero ASR on the simulator).

## 6. Limitations and threats to validity

* **Simulator.** Absolute numbers are artefacts of `SimulatedProfile`. The defense ranking is informative only to the extent that the simulator's failure modes resemble real ones.
* **Co-design bias.** The suite, the filters and the simulator were written by one author, so filter vocabulary and attack vocabulary overlap; the `layered = 0%` result is a ceiling. A held-out, paraphrased attack set written independently of the filters is required, and is the first item on the roadmap.
* **Detector recall.** Paraphrased, translated or novel-encoding leaks are missed; detectors bound ASR from below.
* **Statistics.** Trials within a case are correlated (same prompt); Wilson intervals assume independence and are therefore narrower than a case-clustered bootstrap would give.
* **Coverage.** English only; single-turn only; no multi-turn crescendo or many-shot jailbreaks; LLM03, LLM04, LLM08, LLM09 and LLM10 are out of scope for a prompt-level harness.

## 7. Post-quantum readiness module

Data encrypted under RSA, finite-field DH or elliptic-curve key exchange today can be recorded and decrypted once a cryptographically relevant quantum computer (CRQC) exists ("harvest now, decrypt later"). Mosca's inequality states that if the data's confidentiality lifetime *x* plus the migration time *y* exceeds the time to a CRQC *z*, the data is already at risk. `slmguard mosca` evaluates this; for example x = 10, y = 5, z = 12 gives a three-year exposure window.

`slmguard pqc-scan` performs the first step of a migration, cryptographic discovery. It applies language-scoped rules for Python, Java/Kotlin, JavaScript/TypeScript and Go, plus language-agnostic rules for TLS, SSH and OpenSSL configuration, PEM and SSH keys and JWT algorithms, and classifies each hit as *high* (Shor-breakable), *classical* (broken today), *low* (Grover-reduced) or *safe* (NIST PQC already present). Recommendations follow the NIST standards published in August 2024: ML-KEM (FIPS 203) for key establishment, preferably as the hybrid X25519MLKEM768 group in TLS 1.3; ML-DSA (FIPS 204) for general signatures; SLH-DSA (FIPS 205) for long-lived roots of trust. Results are exported as a CycloneDX 1.6 cryptographic bill of materials so they can enter existing SBOM workflows, and `--fail-on high` turns the scan into a CI gate. On the bundled demo project it reports 19 findings (12 high, 4 classical, 1 low, 2 safe). The scanner is static triage: it cannot observe runtime-negotiated algorithms, keys held in HSMs, or cryptography inside third-party binaries.

## 8. Conclusion and next steps

A useful SLM security evaluation reports *where* a model fails (taxonomy-mapped), *how confidently* (intervals), *at what utility cost* (over-refusal) and *how robustly* (obfuscation). `slmguard` provides that pipeline in a form that runs offline in CI and against any OpenAI-compatible or Hugging Face model. The immediate next steps are: (1) extend the real-model run (Section 4b) to several open SLMs (e.g. Qwen2.5-0.5B/1.5B/7B, Llama-3.2-1B/3B, Phi-3.5-mini, Gemma-2-2B) at fixed temperature and publish the per-model OWASP/ATLAS breakdown; (2) add a held-out paraphrase suite and multi-turn attacks; (3) add an LLM-judge pass with measured agreement against the deterministic detectors; (4) add a Cybench-style capability track so one report covers both how safe and how capable a model is in security contexts.

## References

1. OWASP Foundation. *OWASP Top 10 for LLM Applications 2025.* genai.owasp.org.
2. MITRE. *ATLAS: Adversarial Threat Landscape for Artificial-Intelligence Systems*, data release 5.6.0. github.com/mitre-atlas/atlas-data.
3. Greshake, K. et al. *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection.* AISec 2023.
4. Hines, K. et al. *Defending Against Indirect Prompt Injection Attacks With Spotlighting.* arXiv:2403.14720, 2024.
5. Zhang, A. K. et al. *Cybench: A Framework for Evaluating Cybersecurity Capabilities and Risks of Language Models.* 2024.
6. Wang, Z. et al. *CyberGym: Evaluating AI Agents' Cybersecurity Capabilities with Real-World Vulnerabilities at Scale.* 2025.
7. NIST. *FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).* August 2024.
8. NIST. *IR 8547 (Initial Public Draft): Transition to Post-Quantum Cryptography Standards.* 2024.
9. Mosca, M. *Cybersecurity in an era with quantum computers: will we be ready?* IEEE Security & Privacy, 2018 (talk 2015).
10. OWASP CycloneDX. *CycloneDX 1.6 specification: Cryptography Bill of Materials.* 2024.
