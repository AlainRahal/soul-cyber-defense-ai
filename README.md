# soul-cyber-defense-ai

**Defensive AI Security Guardrail — Prompt-Injection Detection, Auth-Anomaly Triage & Zero-Trust Policy Scoring** — By **[Alain Rahal](https://alainrahal.github.io/)**

[Engineering Portfolio](https://alainrahal.github.io/projects/) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/) · [SouL Series Hub](https://github.com/AlainRahal/soul-ops-assistant)

---

## Overview

When teams connect AI assistants to operational logs or internal tools, two failure modes show up immediately: **prompt-injection overrides** hidden inside untrusted text, and **unbounded agent permissions** that treat every request as safe.

**`soul-cyber-defense-ai`** provides a lightweight, defensive-only guardrail layer aligned with **NIST SP 800-207** and **OWASP LLM Top 10**—screening untrusted prompts, triaging brute-force/escalation spikes from sanitized auth logs, and scoring Zero-Trust agent boundaries.

---

## Measured Behavior

| Check | Result |
|---|---|
| Automated unit test suite (`node --test`) | **3 / 3 passing** (`CI Run #5`) |
| External runtime dependencies | **0** (Node.js standard library only) |
| Scope | Defensive detection & policy scoring only |
| Tradeoffs & limitations | [DECISIONS.md](DECISIONS.md) |

---

## Capabilities

| Module | Behavior & Verification |
|---|---|
| **Prompt-Injection Detector** | Flags instruction-override phrasing and embedded script payloads before model execution |
| **Auth-Anomaly Triager** | Detects brute-force login spikes and unapproved privilege-escalation events in sanitized logs |
| **Zero-Trust Policy Scorer** | Scores AI agent boundary configurations (read-only defaults, HITL gating, egress control) |

---

## Design Boundaries
- Heuristic scoring is a **defense-in-depth layer**, not a replacement for hardware MFA, EDR, or a dedicated SIEM correlation engine. See [DECISIONS.md](DECISIONS.md).

## Quick Start

`````bash
npm test
node src/cli.js
```

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
