# Architecture — SouL Cyber Defense AI

Implements a three-part **Defensive AI Guardrail**:
1. **Input Quarantine (`detectPromptInjection`)** blocks untrusted control-plane overrides before model ingestion.
2. **SOC Telemetry Triage (`triageAuthAnomaly`)** correlates authentication & escalation anomalies offline.
3. **Zero-Trust Policy Scorer (`evaluateZeroTrustPolicy`)** audits runtime boundaries deterministically.
