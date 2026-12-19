# Architecture Decisions & Known Limitations

## 1. Defensive-Only Guardrail Layer
- **Decision:** `soul-cyber-defense-ai` focuses strictly on ingress prompt-injection detection, sanitized auth-anomaly triage, and Zero-Trust policy scoring aligned with NIST SP 800-207 & OWASP LLM Top 10.
- **Known Limitation:** Heuristic pattern scoring is a defense-in-depth layer, not a replacement for hardware MFA, EDR, or a dedicated SIEM correlation engine.
