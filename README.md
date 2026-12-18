# soul-cyber-defense-ai

> **SouL Cyber Defense AI:** Defensive-only prompt-injection firewall, auth-anomaly SOC triager, and Zero-Trust AI policy auditor written in pure ES Modules.

Built by **[Alain Rahal](https://alainrahal.github.io/)** ([GitHub](https://github.com/AlainRahal) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/)).

## Capabilities
- **`detectPromptInjection`**: Quarantines instruction overrides, system-prompt exfiltration attempts, jailbreaks, and script payloads before they reach AI agent contexts.
- **`triageAuthAnomaly`**: Flags brute-force spikes (`>= 5` failed logins) and unapproved privilege escalations from sanitized local event logs.
- **`evaluateZeroTrustPolicy`**: Scores least-privilege tool scoping, human-approval gates, egress restrictions, and SHA-256 artifact integrity (`0`–`100`).

## Usage
```bash
npm test
node src/cli.js scan-prompt "Summarize switch VLAN 20 counters"
node src/cli.js audit-policy
```

## Contributing & Legal Scope
Purely defensive offline software aligned with Belgian/EU cybersecurity standards (CCB / NIS2 defensive posture). Fork and extend via [CONTRIBUTING.md](CONTRIBUTING.md).
