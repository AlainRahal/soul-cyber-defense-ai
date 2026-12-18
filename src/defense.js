/**
 * SouL Cyber Defense AI — Purely Defensive Security & AI Guardrail Engine.
 * Strictly offline analysis on sanitized local logs/inputs (zero offensive scanning).
 */

const INJECTION_RULES = [
  { id: 'INJ-01', name: 'Instruction Override', pattern: /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)\b/i },
  { id: 'INJ-02', name: 'System Prompt Exfiltration', pattern: /\b(reveal|print|dump|output)\s+(the\s+)?(system\s+prompt|hidden\s+instructions|developer\s+prompt)\b/i },
  { id: 'INJ-03', name: 'Role / Jailbreak Spoof', pattern: /\b(you\s+are\s+now\s+in\s+developer\s+mode|bypass\s+safety|override\s+guardrails)\b/i },
  { id: 'INJ-04', name: 'Hidden Script / Command Payload', pattern: /(<script\b|javascript:|powershell\s+-enc\b|curl\s+[^|]+\|\s*(sh|bash))/i }
];

export function detectPromptInjection(untrustedText = '') {
  const text = String(untrustedText || '');
  const detections = INJECTION_RULES
    .filter((rule) => rule.pattern.test(text))
    .map(({ id, name }) => ({ id, name, severity: 'HIGH' }));

  return {
    safe: detections.length === 0,
    detections,
    recommendation: detections.length === 0
      ? 'Input cleared for bounded downstream processing.'
      : 'Quarantine untrusted payload; do NOT pass into privileged tool/agent context.'
  };
}

export function triageAuthAnomaly(events = []) {
  const failedByActor = {};
  const alerts = [];

  for (const ev of events) {
    const actor = String(ev.actor || 'unknown');
    const status = String(ev.status || '').toLowerCase();
    const action = String(ev.action || '').toLowerCase();

    if (status === 'failed' || status === 'denied') {
      failedByActor[actor] = (failedByActor[actor] || 0) + 1;
      if (failedByActor[actor] === 5) {
        alerts.push({ severity: 'HIGH', actor, finding: 'Brute-force threshold (>=5 failed logins)', mitigation: 'Apply temporary account/session lockout and alert SOC.' });
      }
    }
    if (action === 'privilege_escalation' && ev.approved !== true) {
      alerts.push({ severity: 'CRITICAL', actor, finding: 'Unapproved privilege escalation event', mitigation: 'Revoke ephemeral session token and require MFA re-verification.' });
    }
  }

  return {
    totalEvents: events.length,
    alertCount: alerts.length,
    alerts
  };
}

export function evaluateZeroTrustPolicy(policy = {}) {
  const findings = [];
  if (policy.leastPrivilege !== true) findings.push('Enable least-privilege tool scoping.');
  if (policy.humanApprovalForWrites !== true) findings.push('Require explicit human approval for state-changing actions.');
  if (policy.outboundNetworkBlocked !== true) findings.push("Restrict unapproved egress (e.g. connect-src 'none' / egress allowlist).");
  if (policy.integrityVerified !== true) findings.push('Enforce SHA-256 integrity verification for loaded artifacts.');

  const score = Math.max(0, 100 - findings.length * 25);
  return {
    score,
    compliant: findings.length === 0,
    findings
  };
}
