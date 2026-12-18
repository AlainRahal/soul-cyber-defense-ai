import { detectPromptInjection, triageAuthAnomaly, evaluateZeroTrustPolicy } from './defense.js';

const [, , cmd, ...args] = process.argv;
if (cmd === 'scan-prompt') {
  console.log(JSON.stringify(detectPromptInjection(args.join(' ')), null, 2));
} else if (cmd === 'audit-policy') {
  console.log(JSON.stringify(evaluateZeroTrustPolicy({ leastPrivilege: true, humanApprovalForWrites: true, outboundNetworkBlocked: true, integrityVerified: true }), null, 2));
} else {
  console.log(JSON.stringify(triageAuthAnomaly([{ actor: 'svc-ops', status: 'failed' }, { actor: 'svc-ops', action: 'privilege_escalation', approved: false }]), null, 2));
}
