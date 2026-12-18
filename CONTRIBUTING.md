# Contributing to soul-cyber-defense-ai

Contributors are welcome to extend defensive detection rules and SOC playbooks:

1. Fork and branch from `main` (`git checkout -b feat/new-defensive-rule`).
2. Keep 100% defensive scope—no offensive exploits, no unauthorized remote port scanning, and no real PII in test fixtures.
3. Add `node:test` assertions and run `npm test` before opening a PR.
