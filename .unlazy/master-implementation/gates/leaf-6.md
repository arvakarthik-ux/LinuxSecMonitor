# Gates: Phase 6 safe deletion and allowlist

OWNS: scanner/safe_delete.py, scanner/allowlist.py, main.py, tests/test_safe_delete.py, tests/test_allowlist.py

Scope: add transaction-scoped deletion and auditable hash decisions without bypassing confirmed-malware or incomplete-scan blocks.

- [ ] G1: deletion is identity-checked, constrained to operation-owned files, and refuses uncertain boundaries
  EVIDENCE: pending
- [ ] G2: allowlist is root-controlled in deployment and cannot turn confirmed malware into an auto-continue result
  EVIDENCE: pending
- [ ] G3: CLI and UI audit decisions without exposing private paths or unsafe details
  EVIDENCE: pending
