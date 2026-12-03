# Gates: Phase 2 secure installation

OWNS: install.sh, uninstall.sh, scanner/deployment.py, packaging assets, tests/test_deployment.py, README.md

Scope: provide a user-built wheel deployment path into a protected runtime, with ownership receipts, rollback, update/uninstall, and a weekly signature timer.

- [ ] G1: installer builds and validates a discovered wheel as the invoking user and refuses unsafe runtime state
  EVIDENCE: pending
- [ ] G2: lifecycle behavior is tested using temporary roots without privileged writes
  EVIDENCE: pending
- [ ] G3: timer files and installation instructions match implemented behavior
  EVIDENCE: pending
