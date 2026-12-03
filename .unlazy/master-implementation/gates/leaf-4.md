# Gates: Phase 4 Git and GitHub CLI

OWNS: src/wrapper/core.py, src/wrapper/commands.py, src/wrapper/git_clone.py, tests/test_git_integration.py

Scope: route supported Git and GitHub CLI clone operations into snapshot-bound review without executing cloned content.

- [ ] G1: direct and gh-mediated clone handling correctly identifies destination or fails closed
  EVIDENCE: pending
- [ ] G2: review and approval bind to exact unchanged repository snapshot
  EVIDENCE: pending
- [ ] G3: cancellation/deletion never removes a destination not created and verified by this clone
  EVIDENCE: pending
