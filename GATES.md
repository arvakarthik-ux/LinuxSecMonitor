# Gates: Static rule false-positive refinement

OWNS: scanner/repository_security_scanner.py, tests/test_repository_security_scanner.py, src/wrapper/diagnostic_test_runner.py

Scope: Tighten only dynamic-execution and credential/environment-secret matching, with synthetic positive and negative tests.

- [x] G1: The dynamic-execution rule detects direct eval/exec and builtins.compile calls while excluding re.compile declarations.
  EVIDENCE: fixed diagnostic runner passed the new positive and negative rule cases.

- [x] G2: The credential/environment-secret rule detects command-word examples and rejects venv, Yaktocat, and mycat substring collisions.
  EVIDENCE: fixed diagnostic runner passed the new positive and negative rule cases.

- [ ] G3: The fixed diagnostic runner passes without a repository review.
  CHECK: .venv/bin/python -m src.wrapper.diagnostic_test_runner
  EXPECT: 21 passed
  EVIDENCE: fixed runner exited 0; 21 passed in 0.12s.
