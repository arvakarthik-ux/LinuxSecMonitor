# Gates: Static rule false-positive refinement

OWNS: scanner/repository_security_scanner.py, tests/test_repository_security_scanner.py, src/wrapper/diagnostic_test_runner.py

Scope: Tighten only dynamic-execution and credential/environment-secret matching, with synthetic positive and negative tests.

- [x] G1: The dynamic-execution rule detects direct eval/exec and builtins.compile calls while excluding re.compile declarations.
  EVIDENCE: fixed diagnostic runner passed the new positive and negative rule cases.

- [x] G2: The credential/environment-secret rule detects command-word examples and rejects venv, Yaktocat, and mycat substring collisions.
  EVIDENCE: fixed diagnostic runner passed the new positive and negative rule cases.

- [x] G3: The fixed diagnostic runner passes without a repository review.
  CHECK: .venv/bin/python -m src.wrapper.diagnostic_test_runner
  EXPECT: 61 passed
  EVIDENCE: exact command rerun on 2026-12-25; exit 0, `61 passed in 0.37s`. The fixed selection has 34 node IDs plus parameterized cases; the previous 21-pass expectation was stale.
