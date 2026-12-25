# Gates: Phase 3 APT, policy, cache, and shared reporting

OWNS: scanner/apt_hook.py, scanner/apt_lifecycle.py, scanner/policy.py, scanner/review.py, tests/test_apt_hook.py, tests/test_apt_lifecycle.py, tests/test_policy.py

Scope: integrate APT transaction review with shared fail-closed policy and reporting while preserving protocol and archive validation.

- [ ] G1: policy parsing rejects malformed or unsafe configuration and headless defaults block
  EVIDENCE: pending
- [ ] G2: APT paths use shared review/reporting without weakening archive identity or exact INSTALL checks
  EVIDENCE: pending
- [ ] G3: safe cache behavior is content, scanner, and signature-version bound
  EVIDENCE: pending
