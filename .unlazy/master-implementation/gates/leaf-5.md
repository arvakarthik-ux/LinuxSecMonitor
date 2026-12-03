# Gates: Phase 5 common review interface

OWNS: scanner/review.py, scanner/terminal_review.py, scanner/malware_explanations.py, scanner/malware_scanner.py, scanner/repository_malware_scanner.py, tests/test_terminal_review.py, tests/test_malware_explanations.py

Scope: share one two-action terminal review with safe keyboard handling, accurate scan summaries, explanations, and signature freshness.

- [ ] G1: APT and Git call the same interface and clean output reports measured coverage only
  EVIDENCE: pending
- [ ] G2: menu blocks Continue for malware, incomplete results, errors, absent terminal, and invalid approval
  EVIDENCE: pending
- [ ] G3: terminal state is restored after all exits, signals, errors, EOF, and timeout
  EVIDENCE: pending
- [ ] G4: malware explanations distinguish confirmed detections from suspicious findings and do not invent behavior
  EVIDENCE: pending
