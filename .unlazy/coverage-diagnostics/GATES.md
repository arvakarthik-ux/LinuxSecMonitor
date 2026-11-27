# Gates: diagnostic coverage follow-up

Scope: Configure generated-file review only in the fixed diagnostic route, add bounded Git-hook unavailable reason codes to reports, and verify through the fixed scanner-mocked diagnostic runner.

- [ ] G1: Only the fixed diagnostic review includes generated Python caches/bytecode; ordinary scanner defaults and bounds remain unchanged.
- [ ] G2: Every Git-hook unavailable result carries a fixed allowlisted reason code through the unified report; coverage remains unavailable and fail-closed.
- [ ] G3: Focused mocked tests cover both behaviors and are included as exact nodes in the fixed diagnostic runner without changing scanner tripwires or argument restrictions.
- [ ] G4: The fixed diagnostic runner passes; no repository review, other tests, setup, install, or wrapper execution occurs.
