# Gates: active wrapper review

OWNS: .unlazy/active-wrapper-review/**

Scope: Read-only inspection of the fresh checkout, active release shims, diagnostic runner, and relevant scanner/report path to identify the incomplete-inspection blocker without running project code.

- [x] G1: Required current files are displayed and reviewed without running Git, tests, scans, setup, or the wrapper; no project code or active installation is changed.
  EVIDENCE: Read the skill, project instructions, fresh installer, active python/python3 shim scripts, diagnostic runner and its unit test, fresh wrapper core, scanner orchestrator, report builder, relevant scanner integration tests, and installed release wrapper core/scanner orchestrator from the Python 3.14 site-packages directory using cat/sed only. No Git, tests, scans, setup, or wrapper execution occurred. The earlier Python 3.13 path attempt failed but the correct installed files were subsequently read.

- [x] G2: Review identifies an evidence-backed cause for the incomplete-inspection blocker, or explicitly records that the permitted read-only evidence is insufficient.
  EVIDENCE: No stage-specific report from the prior blocked review is available in the inspected files. The active release core prints only the generic incomplete-inspection blocker; its scanner orchestrator has no Git hook coverage assessment, stage reason-code normalization, scan lock, or detailed per-stage failure codes. The fresh checkout adds bounded per-stage reason propagation and hook coverage reporting. The specific underlying scanner failure that caused the prior blocker remains unidentified without its report.
