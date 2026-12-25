# Gates: Remaining Linux Development Blockers

OWNS: tests/test_git_integration.py, tests/test_repo_preexec_interception.py, tests/test_wrapper_commands.py, tests/test_wrapper_core.py, tests/test_wrapper_installed_wheel.py

Scope: Resolve the reported wrapper test, Git fixture, and package-build blockers without weakening runtime fail-closed behavior.

- [x] G1: Wrapper classification, clone review, and fixture tests pass.
  CHECK: PATH=/usr/bin:/bin .venv/bin/python -B -m pytest -q -p no:cacheprovider tests/test_git_integration.py tests/test_wrapper_commands.py tests/test_wrapper_core.py
  EXPECT: /191 passed, 1 skipped in/
  EVIDENCE: automatic-evidence=v1; definition-sha256=3c9e9d19255623a9c204bc188f979b92ba0f9c6262733aa5f395380d4310bae4; exit=0; EXPECT=matched; output-sha256=53cd0b30a4413a752ecda70e9d9049877bbd5ddfac9bd53b0cf50c6160688197; output-bytes=271; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries

- [x] G2: Installed-package and pre-execution integration tests pass.
  CHECK: PATH=/usr/bin:/bin .venv/bin/python -B -m pytest -q -p no:cacheprovider tests/test_repo_preexec_interception.py tests/test_wrapper_installed_wheel.py
  EXPECT: /63 passed in/
  EVIDENCE: automatic-evidence=v1; definition-sha256=7258a0c615303bd113467930c5bb7955a5cfd86c20bf3d52a9c81ab6f7bc064f; exit=0; EXPECT=matched; output-sha256=43204f3e482959dc807b3100e22f7d38e178238dbce35c1a685d8528546dbce3; output-bytes=110; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries

- [x] G3: Non-live, non-privileged full test suite passes.
  CHECK: PATH=/usr/bin:/bin .venv/bin/python -B -m pytest -q -p no:cacheprovider -m "not live_osv and not live_debian_osv and not real_apt"
  EXPECT: /1123 passed, 3 skipped, 9 deselected in/
  EVIDENCE: automatic-evidence=v1; definition-sha256=6a17d1fcbbf417df1f78075b7b6caa2f88e178a6990f784ca5e471c8afab94ac; exit=0; EXPECT=matched; output-sha256=c33cb2be0f4d7508666dfeb0774a5c2f9d944c5fa2a9b3a0f7c2c19f73ebdba7; output-bytes=1338; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries

- [x] G4: Desktop session variables are passed only to the exact VS Code launcher after review.
  CHECK: PATH=/usr/bin:/bin .venv/bin/python -B -m pytest -q -p no:cacheprovider tests/test_child_environment.py tests/test_wrapper_core.py
  EXPECT: /128 passed in/
  EVIDENCE: automatic-evidence=v1; definition-sha256=62deb87286c988c0dbcf5bc165f0eab666c71e4b3bd022c69667f10ed0a0db59; exit=0; EXPECT=matched; output-sha256=9951a34306146bc9d118884c0009ebd00f32814581d365c09f65497d9c828476; output-bytes=180; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries

- [x] G5: Full non-live, non-privileged regression passes with the GUI launch exception.
  CHECK: PATH=/usr/bin:/bin .venv/bin/python -B -m pytest -q -p no:cacheprovider -m "not live_osv and not live_debian_osv and not real_apt"
  EXPECT: /1126 passed, 3 skipped, 9 deselected in/
  EVIDENCE: automatic-evidence=v1; definition-sha256=26997bd6537ab7ab06e04c3a0a861b7709d95e05e9f705d83b5eb672d89f2394; exit=0; EXPECT=matched; output-sha256=34e34afa3be96ba5ad42e647c7db764060e0fdaf7ca67d7953f7a4d00640580e; output-bytes=1338; shell=/bin/sh; cwd=/home/kali/LinuxSecMonitor-fresh; path=ee9875d8e59a/22 entries
