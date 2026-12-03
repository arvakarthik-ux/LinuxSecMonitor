"""Read ClamAV engine and signature freshness from its own version output."""

from __future__ import annotations

import re
import subprocess
from datetime import datetime, timezone
from functools import lru_cache


@lru_cache(maxsize=1)
def signature_info() -> dict[str, object]:
    """Return bounded local engine/database metadata; never infer freshness."""
    try:
        completed = subprocess.run(
            ["/usr/bin/clamscan", "--version"],
            capture_output=True, text=True, timeout=5, check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"engine_version": "unavailable", "signature_version": "unavailable", "signature_date": None, "age_days": None}
    output = (completed.stdout or "").strip().splitlines()
    if completed.returncode != 0 or not output:
        return {"engine_version": "unavailable", "signature_version": "unavailable", "signature_date": None, "age_days": None}
    match = re.fullmatch(r"(.+?)/(\d+)/(.+)", output[0].strip())
    if not match:
        return {"engine_version": output[0][:160], "signature_version": "unavailable", "signature_date": None, "age_days": None}
    engine, version, raw_date = match.groups()
    try:
        date = datetime.strptime(raw_date.strip(), "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    except ValueError:
        date = None
    now = datetime.now(timezone.utc)
    age = max(0, int((now - date).total_seconds() // 86400)) if date is not None else None
    return {
        "engine_version": engine[:160],
        "signature_version": version,
        "signature_date": date.date().isoformat() if date is not None else None,
        "age_days": age,
    }


def freshness_warning(info: dict[str, object]) -> str | None:
    age = info.get("age_days")
    if type(age) is int and age > 7:
        return f"WARNING: ClamAV signatures are {age} days old (over seven days)."
    if age is None:
        return "WARNING: ClamAV signature date is unavailable; freshness could not be verified."
    return None
