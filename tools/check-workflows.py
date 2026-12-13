#!/usr/bin/env python3
"""Zero-dependency GitHub Actions workflow security linter.

Enforces:
1. Valid YAML syntax (when PyYAML is available).
2. Explicit top-level `permissions:` declaration.
3. Exact 40-character lowercase hex commit SHA pinning on every third-party `uses:`.
4. No public cache push credentials (`ATTIC_TOKEN_PUBLIC`, `attic-token-public`,
   `public-cache`) inside test/lint/cargo jobs.
"""

from __future__ import annotations

import pathlib
import re
import sys

USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
FULL_SHA_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
JOB_HEADER_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$")
FORBIDDEN_IN_TEST_JOBS = (
    "ATTIC_TOKEN_PUBLIC",
    "attic-token-public",
    "public-cache",
)
UNPRIVILEGED_JOB_NAMES = {"cargo", "test", "tests", "lint", "workflow-lint", "check"}


def check_file(path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        yaml = None

    if yaml is not None:
        try:
            doc = yaml.safe_load(text)
            if not isinstance(doc, dict):
                errors.append(f"{path}: root YAML document must be a mapping")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{path}: invalid YAML: {exc}")

    has_permissions = any(re.match(r"^permissions:\s*", line) for line in lines)
    if not has_permissions:
        errors.append(f"{path}: missing top-level `permissions:` block")

    in_jobs = False
    current_job: str | None = None
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            in_jobs = True
            current_job = None
            continue
        if in_jobs and not line.startswith(" "):
            in_jobs = False
            current_job = None

        if in_jobs:
            m_job = JOB_HEADER_RE.match(line)
            if m_job:
                current_job = m_job.group(1)

        m_uses = USES_RE.match(line)
        if m_uses:
            target = m_uses.group(1).strip("'\"")
            if not target.startswith("./") and not target.startswith("docker://"):
                if not FULL_SHA_RE.match(target):
                    errors.append(
                        f"{path}:{idx}: action `{target}` must be pinned to an exact 40-char commit SHA"
                    )

        if current_job in UNPRIVILEGED_JOB_NAMES:
            for token in FORBIDDEN_IN_TEST_JOBS:
                if token in line:
                    errors.append(
                        f"{path}:{idx}: unprivileged job `{current_job}` must not reference `{token}`"
                    )

    return errors


def main() -> int:
    root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(".")
    wf_dir = root / ".github" / "workflows"
    files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
    if not files:
        print(f"ERROR: no workflow files found under {wf_dir}", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    for wf in files:
        all_errors.extend(check_file(wf))

    if all_errors:
        for err in all_errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(f"OK: {len(files)} workflow file(s) passed security and SHA-pinning lint")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
