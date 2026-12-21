"""Install pre-commit wiring for the SENTINEL gate (S6).

Two modes:
  --pre-commit  print the .pre-commit-config.yaml block with the pinned release rev
  --plain       write .git/hooks/pre-commit that gates staged files

The plain hook never overwrites a user hook without a backup.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

PRE_COMMIT_REV = "v11.0.0"
PRE_COMMIT_BLOCK = (
    "repos:\n"
    "  - repo: https://github.com/shreyas-tech7/sentinel\n"
    f"    rev: {PRE_COMMIT_REV}\n"
    "    hooks:\n"
    "      - id: sentinel-gate\n"
)

PLAIN_HOOK = """#!/bin/sh
# Installed by sentinel install-hook --plain
files=$(git diff --cached --name-only --diff-filter=ACMR)
if [ -z "$files" ]; then
  exit 0
fi
if command -v sentinel >/dev/null 2>&1; then
  git diff --cached --name-only --diff-filter=ACMR -z | xargs -0 sentinel gate
else
  git diff --cached --name-only --diff-filter=ACMR -z | xargs -0 python3 -m sentinel gate
fi
"""


class HookError(RuntimeError):
    """Bad git context or refusing to overwrite a backup."""


def pre_commit_block() -> str:
    return PRE_COMMIT_BLOCK


def _run_git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "unknown error"
        raise HookError(f"git {' '.join(args)} failed: {detail}")
    return proc.stdout.strip()


def install_plain_hook(cwd: str | Path | None = None) -> str:
    """Write .git/hooks/pre-commit and return a short status message."""
    start = Path(cwd) if cwd is not None else Path.cwd()
    root = Path(_run_git(start, "rev-parse", "--show-toplevel"))
    hooks_dir = Path(_run_git(root, "rev-parse", "--git-path", "hooks"))
    if not hooks_dir.is_absolute():
        hooks_dir = root / hooks_dir
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook = hooks_dir / "pre-commit"
    backup = hooks_dir / ".pre-commit.sentinel-backup"
    notes: list[str] = []
    if hook.exists():
        if backup.exists():
            raise HookError(
                f"refusing to overwrite existing backup {backup.relative_to(root)}. "
                "Restore or remove it before installing."
            )
        shutil.copy2(hook, backup)
        notes.append(f"Backed up existing hook as {backup.relative_to(root)}.")
    hook.write_text(PLAIN_HOOK, encoding="utf-8")
    hook.chmod(0o755)
    notes.insert(0, f"Installed plain pre-commit hook at {hook.relative_to(root)}.")
    return "\n".join(notes)
