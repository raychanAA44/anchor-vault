#!/usr/bin/env python3
"""Check git diff + untracked files against ticket/spec ALLOWED_FILES whitelist."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_allowed_files(ticket_path: pathlib.Path) -> list[str]:
    text = ticket_path.read_text(encoding="utf-8")
    if ticket_path.suffix.lower() == ".json":
        data = json.loads(text)
        return [str(x).replace("\\", "/").removeprefix("./") for x in data.get("allowed_files", [])]
    allowed: list[str] = []
    capture = False
    for line in text.splitlines():
        if re.match(r"^\s*ALLOWED_FILES\s*:", line):
            capture = True
            continue
        if capture:
            m = re.match(r"^\s*-\s+(.+?)\s*$", line)
            if m:
                allowed.append(m.group(1).strip().strip("`'\"").replace("\\", "/").removeprefix("./"))
            elif line.strip() and not line.strip().startswith("#"):
                break
    return allowed


def git_changed_files(repo_root: pathlib.Path) -> list[str]:
    if not (repo_root / ".git").exists():
        return []
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "status", "--porcelain"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    changed: list[str] = []
    for line in proc.stdout.splitlines():
        if len(line) < 4:
            continue
        raw = line[3:].strip()
        if " -> " in raw:
            raw = raw.split(" -> ", 1)[1].strip()
        changed.append(raw.strip('"').replace("\\", "/").removeprefix("./"))
    return changed


def main() -> int:
    p = argparse.ArgumentParser(description="Validate changed files against ticket whitelist")
    p.add_argument("--repo", default=str(WORKSPACE_ROOT))
    p.add_argument("--ticket", default=str(WORKSPACE_ROOT / ".agent-bus" / "TASK_TICKET.md"))
    p.add_argument("--files", nargs="*", default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    repo = pathlib.Path(args.repo)
    allowed = set(load_allowed_files(pathlib.Path(args.ticket))) if args.ticket and pathlib.Path(args.ticket).is_file() else set()
    changed = [f.replace("\\", "/").removeprefix("./") for f in args.files] if args.files is not None else git_changed_files(repo)

    if not changed:
        rep = {"ok": True, "changed": [], "violations": [], "note": "clean working tree"}
        print(json.dumps(rep, ensure_ascii=False, indent=2) if args.json else "[PASS] check_diff_whitelist: clean working tree")
        return 0

    violations = [f for f in changed if allowed and f not in allowed]
    ok = len(violations) == 0 and bool(allowed)
    rep = {"ok": ok, "allowed": sorted(allowed), "changed": changed, "violations": violations}
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(f"[{'PASS' if ok else 'FAIL'}] check_diff_whitelist: changed={len(changed)} violations={violations}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
