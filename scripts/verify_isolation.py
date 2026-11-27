#!/usr/bin/env python3
"""Workspace physical isolation & zero-external-path leak scanner."""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import stat
import sys

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent
TEXT_EXTENSIONS = {
    ".py", ".json", ".yaml", ".yml", ".toml", ".md", ".txt",
    ".js", ".jsx", ".ts", ".tsx", ".svelte", ".html", ".css",
    ".sh", ".bat", ".cmd", ".ps1", ".rs", ".cfg", ".ini",
}
IGNORE_DIRS = {
    "__pycache__", ".git", ".pytest_cache", ".venv", "venv",
    "node_modules", ".svelte-kit", "target", "build", "dist",
    ".worktrees", ".agent-bus", "references", "tmp",
}
EXEMPT_FILENAMES = {
    "AGENTS.md", "verify_isolation.py", "MAINTENANCE.md", "HANDOFF.md",
}
ABS_PATH_RE = re.compile(r"""(?<!file:///)(?<![a-zA-Z0-9_\-\./])([a-zA-Z]:[\\/][a-zA-Z0-9_\u4e00-\u9fa5\.\-\\/]+)""")
ESCAPE_REL_RE = re.compile(r"""(?:\.\./){2,}[a-zA-Z0-9_\u4e00-\u9fa5\.\-\\/]+""")


def is_reparse_point(path: pathlib.Path) -> bool:
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        return bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    except OSError:
        return False


def scan_isolation(project_dir: pathlib.Path) -> tuple[int, dict]:
    root = project_dir.resolve()
    root_norm = str(root).replace("\\", "/").lower()
    leaks: dict[str, list[dict]] = {}
    scanned = 0

    for cur, dirs, files in os.walk(root):
        dirs[:] = [
            d for d in dirs
            if d not in IGNORE_DIRS and not is_reparse_point(pathlib.Path(cur) / d)
        ]
        for fname in files:
            fp = pathlib.Path(cur) / fname
            if fp.suffix.lower() not in TEXT_EXTENSIONS:
                continue
            scanned += 1
            if fp.name in EXEMPT_FILENAMES:
                continue
            rel = fp.relative_to(root).as_posix()
            file_issues: list[dict] = []
            for lineno, line in enumerate(fp.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                m_rel = ESCAPE_REL_RE.search(line)
                if m_rel:
                    try:
                        resolved_rel = (fp.parent / m_rel.group(0)).resolve()
                        if not str(resolved_rel).replace("\\", "/").lower().startswith(root_norm):
                            file_issues.append({"line": lineno, "match": m_rel.group(0), "reason": "escaping relative path"})
                    except OSError:
                        file_issues.append({"line": lineno, "match": m_rel.group(0), "reason": "escaping relative path"})
                for m in ABS_PATH_RE.finditer(line):
                    matched = re.sub(r"/+", "/", m.group(1).replace("\\", "/"))
                    if matched.endswith(("/s", "/d", "/w", "/b", "/n", "/t")):
                        continue
                    low = matched.lower()
                    if low.startswith(root_norm) or low.startswith("d:/obsidian") or low.startswith("c:/windows"):
                        continue
                    file_issues.append({"line": lineno, "match": m.group(1), "reason": "external absolute path"})
            if file_issues:
                leaks[rel] = file_issues

    total_leaks = sum(len(v) for v in leaks.values())
    ok = total_leaks == 0
    return (0 if ok else 1), {"ok": ok, "scanned": scanned, "total_leaks": total_leaks, "leaks": leaks}


def main() -> int:
    p = argparse.ArgumentParser(description="Verify workspace physical isolation")
    p.add_argument("--project", default=str(WORKSPACE_ROOT))
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    rc, rep = scan_isolation(pathlib.Path(args.project))
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        status = "PASS" if rep["ok"] else "FAIL"
        print(f"[{status}] verify_isolation: scanned={rep['scanned']} leaks={rep['total_leaks']}")
        for rel, items in rep["leaks"].items():
            for iss in items:
                print(f"  {rel}:{iss['line']} [{iss['match']}] ({iss['reason']})")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
