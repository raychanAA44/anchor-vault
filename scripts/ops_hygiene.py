#!/usr/bin/env python3
"""ops_hygiene.py — 工作区现场巡检与清理（默认只读 Dry-Run）。"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import time

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
WORKSPACE_ROOT = SCRIPTS_DIR.parent
DEFAULT_DB = WORKSPACE_ROOT / "flow.db"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from flowctl import cmd_gc


def scan_hygiene(repo_root: pathlib.Path, db_path: pathlib.Path, stale_hours: int = 24) -> dict:
    stale_cutoff = time.time() - stale_hours * 3600
    stale_configs: list[str] = []
    run_cfg_dir = repo_root / "tmp" / "run_configs"
    if run_cfg_dir.is_dir():
        for p in sorted(run_cfg_dir.glob("*.json")):
            if p.stat().st_mtime < stale_cutoff:
                stale_configs.append(p.relative_to(repo_root).as_posix())

    active_leases = 0
    active_procs = 0
    if db_path.is_file():
        conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=5)
        try:
            active_leases = conn.execute("SELECT COUNT(*) FROM file_leases").fetchone()[0]
            active_procs = conn.execute("SELECT COUNT(*) FROM runtime_processes").fetchone()[0]
        finally:
            conn.close()

    git_dirty = []
    if (repo_root / ".git").exists():
        p = subprocess.run(["git", "-C", str(repo_root), "status", "--porcelain"], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        git_dirty = [l for l in p.stdout.splitlines() if l.strip()]

    return {
        "ok": True,
        "workspace": str(repo_root),
        "stale_run_configs": stale_configs,
        "active_leases": active_leases,
        "active_procs": active_procs,
        "git_dirty_count": len(git_dirty),
    }


def main() -> int:
    p = argparse.ArgumentParser(description="Workspace hygiene check (dry-run by default)")
    p.add_argument("--repo", default=str(WORKSPACE_ROOT))
    p.add_argument("--db", default=str(DEFAULT_DB))
    p.add_argument("--apply", action="store_true")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    repo = pathlib.Path(args.repo)
    db = pathlib.Path(args.db)
    rep = scan_hygiene(repo, db)
    if args.apply:
        for rel in rep["stale_run_configs"]:
            (repo / rel).unlink(missing_ok=True)
        if db.is_file():
            rep["gc"] = cmd_gc(db, stale_minutes=30, repo_root=repo)
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
