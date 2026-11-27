#!/usr/bin/env python3
"""Deterministic process tree, worktree, and probe directory reaper."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import signal
import sqlite3
import subprocess
import tempfile

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_DB = WORKSPACE_ROOT / "flow.db"


def kill_pid_tree(pid: int, pgid: int | None = None) -> dict:
    if pid <= 0:
        return {"pid": pid, "killed": False, "detail": "invalid pid"}
    if os.name == "nt":
        proc = subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        return {"pid": pid, "killed": proc.returncode == 0, "rc": proc.returncode, "out": (proc.stdout + proc.stderr).strip()}
    try:
        target = pgid if (pgid and pgid > 0) else pid
        os.killpg(target, signal.SIGKILL)
        return {"pid": pid, "pgid": target, "killed": True}
    except ProcessLookupError:
        return {"pid": pid, "killed": False, "detail": "already exited"}
    except Exception as exc:
        try:
            os.kill(pid, signal.SIGKILL)
            return {"pid": pid, "killed": True, "fallback": str(exc)}
        except Exception as exc2:
            return {"pid": pid, "killed": False, "detail": str(exc2)}


def reap_batch(
    db_path: pathlib.Path,
    batch_id: str | None = None,
    task_id: str | None = None,
    pid: int | None = None,
    repo_root: pathlib.Path | None = None,
    staging_worktree: pathlib.Path | None = None,
) -> dict:
    killed: list[dict] = []
    if pid:
        killed.append(kill_pid_tree(pid))

    if db_path.is_file() and (batch_id or task_id):
        conn = sqlite3.connect(str(db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            if task_id:
                rows = conn.execute("SELECT proc_id, pid, pgid FROM runtime_processes WHERE task_id = ?", (task_id,)).fetchall()
                for row in rows:
                    killed.append(kill_pid_tree(int(row["pid"]), int(row["pgid"])))
                conn.execute("DELETE FROM runtime_processes WHERE task_id = ?", (task_id,))
            elif batch_id:
                rows = conn.execute("SELECT proc_id, pid, pgid FROM runtime_processes WHERE batch_id = ?", (batch_id,)).fetchall()
                for row in rows:
                    killed.append(kill_pid_tree(int(row["pid"]), int(row["pgid"])))
                conn.execute("DELETE FROM runtime_processes WHERE batch_id = ?", (batch_id,))
            conn.commit()
        finally:
            conn.close()

    removed_dirs: list[str] = []
    if staging_worktree and staging_worktree.exists():
        if repo_root and (repo_root / ".git").exists():
            subprocess.run(
                ["git", "-C", str(repo_root), "worktree", "remove", "--force", str(staging_worktree)],
                capture_output=True,
                check=False,
            )
            subprocess.run(["git", "-C", str(repo_root), "worktree", "prune"], capture_output=True, check=False)
        if staging_worktree.exists():
            shutil.rmtree(staging_worktree, ignore_errors=True)
        removed_dirs.append(str(staging_worktree))

    if batch_id:
        for probe_base in [
            WORKSPACE_ROOT / "tmp" / "judge_probes" / batch_id,
            pathlib.Path(tempfile.gettempdir()) / "judge_probes" / batch_id,
        ]:
            if probe_base.exists():
                shutil.rmtree(probe_base, ignore_errors=True)
                removed_dirs.append(str(probe_base))

    return {"ok": True, "killed": killed, "removed_dirs": removed_dirs}


def main() -> int:
    p = argparse.ArgumentParser(description="Deterministic process tree & sandbox reaper")
    p.add_argument("--db", default=str(DEFAULT_DB))
    p.add_argument("--batch")
    p.add_argument("--task")
    p.add_argument("--pid", type=int)
    p.add_argument("--repo")
    p.add_argument("--worktree")
    args = p.parse_args()

    res = reap_batch(
        db_path=pathlib.Path(args.db),
        batch_id=args.batch,
        task_id=args.task,
        pid=args.pid,
        repo_root=pathlib.Path(args.repo) if args.repo else None,
        staging_worktree=pathlib.Path(args.worktree) if args.worktree else None,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
