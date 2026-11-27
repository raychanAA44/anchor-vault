#!/usr/bin/env python3
"""Deterministic Orchestrator Engine: drives flow.db states, file_leases wakeups, Staging Harness & GC."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import time

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
WORKSPACE_ROOT = SCRIPTS_DIR.parent
DEFAULT_DB = WORKSPACE_ROOT / "flow.db"
DEFAULT_REPO = WORKSPACE_ROOT

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from flowctl import cmd_acquire_leases, cmd_gc, cmd_status, init_db
from kill_process_tree import reap_batch
from test_harness import start_staging_harness


def run_once(
    db_path: pathlib.Path,
    repo_root: pathlib.Path,
    dry_run: bool = True,
    backend_cmd: str | None = None,
    frontend_cmd: str | None = None,
) -> dict:
    init_db(db_path)
    gc_res = cmd_gc(db_path, stale_minutes=30, repo_root=repo_root)
    st = cmd_status(db_path)
    if st["calibration"].get("queue_paused"):
        return {"ok": True, "paused": True, "reason": "CALIBRATION_CHECKPOINT", "gc": gc_res, "actions": []}

    actions: list[dict] = []
    for t in st["tasks"]:
        if t["state"] == "WAITING_LOCK" and t.get("spec_path"):
            res = cmd_acquire_leases(db_path, t["task_id"], ttl=3600)
            actions.append({"step": "wake_lock", "task_id": t["task_id"], "result": res})

    st = cmd_status(db_path)
    for b in st["batches"]:
        if b["status"] == "STAGING":
            batch_id = b["batch_id"]
            if dry_run:
                actions.append({"step": "staging_harness_dry_run", "batch_id": batch_id, "staging_worktree": b["staging_worktree"]})
            else:
                h_res = start_staging_harness(
                    batch_id=batch_id,
                    staging_dir=repo_root,
                    db_path=db_path,
                    backend_cmd=backend_cmd,
                    frontend_cmd=frontend_cmd,
                )
                actions.append({"step": "staging_harness", "batch_id": batch_id, "result": h_res})
                reap_batch(db_path, batch_id=batch_id, repo_root=repo_root)

    return {"ok": True, "paused": False, "gc": gc_res, "actions": actions}


def main() -> int:
    p = argparse.ArgumentParser(description="V2.1 Deterministic Orchestrator Loop")
    p.add_argument("--db", default=os.environ.get("FLOW_DB", str(DEFAULT_DB)))
    p.add_argument("--repo", default=str(DEFAULT_REPO))
    p.add_argument("--once", action="store_true")
    p.add_argument("--watch", type=int, default=0, help="Poll interval seconds")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--backend-cmd")
    p.add_argument("--frontend-cmd")
    args = p.parse_args()

    db_path = pathlib.Path(args.db)
    repo_root = pathlib.Path(args.repo)

    if args.watch > 0:
        while True:
            res = run_once(db_path, repo_root, dry_run=args.dry_run, backend_cmd=args.backend_cmd, frontend_cmd=args.frontend_cmd)
            print(json.dumps(res, ensure_ascii=False))
            time.sleep(args.watch)
    else:
        res = run_once(db_path, repo_root, dry_run=args.dry_run, backend_cmd=args.backend_cmd, frontend_cmd=args.frontend_cmd)
        print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
