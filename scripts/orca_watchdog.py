#!/usr/bin/env python3
"""orca_watchdog.py — 确定性心跳与超时审计脚本（零绝对路径硬编码）。"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB = WORKSPACE_ROOT / "flow.db"


def read_flow_procs(db_path: Path) -> list[dict]:
    if not db_path.is_file():
        return []
    conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=10)
    try:
        rows = conn.execute("select proc_id,role_name,pid,last_heartbeat_at from runtime_processes").fetchall()
        return [{"proc_id": r[0], "role": r[1], "pid": r[2], "hb": r[3]} for r in rows]
    finally:
        conn.close()


def audit_once(db_path: Path, stale_sec: int = 300) -> dict:
    now = time.time()
    procs = read_flow_procs(db_path)
    stale = [p for p in procs if p.get("hb") and (now - float(p["hb"])) >= stale_sec]
    orca_exe = shutil.which("orca")
    return {
        "ok": len(stale) == 0,
        "workspace": str(WORKSPACE_ROOT),
        "orca_found": bool(orca_exe),
        "active_procs": len(procs),
        "stale_procs": stale,
    }


def main() -> int:
    p = argparse.ArgumentParser(description="Anchor Vault runtime watchdog")
    p.add_argument("--db", default=str(DEFAULT_DB))
    p.add_argument("--stale-sec", type=int, default=300)
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    rep = audit_once(Path(args.db), stale_sec=args.stale_sec)
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
