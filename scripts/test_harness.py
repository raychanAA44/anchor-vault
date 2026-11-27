#!/usr/bin/env python3
"""Dynamic-port Test Harness & Sanity Sandbox for STAGING_INTEGRATION."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shlex
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
WORKSPACE_ROOT = SCRIPTS_DIR.parent
DEFAULT_DB = WORKSPACE_ROOT / "flow.db"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from kill_process_tree import reap_batch


def allocate_free_ports(count: int = 2) -> list[int]:
    socks: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(int(s.getsockname()[1]))
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    return ports


def _spawn_service(cmd_str: str | list[str], cwd: pathlib.Path, env: dict[str, str]) -> subprocess.Popen:
    if isinstance(cmd_str, list):
        argv = list(cmd_str)
    elif os.name == "nt":
        argv = [a.strip("\"\x27") for a in shlex.split(cmd_str, posix=False)]
    else:
        argv = shlex.split(cmd_str, posix=True)
    popen_kwargs: dict = {
        "cwd": str(cwd),
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True
    return subprocess.Popen(argv, **popen_kwargs)


def _register_proc(db_path: pathlib.Path, proc_id: str, batch_id: str, role_name: str, pid: int, ports: dict) -> None:
    if not db_path.is_file():
        return
    now = int(time.time())
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute(
            "INSERT OR REPLACE INTO runtime_processes (proc_id, task_id, batch_id, role_name, pid, pgid, assigned_ports, started_at, last_heartbeat_at) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?)",
            (proc_id, batch_id, role_name, pid, pid, json.dumps(ports), now, now),
        )
        conn.commit()
    finally:
        conn.close()


def poll_http_200(url: str, timeout_sec: float = 30.0) -> tuple[bool, int | None, str]:
    deadline = time.monotonic() + timeout_sec
    last_err = ""
    while time.monotonic() < deadline:
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status == 200:
                    return True, 200, "OK"
                last_err = f"HTTP {resp.status}"
        except urllib.error.HTTPError as exc:
            last_err = f"HTTP {exc.code}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.25)
    return False, None, last_err


def prepare_probe_dir(batch_id: str) -> pathlib.Path:
    probe_dir = WORKSPACE_ROOT / "tmp" / "judge_probes" / batch_id
    probe_dir.mkdir(parents=True, exist_ok=True)
    return probe_dir


def run_app_smoke(staging_dir: pathlib.Path) -> dict:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    checks: list[dict] = []
    for script_name in ("verify_freeze_list.py", "gate_e2e_zero_arg.py"):
        sp = staging_dir / "scripts" / script_name
        if sp.is_file():
            p = subprocess.run(
                [sys.executable, "-X", "utf8", str(sp), "--repo", str(staging_dir), "--json"],
                cwd=str(staging_dir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            checks.append({"check": script_name, "ok": p.returncode == 0, "rc": p.returncode})
    ok = all(c["ok"] for c in checks) if checks else True
    return {"ok": ok, "mode": "app_smoke", "checks": checks}


def start_staging_harness(
    batch_id: str,
    staging_dir: pathlib.Path,
    db_path: pathlib.Path,
    backend_cmd: str | None = None,
    frontend_cmd: str | None = None,
    health_path: str = "/healthz",
    health_timeout: float = 30.0,
) -> dict:
    be_port, fe_port = allocate_free_ports(2)
    probe_dir = prepare_probe_dir(batch_id)
    tmp_db = pathlib.Path(tempfile.gettempdir()) / f"staging_{batch_id}.db"

    env = dict(os.environ)
    env.update({
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "STAGING_BACKEND_PORT": str(be_port),
        "STAGING_FRONTEND_PORT": str(fe_port),
        "STAGING_API_URL": f"http://127.0.0.1:{be_port}",
        "STAGING_BASE_URL": f"http://127.0.0.1:{fe_port}",
        "STAGING_DB_PATH": str(tmp_db),
        "JUDGE_PROBE_DIR": str(probe_dir),
    })

    pids: list[int] = []
    try:
        if backend_cmd:
            bp = _spawn_service(backend_cmd, staging_dir, env)
            pids.append(bp.pid)
            _register_proc(db_path, f"staging-be-{batch_id}", batch_id, "staging-backend", bp.pid, {"backend": be_port})
            ok_be, status_be, err_be = poll_http_200(f"http://127.0.0.1:{be_port}{health_path}", timeout_sec=health_timeout)
            if not ok_be:
                reap_batch(db_path, batch_id=batch_id)
                return {"ok": False, "stage": "backend_healthcheck", "error": err_be, "status": status_be, "backend_port": be_port}

        if frontend_cmd:
            fp = _spawn_service(frontend_cmd, staging_dir, env)
            pids.append(fp.pid)
            _register_proc(db_path, f"staging-fe-{batch_id}", batch_id, "staging-frontend", fp.pid, {"frontend": fe_port})
            ok_fe, status_fe, err_fe = poll_http_200(f"http://127.0.0.1:{fe_port}/", timeout_sec=health_timeout)
            if not ok_fe:
                reap_batch(db_path, batch_id=batch_id)
                return {"ok": False, "stage": "frontend_healthcheck", "error": err_fe, "status": status_fe, "frontend_port": fe_port}

        app_res = None
        if not backend_cmd and not frontend_cmd:
            app_res = run_app_smoke(staging_dir)
            if not app_res["ok"]:
                return {"ok": False, "stage": "app_smoke", "app_smoke": app_res}

        return {
            "ok": True,
            "batch_id": batch_id,
            "backend_url": f"http://127.0.0.1:{be_port}" if backend_cmd else None,
            "frontend_url": f"http://127.0.0.1:{fe_port}" if frontend_cmd else None,
            "backend_port": be_port,
            "frontend_port": fe_port,
            "probe_dir": str(probe_dir),
            "pids": pids,
            "app_smoke": app_res,
        }
    except Exception as exc:
        reap_batch(db_path, batch_id=batch_id)
        return {"ok": False, "stage": "exception", "error": str(exc)}


def main() -> int:
    p = argparse.ArgumentParser(description="Dynamic-port Staging Test Harness")
    p.add_argument("--batch", required=True)
    p.add_argument("--staging-dir", default=str(WORKSPACE_ROOT))
    p.add_argument("--db", default=str(DEFAULT_DB))
    p.add_argument("--backend-cmd")
    p.add_argument("--frontend-cmd")
    p.add_argument("--health-path", default="/healthz")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--stop", action="store_true")
    args = p.parse_args()

    res = start_staging_harness(
        batch_id=args.batch,
        staging_dir=pathlib.Path(args.staging_dir),
        db_path=pathlib.Path(args.db),
        backend_cmd=args.backend_cmd,
        frontend_cmd=args.frontend_cmd,
        health_path=args.health_path,
        health_timeout=args.timeout,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    if args.stop:
        reap_batch(pathlib.Path(args.db), batch_id=args.batch)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
