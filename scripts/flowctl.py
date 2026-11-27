#!/usr/bin/env python3
"""flowctl: Single-entry deterministic state machine CLI for V2.1 flow.db (SQLite WAL + CAS)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import time
from typing import Any

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
WORKSPACE_ROOT = SCRIPTS_DIR.parent
DEFAULT_DB = WORKSPACE_ROOT / "flow.db"
DEFAULT_REPO = WORKSPACE_ROOT

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from code_map_gen import generate_code_map
from gate_l0 import FROZEN_FILES, run_l0_gate
from kill_process_tree import reap_batch
from schema_validator import validate_file

DDL = """
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS task_batches (
    batch_id TEXT PRIMARY KEY,
    intent_id TEXT NOT NULL,
    tier TEXT NOT NULL CHECK (tier IN ('micro', 'feature', 'arch')),
    contract_hash TEXT,
    integration_branch TEXT,
    staging_worktree TEXT,
    status TEXT NOT NULL CHECK (status IN ('OPEN', 'STAGING', 'JUDGING', 'MERGE_READY', 'MERGED', 'ESCALATED', 'ABORTED')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    batch_id TEXT NOT NULL,
    lane TEXT NOT NULL CHECK (lane IN ('backend', 'frontend', 'fullstack')),
    owner_role TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN (
        'INTAKE', 'CONTRACT_ACK', 'COMPILING', 'WAITING_QUERY', 'WAITING_LOCK',
        'BUILDING', 'L0_GATE', 'STAGING_INTEGRATION', 'L1_JUDGE',
        'MERGE_READY', 'MERGED', 'ESCALATED', 'ABORTED'
    )),
    worktree_path TEXT,
    branch_name TEXT,
    spec_path TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    query_retry_count INTEGER NOT NULL DEFAULT 0,
    l0_retry_count INTEGER NOT NULL DEFAULT 0,
    judge_retry_count INTEGER NOT NULL DEFAULT 0,
    token_spent INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (batch_id) REFERENCES task_batches(batch_id)
);

CREATE TABLE IF NOT EXISTS file_leases (
    file_path TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    acquired_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS runtime_processes (
    proc_id TEXT PRIMARY KEY,
    task_id TEXT,
    batch_id TEXT,
    role_name TEXT NOT NULL,
    pid INTEGER NOT NULL,
    pgid INTEGER NOT NULL,
    assigned_ports TEXT,
    started_at INTEGER NOT NULL,
    last_heartbeat_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    from_state TEXT,
    to_state TEXT,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inbox_events (
    inbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    title TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'RESOLVED')),
    created_at INTEGER NOT NULL,
    resolved_at INTEGER
);

CREATE TABLE IF NOT EXISTS calibration_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    merges_since_calibration INTEGER NOT NULL DEFAULT 0,
    calibration_threshold INTEGER NOT NULL DEFAULT 3,
    queue_paused INTEGER NOT NULL DEFAULT 0,
    last_calibrated_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_tasks_state ON tasks(state);
CREATE INDEX IF NOT EXISTS idx_tasks_batch ON tasks(batch_id);
CREATE INDEX IF NOT EXISTS idx_leases_task ON file_leases(task_id);
"""


class FlowError(RuntimeError):
    pass


def now_ts() -> int:
    return int(time.time())


def _runtime_root(db_path: pathlib.Path) -> pathlib.Path:
    return db_path.parent


def connect_db(db_path: pathlib.Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: pathlib.Path) -> None:
    conn = connect_db(db_path)
    try:
        conn.executescript(DDL)
        conn.execute(
            "INSERT OR IGNORE INTO calibration_state (id, merges_since_calibration, calibration_threshold, queue_paused, last_calibrated_at) VALUES (1, 0, 3, 0, ?)",
            (now_ts(),),
        )
        conn.commit()
    finally:
        conn.close()


def log_audit(conn: sqlite3.Connection, entity_type: str, entity_id: str, actor: str, from_state: str | None, to_state: str | None, payload: dict) -> None:
    conn.execute(
        "INSERT INTO audit_events (entity_type, entity_id, actor, from_state, to_state, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (entity_type, entity_id, actor, from_state, to_state, json.dumps(payload, ensure_ascii=False), now_ts()),
    )


def emit_inbox(conn: sqlite3.Connection, event_type: str, entity_id: str, title: str, payload: dict, root_dir: pathlib.Path = WORKSPACE_ROOT) -> int:
    ts = now_ts()
    cur = conn.execute(
        "INSERT INTO inbox_events (event_type, entity_id, title, payload_json, status, created_at) VALUES (?, ?, ?, ?, 'PENDING', ?)",
        (event_type, entity_id, title, json.dumps(payload, ensure_ascii=False), ts),
    )
    inbox_dir = root_dir / "artifacts" / "inbox"
    inbox_dir.mkdir(parents=True, exist_ok=True)
    card_path = inbox_dir / f"{cur.lastrowid}_{event_type}_{entity_id}.json"
    card_path.write_text(
        json.dumps({"inbox_id": cur.lastrowid, "event_type": event_type, "entity_id": entity_id, "title": title, "payload": payload, "created_at": ts}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return int(cur.lastrowid)


def cas_transition(
    conn: sqlite3.Connection,
    task_id: str,
    expected_state: str,
    next_state: str,
    expected_version: int,
    actor: str,
    extra_updates: dict[str, Any] | None = None,
    audit_payload: dict[str, Any] | None = None,
) -> int:
    sets = ["state = ?", "version = version + 1", "updated_at = ?"]
    params: list[Any] = [next_state, now_ts()]
    for col, val in (extra_updates or {}).items():
        sets.append(f"{col} = ?")
        params.append(val)
    params.extend([task_id, expected_state, expected_version])
    sql = f"UPDATE tasks SET {', '.join(sets)} WHERE task_id = ? AND state = ? AND version = ?"
    cur = conn.execute(sql, params)
    if cur.rowcount != 1:
        raise FlowError(f"CAS conflict on task {task_id}: expected state={expected_state}, version={expected_version}")
    log_audit(conn, "task", task_id, actor, expected_state, next_state, audit_payload or {})
    return expected_version + 1


def sync_active_state_md(db_path: pathlib.Path) -> None:
    conn = connect_db(db_path)
    try:
        batches = conn.execute("SELECT * FROM task_batches ORDER BY updated_at DESC LIMIT 20").fetchall()
        tasks = conn.execute("SELECT * FROM tasks ORDER BY updated_at DESC LIMIT 40").fetchall()
        leases = conn.execute("SELECT * FROM file_leases ORDER BY acquired_at DESC").fetchall()
        cal = conn.execute("SELECT * FROM calibration_state WHERE id = 1").fetchone()
        inbox_cnt = conn.execute("SELECT COUNT(*) FROM inbox_events WHERE status = 'PENDING'").fetchone()[0]
    finally:
        conn.close()

    lines = [
        "# 01_ACTIVE_STATE (SSOT Projection from flow.db)",
        "",
        f"- Updated: `{time.strftime('%Y-%m-%d %H:%M:%S')}`",
        f"- Queue Paused (Calibration): `{bool(cal['queue_paused']) if cal else False}` | Merges Since Calibration: `{cal['merges_since_calibration'] if cal else 0}/{cal['calibration_threshold'] if cal else 3}` | Boss Inbox Pending: `{inbox_cnt}`",
        "",
        "## Active Batches",
        "| batch_id | tier | status | intent_id | contract_hash |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for b in batches:
        lines.append(f"| `{b['batch_id']}` | `{b['tier']}` | `{b['status']}` | `{b['intent_id']}` | `{(b['contract_hash'] or '')[:19]}` |")
    lines.extend(["", "## Tasks", "| task_id | batch_id | lane | owner_role | state | ver | retries(Q/L0/J) |", "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |"])
    for t in tasks:
        lines.append(
            f"| `{t['task_id']}` | `{t['batch_id']}` | `{t['lane']}` | `{t['owner_role']}` | `{t['state']}` | {t['version']} | {t['query_retry_count']}/{t['l0_retry_count']}/{t['judge_retry_count']} |"
        )
    lines.extend(["", f"## File Leases ({len(leases)})"])
    for l in leases[:25]:
        lines.append(f"- `{l['file_path']}` -> `{l['task_id']}` (expires `{l['expires_at']}`)")

    agent_dir = _runtime_root(db_path) / ".agent"
    agent_dir.mkdir(parents=True, exist_ok=True)
    (agent_dir / "01_ACTIVE_STATE.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _run_merge_hard_gates(repo_root: pathlib.Path) -> dict[str, Any]:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}

    freeze_script = repo_root / "scripts" / "verify_freeze_list.py"
    if not freeze_script.is_file():
        raise FlowError(f"HARD_GATE_FREEZE_MISSING: {freeze_script} not found")
    p_freeze = subprocess.run(
        [sys.executable, "-X", "utf8", str(freeze_script), "--repo", str(repo_root), "--json"],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if p_freeze.returncode != 0:
        detail = ((p_freeze.stdout or "") + "\n" + (p_freeze.stderr or "")).strip()[-600:]
        raise FlowError(f"HARD_GATE_FREEZE_FAILED (rc={p_freeze.returncode}): {detail}")

    zero_arg_script = repo_root / "scripts" / "gate_e2e_zero_arg.py"
    if not zero_arg_script.is_file():
        raise FlowError(f"HARD_GATE_ZERO_ARG_MISSING: {zero_arg_script} not found")
    p_zero = subprocess.run(
        [sys.executable, "-X", "utf8", str(zero_arg_script), "--repo", str(repo_root), "--json"],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if p_zero.returncode != 0:
        detail = ((p_zero.stdout or "") + "\n" + (p_zero.stderr or "")).strip()[-800:]
        raise FlowError(f"HARD_GATE_ZERO_ARG_FAILED (rc={p_zero.returncode}): {detail}")

    return {"freeze_rc": 0, "zero_arg_rc": 0}


def _role_for_lane(lane: str) -> str:
    return "ux-lead" if lane == "frontend" else "commander"


def cmd_intake(db_path: pathlib.Path, file_path: pathlib.Path, repo_root: pathlib.Path | None = None) -> dict:
    ok, intent, errs = validate_file(file_path, "intent")
    if not ok:
        raise FlowError("Schema validation failed (intent): " + "; ".join(errs))

    batch_id = intent["batch_id"]
    intent_id = intent["intent_id"]
    tier = intent["tier"]
    lanes = intent["lanes"]
    ts = now_ts()

    conn = connect_db(db_path)
    try:
        cal = conn.execute("SELECT queue_paused FROM calibration_state WHERE id = 1").fetchone()
        if cal and cal["queue_paused"]:
            raise FlowError("Dispatch queue is PAUSED for panorama calibration; run approve --entity CALIBRATION --action resume_calibration first.")

        slug = batch_id.replace("BATCH-", "")
        init_state = "COMPILING" if tier == "micro" else "CONTRACT_ACK"
        conn.execute(
            "INSERT INTO task_batches (batch_id, intent_id, tier, contract_hash, integration_branch, staging_worktree, status, created_at, updated_at) VALUES (?, ?, ?, NULL, ?, ?, 'OPEN', ?, ?)",
            (batch_id, intent_id, tier, f"integration/{slug}", f".worktrees/staging-{slug}", ts, ts),
        )
        created_tasks: list[dict] = []
        for lane in lanes:
            suffix = {"backend": "BE", "frontend": "FE", "fullstack": "FS"}[lane]
            task_id = f"T-{slug}-{suffix}"
            owner = _role_for_lane(lane)
            wt_default = ".worktrees/fe-ux" if lane == "frontend" else ".worktrees/be-core"
            branch = f"feat/{slug}-{lane}"
            conn.execute(
                "INSERT INTO tasks (task_id, batch_id, lane, owner_role, state, worktree_path, branch_name, spec_path, version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 1, ?, ?)",
                (task_id, batch_id, lane, owner, init_state, wt_default, branch, ts, ts),
            )
            log_audit(conn, "task", task_id, "oca-pm", "INTAKE", init_state, {"intent_id": intent_id, "tier": tier})
            created_tasks.append({"task_id": task_id, "lane": lane, "owner_role": owner, "state": init_state})
        log_audit(conn, "batch", batch_id, "oca-pm", None, "OPEN", {"intent_id": intent_id, "tier": tier, "lanes": lanes})
        conn.commit()
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return {"ok": True, "batch_id": batch_id, "tier": tier, "tasks": created_tasks}


def cmd_contract_ack(db_path: pathlib.Path, batch_id: str, contract_hash: str, decision: str, reason: str = "") -> dict:
    conn = connect_db(db_path)
    try:
        batch = conn.execute("SELECT * FROM task_batches WHERE batch_id = ?", (batch_id,)).fetchone()
        if not batch:
            raise FlowError(f"Batch not found: {batch_id}")
        tasks = conn.execute("SELECT * FROM tasks WHERE batch_id = ?", (batch_id,)).fetchall()
        ts = now_ts()
        if decision == "approve":
            conn.execute("UPDATE task_batches SET contract_hash = ?, updated_at = ? WHERE batch_id = ?", (contract_hash, ts, batch_id))
            updated = []
            for t in tasks:
                if t["state"] == "CONTRACT_ACK":
                    new_ver = cas_transition(conn, t["task_id"], "CONTRACT_ACK", "COMPILING", t["version"], "commander", audit_payload={"contract_hash": contract_hash})
                    updated.append({"task_id": t["task_id"], "state": "COMPILING", "version": new_ver})
            log_audit(conn, "batch", batch_id, "commander", batch["status"], batch["status"], {"decision": "approve", "contract_hash": contract_hash})
            conn.commit()
            res = {"ok": True, "batch_id": batch_id, "decision": "approve", "contract_hash": contract_hash, "tasks": updated}
        else:
            for t in tasks:
                if t["state"] == "CONTRACT_ACK":
                    cas_transition(conn, t["task_id"], "CONTRACT_ACK", "ESCALATED", t["version"], "commander", {"last_error": reason or "CONTRACT_REJECTED"}, {"reason": reason})
            conn.execute("UPDATE task_batches SET status = 'ESCALATED', updated_at = ? WHERE batch_id = ?", (ts, batch_id))
            emit_inbox(conn, "ESCALATED", batch_id, f"Contract ACK rejected: {batch_id}", {"reason": reason}, root_dir=db_path.parent)
            conn.commit()
            res = {"ok": True, "batch_id": batch_id, "decision": "reject", "status": "ESCALATED"}
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return res


def cmd_contract_patch(db_path: pathlib.Path, batch_id: str, patch_file: pathlib.Path) -> dict:
    ok, patch, errs = validate_file(patch_file, "contract_patch")
    if not ok:
        raise FlowError("Schema validation failed (contract_patch): " + "; ".join(errs))
    if patch["batch_id"] != batch_id:
        raise FlowError(f"Patch batch_id {patch['batch_id']} != {batch_id}")

    cpath = WORKSPACE_ROOT / patch["contract_ref"]
    if not cpath.is_file():
        cpath = db_path.parent / patch["contract_ref"]
    if not cpath.is_file():
        raise FlowError(f"Target contract not found: {cpath}")
    contract = json.loads(cpath.read_text(encoding="utf-8"))

    models = contract.setdefault("models", {})
    for model_name, fields in patch.get("add_optional_fields", {}).items():
        target_model = models.setdefault(model_name, {})
        for fname, fdef in fields.items():
            if fname in target_model:
                raise FlowError(f"Additive-Only violation: field '{model_name}.{fname}' already exists; cannot rename/mutate existing field.")
            target_model[fname] = fdef

    events = contract.setdefault("events", {})
    for ev_name, ev_def in patch.get("add_events", {}).items():
        if ev_name in events:
            raise FlowError(f"Additive-Only violation: event '{ev_name}' already exists.")
        events[ev_name] = ev_def

    cpath.write_text(json.dumps(contract, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    new_hash = "sha256:" + hashlib.sha256(cpath.read_bytes()).hexdigest()

    conn = connect_db(db_path)
    try:
        conn.execute("UPDATE task_batches SET contract_hash = ?, updated_at = ? WHERE batch_id = ?", (new_hash, now_ts(), batch_id))
        log_audit(conn, "batch", batch_id, patch["author_lane"], None, None, {"event": "ADDITIVE_CONTRACT_PATCH", "patch_id": patch["patch_id"], "new_hash": new_hash})
        conn.commit()
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return {"ok": True, "batch_id": batch_id, "patch_id": patch["patch_id"], "contract_hash": new_hash}


def _check_lane_scope(lane: str, write_scope: list[str]) -> list[str]:
    bad: list[str] = []
    for f in write_scope:
        norm = f.replace("\\", "/").removeprefix("./")
        if lane == "backend" and (
            norm.startswith("src/") or norm in ("index.html", "package.json")
            or norm.startswith("packages/mobile-capsule-ui/")
        ):
            bad.append(f)
        if lane == "frontend" and (
            norm.startswith("src-tauri/") or norm.startswith("schemas/")
            or norm.startswith("packages/browser-bridge/")
        ):
            bad.append(f)
    return bad


def cmd_submit_spec(db_path: pathlib.Path, task_id: str, spec_file: pathlib.Path) -> dict:
    ok, spec, errs = validate_file(spec_file, "spec")
    if not ok:
        raise FlowError("Schema validation failed (spec): " + "; ".join(errs))
    if spec.get("pre_slice_gate_status") != "PASSED":
        raise FlowError("Spec pre_slice_gate_status must be PASSED before submission.")

    conn = connect_db(db_path)
    try:
        task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if not task:
            raise FlowError(f"Task not found: {task_id}")
        batch = conn.execute("SELECT * FROM task_batches WHERE batch_id = ?", (task["batch_id"],)).fetchone()
        if spec["batch_id"] != task["batch_id"]:
            raise FlowError(f"Spec batch_id {spec['batch_id']} != task batch_id {task['batch_id']}")
        if spec["lane"] != task["lane"]:
            raise FlowError(f"Spec lane {spec['lane']} != task lane {task['lane']}")

        cross = _check_lane_scope(task["lane"], spec["write_scope_lock"])
        if cross:
            raise FlowError(f"Cross-lane write_scope_lock violation for lane={task['lane']}: {cross}")

        frozen_touch = [f for f in spec["write_scope_lock"] if f.replace("\\", "/").lstrip("./") in FROZEN_FILES]
        if frozen_touch and not (batch["tier"] == "arch" and spec.get("boss_freeze_override_token")):
            raise FlowError(f"Freeze-zone write forbidden without arch + boss_freeze_override_token: {frozen_touch}")

        if batch["tier"] == "micro" and len(spec["write_scope_lock"]) > 2:
            raise FlowError("Micro tier allows at most 2 files in write_scope_lock; upgrade to feature.")

        cmap_path = _runtime_root(db_path) / ".agent" / "code_map.json"
        if cmap_path.is_file():
            cmap = json.loads(cmap_path.read_text(encoding="utf-8")).get("modules", {})
            for mod, fp in spec.get("verified_symbol_fingerprints", {}).items():
                norm_mod = mod.replace("\\", "/").lstrip("./")
                if norm_mod in cmap and cmap[norm_mod]["fingerprint"] != fp:
                    raise FlowError(f"Symbol fingerprint mismatch for {norm_mod}: spec={fp} actual={cmap[norm_mod]['fingerprint']}")

        new_ver = cas_transition(
            conn,
            task_id,
            task["state"],
            "WAITING_LOCK",
            task["version"],
            task["owner_role"],
            extra_updates={"spec_path": str(spec_file)},
            audit_payload={"spec_id": spec["spec_id"], "write_scope_lock": spec["write_scope_lock"]},
        )
        conn.commit()
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return {"ok": True, "task_id": task_id, "state": "WAITING_LOCK", "version": new_ver}


def cmd_query_back(db_path: pathlib.Path, task_id: str, query_file: pathlib.Path) -> dict:
    ok, query, errs = validate_file(query_file, "query")
    if not ok:
        raise FlowError("Schema validation failed (query): " + "; ".join(errs))

    conn = connect_db(db_path)
    try:
        task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if not task:
            raise FlowError(f"Task not found: {task_id}")
        new_count = int(task["query_retry_count"]) + 1
        if new_count > 2:
            new_ver = cas_transition(
                conn,
                task_id,
                task["state"],
                "ESCALATED",
                task["version"],
                task["owner_role"],
                extra_updates={"query_retry_count": new_count, "last_error": f"QUERY_LIMIT_EXCEEDED: {query['reason_code']}"},
                audit_payload=query,
            )
            conn.execute("UPDATE task_batches SET status = 'ESCALATED', updated_at = ? WHERE batch_id = ?", (now_ts(), task["batch_id"]))
            emit_inbox(conn, "ESCALATED", task_id, f"Query-back limit (>2) exceeded: {task_id}", query, root_dir=db_path.parent)
            conn.commit()
            res = {"ok": True, "task_id": task_id, "state": "ESCALATED", "query_retry_count": new_count, "version": new_ver}
        else:
            new_ver = cas_transition(
                conn,
                task_id,
                task["state"],
                "WAITING_QUERY",
                task["version"],
                task["owner_role"],
                extra_updates={"query_retry_count": new_count, "last_error": query["summary"]},
                audit_payload=query,
            )
            emit_inbox(conn, "QUERY_BACK", task_id, f"Query-back ({query['reason_code']}): {task_id}", query, root_dir=db_path.parent)
            conn.commit()
            res = {"ok": True, "task_id": task_id, "state": "WAITING_QUERY", "query_retry_count": new_count, "version": new_ver}
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return res


def cmd_answer_query(db_path: pathlib.Path, task_id: str, answer_file: pathlib.Path) -> dict:
    ok, ans, errs = validate_file(answer_file, "answer")
    if not ok:
        raise FlowError("Schema validation failed (answer): " + "; ".join(errs))

    conn = connect_db(db_path)
    try:
        task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if not task:
            raise FlowError(f"Task not found: {task_id}")
        next_state = "ABORTED" if ans["decision"] == "abort" else "COMPILING"
        new_ver = cas_transition(conn, task_id, "WAITING_QUERY", next_state, task["version"], "oca-pm", audit_payload=ans)
        conn.execute("UPDATE inbox_events SET status = 'RESOLVED', resolved_at = ? WHERE entity_id = ? AND event_type = 'QUERY_BACK' AND status = 'PENDING'", (now_ts(), task_id))
        conn.commit()
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return {"ok": True, "task_id": task_id, "state": next_state, "version": new_ver}


def cmd_submit_ticket(db_path: pathlib.Path, task_id: str, ticket_file: pathlib.Path) -> dict:
    ok, ticket, errs = validate_file(ticket_file, "ticket")
    if not ok:
        raise FlowError("Schema validation failed (ticket): " + "; ".join(errs))
    conn = connect_db(db_path)
    try:
        task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if not task:
            raise FlowError(f"Task not found: {task_id}")
        log_audit(conn, "ticket", ticket["ticket_id"], task["owner_role"], None, None, {"task_id": task_id, "allowed_files": ticket["allowed_files"]})
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "task_id": task_id, "ticket_id": ticket["ticket_id"], "allowed_files": ticket["allowed_files"]}


def cmd_acquire_leases(db_path: pathlib.Path, task_id: str, ttl: int, files_override: list[str] | None = None) -> dict:
    conn = connect_db(db_path)
    try:
        ts = now_ts()
        conn.execute("DELETE FROM file_leases WHERE expires_at <= ?", (ts,))
        task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if not task:
            raise FlowError(f"Task not found: {task_id}")

        target_files = list(files_override or [])
        if not target_files and task["spec_path"] and pathlib.Path(task["spec_path"]).is_file():
            spec = json.loads(pathlib.Path(task["spec_path"]).read_text(encoding="utf-8"))
            target_files = list(spec.get("write_scope_lock", []))
        if not target_files:
            raise FlowError(f"No files specified or spec_path missing for {task_id}")

        norm_files = [f.replace("\\", "/") for f in target_files]
        conflicts = []
        for f in norm_files:
            row = conn.execute("SELECT task_id, expires_at FROM file_leases WHERE file_path = ?", (f,)).fetchone()
            if row and row["task_id"] != task_id:
                conflicts.append({"file_path": f, "held_by": row["task_id"], "expires_at": row["expires_at"]})

        if conflicts:
            if task["state"] != "WAITING_LOCK":
                cas_transition(conn, task_id, task["state"], "WAITING_LOCK", task["version"], "orchestrator", audit_payload={"conflicts": conflicts})
            conn.commit()
            res = {"ok": True, "acquired": False, "task_id": task_id, "state": "WAITING_LOCK", "conflicts": conflicts}
        else:
            exp = ts + ttl
            for f in norm_files:
                conn.execute(
                    "INSERT OR REPLACE INTO file_leases (file_path, task_id, batch_id, acquired_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                    (f, task_id, task["batch_id"], ts, exp),
                )
            new_ver = task["version"]
            if task["state"] in ("COMPILING", "WAITING_LOCK"):
                new_ver = cas_transition(conn, task_id, task["state"], "BUILDING", task["version"], "orchestrator", audit_payload={"leased_files": norm_files, "ttl": ttl})
            conn.commit()
            res = {"ok": True, "acquired": True, "task_id": task_id, "state": "BUILDING", "version": new_ver, "files": norm_files, "expires_at": exp}
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return res


def cmd_release_leases(db_path: pathlib.Path, task_id: str) -> dict:
    conn = connect_db(db_path)
    try:
        cur = conn.execute("DELETE FROM file_leases WHERE task_id = ?", (task_id,))
        log_audit(conn, "lease", task_id, "orchestrator", None, None, {"released": cur.rowcount})
        conn.commit()
        count = cur.rowcount
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return {"ok": True, "task_id": task_id, "released": count}


def cmd_transition(db_path: pathlib.Path, task_id: str, from_state: str, to_state: str, actor: str, reason: str = "") -> dict:
    conn = connect_db(db_path)
    try:
        task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if not task:
            raise FlowError(f"Task not found: {task_id}")
        new_ver = cas_transition(conn, task_id, from_state, to_state, task["version"], actor, audit_payload={"reason": reason} if reason else {})
        conn.commit()
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return {"ok": True, "task_id": task_id, "state": to_state, "version": new_ver}


def cmd_run_l0(db_path: pathlib.Path, task_id: str, repo_root: pathlib.Path, pytest_targets: list[str]) -> dict:
    conn = connect_db(db_path)
    try:
        task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if not task:
            raise FlowError(f"Task not found: {task_id}")
        batch = conn.execute("SELECT * FROM task_batches WHERE batch_id = ?", (task["batch_id"],)).fetchone()
        if task["state"] == "BUILDING":
            v = cas_transition(conn, task_id, "BUILDING", "L0_GATE", task["version"], "gate_l0")
            conn.commit()
            expected_ver = v
            expected_state = "L0_GATE"
        elif task["state"] == "L0_GATE":
            expected_ver = task["version"]
            expected_state = "L0_GATE"
        else:
            raise FlowError(f"Task {task_id} must be in BUILDING or L0_GATE to run L0 (actual: {task['state']})")
    finally:
        conn.close()

    spec_path = pathlib.Path(task["spec_path"]) if task["spec_path"] else None
    rc, gate_report = run_l0_gate(
        repo_root=repo_root,
        tier=batch["tier"],
        spec_path=spec_path,
        pytest_targets=pytest_targets,
        skip_tests=False,
    )

    conn = connect_db(db_path)
    try:
        if rc == 0:
            next_state = "MERGE_READY" if batch["tier"] == "micro" else "STAGING_INTEGRATION"
            new_ver = cas_transition(conn, task_id, expected_state, next_state, expected_ver, "gate_l0", audit_payload={"gate": "PASS"})
            siblings = conn.execute("SELECT state FROM tasks WHERE batch_id = ?", (batch["batch_id"],)).fetchall()
            if batch["tier"] == "micro" and all(s["state"] == "MERGE_READY" for s in siblings):
                conn.execute("UPDATE task_batches SET status = 'MERGE_READY', updated_at = ? WHERE batch_id = ?", (now_ts(), batch["batch_id"]))
                emit_inbox(conn, "MERGE_READY", batch["batch_id"], f"Micro batch ready to merge: {batch['batch_id']}", {"tier": "micro"}, root_dir=db_path.parent)
            elif batch["tier"] != "micro" and all(s["state"] == "STAGING_INTEGRATION" for s in siblings):
                conn.execute("UPDATE task_batches SET status = 'STAGING', updated_at = ? WHERE batch_id = ?", (now_ts(), batch["batch_id"]))
            conn.commit()
            res = {"ok": True, "task_id": task_id, "gate_rc": 0, "state": next_state, "version": new_ver, "report": gate_report}
        else:
            new_cnt = int(task["l0_retry_count"]) + 1
            if rc == 2 or new_cnt > 3:
                reason = "TIER_UPGRADE_OR_FREEZE_VIOLATION" if rc == 2 else "L0_RETRY_EXHAUSTED"
                new_ver = cas_transition(
                    conn, task_id, expected_state, "ESCALATED", expected_ver, "gate_l0",
                    extra_updates={"l0_retry_count": new_cnt, "last_error": reason},
                    audit_payload=gate_report,
                )
                conn.execute("UPDATE task_batches SET status = 'ESCALATED', updated_at = ? WHERE batch_id = ?", (now_ts(), batch["batch_id"]))
                emit_inbox(conn, "ESCALATED", task_id, f"L0 escalated ({reason}): {task_id}", gate_report, root_dir=db_path.parent)
                next_state = "ESCALATED"
            else:
                new_ver = cas_transition(
                    conn, task_id, expected_state, "BUILDING", expected_ver, "gate_l0",
                    extra_updates={"l0_retry_count": new_cnt, "last_error": "L0_FAILED"},
                    audit_payload=gate_report,
                )
                next_state = "BUILDING"
            conn.commit()
            res = {"ok": False, "task_id": task_id, "gate_rc": rc, "state": next_state, "l0_retry_count": new_cnt, "version": new_ver, "report": gate_report}
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return res


def cmd_submit_judge(db_path: pathlib.Path, batch_id: str, judge_file: pathlib.Path, repo_root: pathlib.Path | None = None) -> dict:
    ok, report, errs = validate_file(judge_file, "judge")
    if not ok:
        raise FlowError("Schema validation failed (judge): " + "; ".join(errs))
    if report["batch_id"] != batch_id:
        raise FlowError(f"Judge batch_id {report['batch_id']} != {batch_id}")

    conn = connect_db(db_path)
    try:
        batch = conn.execute("SELECT * FROM task_batches WHERE batch_id = ?", (batch_id,)).fetchone()
        if not batch:
            raise FlowError(f"Batch not found: {batch_id}")
        tasks = conn.execute("SELECT * FROM tasks WHERE batch_id = ?", (batch_id,)).fetchall()
        ts = now_ts()
        if report["verdict"] == "PASS":
            for t in tasks:
                if t["state"] in ("STAGING_INTEGRATION", "L1_JUDGE"):
                    cas_transition(conn, t["task_id"], t["state"], "MERGE_READY", t["version"], "judge", audit_payload={"judge_report_id": report["judge_report_id"]})
            conn.execute("UPDATE task_batches SET status = 'MERGE_READY', updated_at = ? WHERE batch_id = ?", (ts, batch_id))
            emit_inbox(conn, "MERGE_READY", batch_id, f"Judge PASS, ready for boss merge: {batch_id}", {"judge_report_id": report["judge_report_id"]}, root_dir=db_path.parent)
            conn.commit()
            res = {"ok": True, "batch_id": batch_id, "verdict": "PASS", "status": "MERGE_READY"}
        else:
            owner_lanes = {d["owner_lane"] for d in report.get("defects", [])} or {"backend", "frontend"}
            escalated_any = False
            routed: list[dict] = []
            for t in tasks:
                if t["lane"] in owner_lanes or "fullstack" in owner_lanes:
                    new_j = int(t["judge_retry_count"]) + 1
                    if new_j > 2:
                        escalated_any = True
                        cas_transition(conn, t["task_id"], t["state"], "ESCALATED", t["version"], "judge", {"judge_retry_count": new_j, "last_error": "JUDGE_RETRY_EXHAUSTED"}, report)
                        routed.append({"task_id": t["task_id"], "state": "ESCALATED", "judge_retry_count": new_j})
                    else:
                        cas_transition(conn, t["task_id"], t["state"], "BUILDING", t["version"], "judge", {"judge_retry_count": new_j, "last_error": "JUDGE_REJECT"}, report)
                        routed.append({"task_id": t["task_id"], "state": "BUILDING", "judge_retry_count": new_j})
            if escalated_any:
                conn.execute("UPDATE task_batches SET status = 'ESCALATED', updated_at = ? WHERE batch_id = ?", (ts, batch_id))
                emit_inbox(conn, "ESCALATED", batch_id, f"Judge retry limit (>2) exceeded: {batch_id}", report, root_dir=db_path.parent)
            else:
                conn.execute("UPDATE task_batches SET status = 'OPEN', updated_at = ? WHERE batch_id = ?", (ts, batch_id))
            conn.commit()
            res = {"ok": True, "batch_id": batch_id, "verdict": "REJECT", "escalated": escalated_any, "routed": routed}
    finally:
        conn.close()
    sync_active_state_md(db_path)
    return res


def cmd_approve(db_path: pathlib.Path, entity: str, action: str, approver: str, repo_root: pathlib.Path) -> dict:
    conn = connect_db(db_path)
    ts = now_ts()
    try:
        if action == "resume_calibration":
            conn.execute("UPDATE calibration_state SET merges_since_calibration = 0, queue_paused = 0, last_calibrated_at = ? WHERE id = 1", (ts,))
            conn.execute("UPDATE inbox_events SET status = 'RESOLVED', resolved_at = ? WHERE event_type = 'CALIBRATION' AND status = 'PENDING'", (ts,))
            log_audit(conn, "calibration", "CALIBRATION", approver, "PAUSED", "RESUMED", {})
            conn.commit()
            res = {"ok": True, "action": "resume_calibration", "queue_paused": False}
        elif action == "merge":
            batch = conn.execute("SELECT * FROM task_batches WHERE batch_id = ?", (entity,)).fetchone()
            if not batch:
                raise FlowError(f"Batch not found: {entity}")
            tasks = conn.execute("SELECT * FROM tasks WHERE batch_id = ?", (entity,)).fetchall()
            for t in tasks:
                if t["state"] != "MERGE_READY":
                    raise FlowError(f"Task {t['task_id']} is {t['state']}, expected MERGE_READY")
            gate_info = _run_merge_hard_gates(repo_root)
            for t in tasks:
                cas_transition(conn, t["task_id"], "MERGE_READY", "MERGED", t["version"], approver, audit_payload={"batch_id": entity})
                conn.execute("DELETE FROM file_leases WHERE task_id = ?", (t["task_id"],))
            conn.execute("UPDATE task_batches SET status = 'MERGED', updated_at = ? WHERE batch_id = ?", (ts, entity))
            conn.execute("UPDATE inbox_events SET status = 'RESOLVED', resolved_at = ? WHERE entity_id = ? AND status = 'PENDING'", (ts, entity))

            cal = conn.execute("SELECT * FROM calibration_state WHERE id = 1").fetchone()
            new_merges = (int(cal["merges_since_calibration"]) + 1) if cal else 1
            thresh = int(cal["calibration_threshold"]) if cal else 3
            paused = 1 if new_merges >= thresh else 0
            conn.execute("UPDATE calibration_state SET merges_since_calibration = ?, queue_paused = ? WHERE id = 1", (new_merges, paused))
            if paused:
                emit_inbox(
                    conn,
                    "CALIBRATION",
                    "CALIBRATION",
                    f"Panorama calibration checkpoint reached ({new_merges} merged features)",
                    {"sources": ["judge", "pm-reviewer", "oca-scrum:rfcs"], "merges_since_calibration": new_merges},
                    root_dir=db_path.parent,
                )
            conn.commit()

            changelog = _runtime_root(db_path) / "records" / "CHANGELOG.jsonl"
            changelog.parent.mkdir(parents=True, exist_ok=True)
            entry = {"at": ts, "batch_id": entity, "intent_id": batch["intent_id"], "tier": batch["tier"], "approver": approver, "contract_hash": batch["contract_hash"]}
            with changelog.open("a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

            if repo_root.is_dir():
                generate_code_map(repo_root, _runtime_root(db_path) / ".agent")

            res = {"ok": True, "batch_id": entity, "status": "MERGED", "hard_gates": gate_info, "calibration_paused": bool(paused), "merges_since_calibration": new_merges}
        elif action == "abort":
            batch = conn.execute("SELECT * FROM task_batches WHERE batch_id = ?", (entity,)).fetchone()
            if not batch:
                raise FlowError(f"Batch not found: {entity}")
            tasks = conn.execute("SELECT * FROM tasks WHERE batch_id = ?", (entity,)).fetchall()
            for t in tasks:
                if t["state"] not in ("MERGED", "ABORTED"):
                    cas_transition(conn, t["task_id"], t["state"], "ABORTED", t["version"], approver)
                conn.execute("DELETE FROM file_leases WHERE task_id = ?", (t["task_id"],))
            conn.execute("UPDATE task_batches SET status = 'ABORTED', updated_at = ? WHERE batch_id = ?", (ts, entity))
            conn.execute("UPDATE inbox_events SET status = 'RESOLVED', resolved_at = ? WHERE entity_id = ? AND status = 'PENDING'", (ts, entity))
            conn.commit()
            res = {"ok": True, "batch_id": entity, "status": "ABORTED"}
        else:
            raise FlowError(f"Unsupported approve action: {action}")
    finally:
        conn.close()
    reap_batch(db_path, batch_id=entity if action in ("merge", "abort") else None, repo_root=repo_root)
    sync_active_state_md(db_path)
    return res


def cmd_escalate(db_path: pathlib.Path, task_id: str, reason: str, summary_file: pathlib.Path | None) -> dict:
    payload: dict[str, Any] = {"reason": reason}
    if summary_file:
        ok, data, errs = validate_file(summary_file, "escalation")
        if not ok:
            raise FlowError("Schema validation failed (escalation): " + "; ".join(errs))
        payload = data
    conn = connect_db(db_path)
    try:
        task = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        if not task:
            raise FlowError(f"Task not found: {task_id}")
        new_ver = cas_transition(conn, task_id, task["state"], "ESCALATED", task["version"], "system", {"last_error": reason}, payload)
        conn.execute("UPDATE task_batches SET status = 'ESCALATED', updated_at = ? WHERE batch_id = ?", (now_ts(), task["batch_id"]))
        emit_inbox(conn, "ESCALATED", task_id, f"Escalated ({reason}): {task_id}", payload, root_dir=db_path.parent)
        conn.commit()
    finally:
        conn.close()
    reap_batch(db_path, task_id=task_id)
    sync_active_state_md(db_path)
    return {"ok": True, "task_id": task_id, "state": "ESCALATED", "version": new_ver}


def cmd_gc(db_path: pathlib.Path, stale_minutes: int, repo_root: pathlib.Path) -> dict:
    ts = now_ts()
    cutoff = ts - stale_minutes * 60
    conn = connect_db(db_path)
    try:
        expired = conn.execute("DELETE FROM file_leases WHERE expires_at <= ?", (ts,)).rowcount
        stale_procs = conn.execute("SELECT proc_id, pid, pgid, batch_id FROM runtime_processes WHERE last_heartbeat_at <= ?", (cutoff,)).fetchall()
        conn.commit()
    finally:
        conn.close()

    reaped = []
    for sp in stale_procs:
        reaped.append(reap_batch(db_path, pid=int(sp["pid"]), batch_id=sp["batch_id"], repo_root=repo_root))
    if stale_procs:
        conn = connect_db(db_path)
        try:
            conn.execute("DELETE FROM runtime_processes WHERE last_heartbeat_at <= ?", (cutoff,))
            conn.commit()
        finally:
            conn.close()
    sync_active_state_md(db_path)
    return {"ok": True, "expired_leases_removed": expired, "stale_procs_reaped": len(reaped)}


def cmd_status(db_path: pathlib.Path) -> dict:
    conn = connect_db(db_path)
    try:
        batches = [dict(r) for r in conn.execute("SELECT * FROM task_batches ORDER BY updated_at DESC").fetchall()]
        tasks = [dict(r) for r in conn.execute("SELECT * FROM tasks ORDER BY updated_at DESC").fetchall()]
        leases = [dict(r) for r in conn.execute("SELECT * FROM file_leases").fetchall()]
        procs = [dict(r) for r in conn.execute("SELECT * FROM runtime_processes").fetchall()]
        cal = dict(conn.execute("SELECT * FROM calibration_state WHERE id = 1").fetchone() or {})
        inbox = [dict(r) for r in conn.execute("SELECT * FROM inbox_events WHERE status = 'PENDING' ORDER BY inbox_id DESC").fetchall()]
    finally:
        conn.close()
    return {"ok": True, "batches": batches, "tasks": tasks, "leases": leases, "processes": procs, "calibration": cal, "inbox_pending": inbox}


def main() -> int:
    p = argparse.ArgumentParser(description="flowctl: V2.1 deterministic workflow state machine CLI")
    p.add_argument("--db", default=os.environ.get("FLOW_DB", str(DEFAULT_DB)))
    p.add_argument("--repo", default=str(DEFAULT_REPO))
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init")
    sub.add_parser("status")
    sub.add_parser("inbox")

    s_in = sub.add_parser("intake")
    s_in.add_argument("--file", required=True)

    s_ca = sub.add_parser("contract-ack")
    s_ca.add_argument("--batch", required=True)
    s_ca.add_argument("--hash", required=True)
    s_ca.add_argument("--decision", required=True, choices=["approve", "reject"])
    s_ca.add_argument("--reason", default="")

    s_cp = sub.add_parser("contract-patch")
    s_cp.add_argument("--batch", required=True)
    s_cp.add_argument("--file", required=True)

    s_sp = sub.add_parser("submit-spec")
    s_sp.add_argument("--task", required=True)
    s_sp.add_argument("--file", required=True)

    s_qb = sub.add_parser("query-back")
    s_qb.add_argument("--task", required=True)
    s_qb.add_argument("--file", required=True)

    s_aq = sub.add_parser("answer-query")
    s_aq.add_argument("--task", required=True)
    s_aq.add_argument("--file", required=True)

    s_tk = sub.add_parser("submit-ticket")
    s_tk.add_argument("--task", required=True)
    s_tk.add_argument("--file", required=True)

    s_al = sub.add_parser("acquire-leases")
    s_al.add_argument("--task", required=True)
    s_al.add_argument("--ttl", type=int, default=3600)
    s_al.add_argument("--files", nargs="*", default=None)

    s_rl = sub.add_parser("release-leases")
    s_rl.add_argument("--task", required=True)

    s_tr = sub.add_parser("transition")
    s_tr.add_argument("--task", required=True)
    s_tr.add_argument("--from-state", required=True)
    s_tr.add_argument("--to-state", required=True)
    s_tr.add_argument("--actor", default="orchestrator")
    s_tr.add_argument("--reason", default="")

    s_l0 = sub.add_parser("run-l0")
    s_l0.add_argument("--task", required=True)
    s_l0.add_argument("--pytest", nargs="*", default=[])

    s_sj = sub.add_parser("submit-judge")
    s_sj.add_argument("--batch", required=True)
    s_sj.add_argument("--file", required=True)

    s_ap = sub.add_parser("approve")
    s_ap.add_argument("--entity", required=True)
    s_ap.add_argument("--action", required=True, choices=["merge", "resume_calibration", "abort"])
    s_ap.add_argument("--approver", default="boss")

    s_es = sub.add_parser("escalate")
    s_es.add_argument("--task", required=True)
    s_es.add_argument("--reason", required=True)
    s_es.add_argument("--summary-file")

    s_gc = sub.add_parser("gc")
    s_gc.add_argument("--force-stale-minutes", type=int, default=30)

    args = p.parse_args()
    db_path = pathlib.Path(args.db)
    repo_root = pathlib.Path(args.repo)

    try:
        if args.cmd == "init":
            init_db(db_path)
            sync_active_state_md(db_path)
            out = {"ok": True, "db": str(db_path)}
        elif args.cmd == "status":
            out = cmd_status(db_path)
        elif args.cmd == "inbox":
            st = cmd_status(db_path)
            out = {"ok": True, "inbox_pending": st["inbox_pending"]}
        elif args.cmd == "intake":
            out = cmd_intake(db_path, pathlib.Path(args.file), repo_root)
        elif args.cmd == "contract-ack":
            out = cmd_contract_ack(db_path, args.batch, args.hash, args.decision, args.reason)
        elif args.cmd == "contract-patch":
            out = cmd_contract_patch(db_path, args.batch, pathlib.Path(args.file))
        elif args.cmd == "submit-spec":
            out = cmd_submit_spec(db_path, args.task, pathlib.Path(args.file))
        elif args.cmd == "query-back":
            out = cmd_query_back(db_path, args.task, pathlib.Path(args.file))
        elif args.cmd == "answer-query":
            out = cmd_answer_query(db_path, args.task, pathlib.Path(args.file))
        elif args.cmd == "submit-ticket":
            out = cmd_submit_ticket(db_path, args.task, pathlib.Path(args.file))
        elif args.cmd == "acquire-leases":
            out = cmd_acquire_leases(db_path, args.task, args.ttl, args.files)
        elif args.cmd == "release-leases":
            out = cmd_release_leases(db_path, args.task)
        elif args.cmd == "transition":
            out = cmd_transition(db_path, args.task, args.from_state, args.to_state, args.actor, args.reason)
        elif args.cmd == "run-l0":
            out = cmd_run_l0(db_path, args.task, repo_root, args.pytest)
        elif args.cmd == "submit-judge":
            out = cmd_submit_judge(db_path, args.batch, pathlib.Path(args.file), repo_root)
        elif args.cmd == "approve":
            out = cmd_approve(db_path, args.entity, args.action, args.approver, repo_root)
        elif args.cmd == "escalate":
            out = cmd_escalate(db_path, args.task, args.reason, pathlib.Path(args.summary_file) if args.summary_file else None)
        elif args.cmd == "gc":
            out = cmd_gc(db_path, args.force_stale_minutes, repo_root)
        else:
            raise FlowError(f"Unknown command: {args.cmd}")
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    except FlowError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
